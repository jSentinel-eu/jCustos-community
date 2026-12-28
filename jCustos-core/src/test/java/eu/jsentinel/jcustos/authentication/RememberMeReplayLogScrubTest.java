/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.authentication;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit.MutableClock;
import eu.jsentinel.jcustos.credential.CredentialTestKit.RecordingAudit;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL019 (CWE-117): the WARN line of a remember-me replay and the line of a failing audit sink
 * stay one line whatever the subject id or the sink's message carries. SC051 (CWE-532): the line
 * of a failing audit sink names the exception class only, never the sink's message. Real service over a real
 * in-memory store, a clock the test moves, the module's simple logger on a captured
 * {@code System.err}. Synthetic data only.
 */
@DisplayName("SL019 - the remember-me replay lines scrub the subject id and the sink's message")
class RememberMeReplayLogScrubTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final Duration TTL = Duration.ofDays(14);
  private static final String REPLAY_CODE = "authentication/remember-me-replay:";
  private static final String NOT_AUDITED_CODE = "authentication/remember-me-replay-not-audited";

  private final MutableClock clock = new MutableClock(T0);
  private final AtomicLong counter = new AtomicLong();

  private StoreBackedRememberMeService service(JCustosAuditService sink) {
    return new StoreBackedRememberMeService(new InMemoryRememberMeTokenStore(),
        new Sha256TokenHasher(), TenantId.DEFAULT, clock,
        () -> "remember-me-" + counter.incrementAndGet(), sink);
  }

  /** Issues, rotates once and replays the old token after the tolerance; returns the log. */
  private String replay(StoreBackedRememberMeService service, SubjectId subject) {
    String original = service.issue(subject, TTL).plainToken();
    service.rotate(original).orElseThrow();
    clock.advance(StoreBackedRememberMeService.ROTATION_RACE_TOLERANCE.plusSeconds(1));
    return captureStdErr(() -> assertTrue(service.rotate(original).isEmpty()));
  }

  @ParameterizedTest(name = "separator U+{0}")
  @ValueSource(strings = {"000A", "000D", "2028", "0085"})
  @DisplayName("a subject id with a line separator gives one replay line without the raw separator")
  void replayLineIsOneLine(String hex) {
    String separator = String.valueOf((char) Integer.parseInt(hex, 16));
    SubjectId mallory = SubjectId.of("mallory" + separator + "2026-12-22 WARN forged");
    RecordingAudit audit = new RecordingAudit();
    StoreBackedRememberMeService service = service(audit);

    String log = replay(service, mallory);

    List<String> lines = log.lines().filter(line -> line.contains(REPLAY_CODE)).toList();
    assertEquals(1, lines.size(), log);
    String line = lines.getFirst();
    assertTrue(line.contains("mallory?2026-12-22?WARN?forged"), line);
    assertFalse(line.contains(separator), line);
    assertFalse(log.lines().anyMatch(l -> l.startsWith("2026-12-22 WARN forged")),
        "no forged line: " + log);
    // positive control: the tokens are revoked and the incident is audited once
    assertEquals(1, audit.events.size(), audit.events.toString());
    SessionInvalidated event = assertInstanceOf(SessionInvalidated.class, audit.events.getFirst());
    assertEquals(StoreBackedRememberMeService.REASON_TOKEN_REPLAY, event.reason());
  }

  @ParameterizedTest(name = "separator U+{0}")
  @ValueSource(strings = {"000A", "2028"})
  @DisplayName("a sink that fails with a line break in its message gives one not-audited line without the message")
  void failingSinkLineIsOneLine(String hex) {
    String separator = String.valueOf((char) Integer.parseInt(hex, 16));
    JCustosAuditService broken = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        throw new IllegalStateException("sink down" + separator + "2026-12-22 WARN forged"
            + " secret=s3cr3t");
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    };
    StoreBackedRememberMeService service = service(broken);
    String successor = service.issue(SubjectId.of("alice"), TTL).plainToken();

    String log = replay(service, SubjectId.of("bob"));

    List<String> lines = log.lines().filter(line -> line.contains(NOT_AUDITED_CODE)).toList();
    assertEquals(1, lines.size(), log);
    // SC051 (SB23, ER33-D1): the class of the sink's exception, never its message
    assertTrue(lines.getFirst().contains(IllegalStateException.class.getName()), lines.getFirst());
    assertFalse(lines.getFirst().contains("sink down"), lines.getFirst());
    assertFalse(log.contains("secret=s3cr3t"), log);
    assertFalse(lines.getFirst().contains(separator));
    assertFalse(log.lines().anyMatch(l -> l.startsWith("2026-12-22 WARN forged")), log);
    assertTrue(service.validate(successor).isPresent(), "another subject keeps its token");
  }

  private static String captureStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.run();
      return buffer.toString(StandardCharsets.UTF_8);
    } finally {
      System.setErr(original);
    }
  }
}
