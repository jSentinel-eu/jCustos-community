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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.audit.AuditSinkFailureProbe;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL059 (CWE-613, incomplete fix of XR01 / JS-SEC-131): the retention of a {@code REVOKED}
 * mark runs from the revocation, not from the login. Real {@link InMemorySessionStore}, real
 * {@link SweepingSessionStore}, real {@link TimeoutSessionPolicy}, a settable clock: absolute
 * lifetime 8 h, retention 1 h, revocation two hours after the login.
 */
@DisplayName("SL059: a REVOKED mark is kept for the retention counted from the revocation")
class RevocationRetentionAnchorTest {

  private static final Instant T0 = Instant.parse("2026-12-26T08:00:00Z");
  private static final SubjectId ALICE = SubjectId.of("alice-sl059");
  private static final SessionId SID = new SessionId("sid-sl059");
  private static final Duration RETENTION = Duration.ofHours(1);
  private static final Pattern DIRECT_REVOCATION =
      Pattern.compile("\\.withStatus\\(\\s*(SessionStatus\\.)?REVOKED\\s*\\)");

  @Test
  @DisplayName("the TOTP/WebAuthn pattern withStatus(REVOKED) through the store keeps the mark until T0 + 3 h")
  void withStatusThroughTheStoreIsAnchoredAtTheRevocation() {
    Fixture f = new Fixture();
    f.clock.now = T0.plus(Duration.ofHours(2));
    // the pattern of the TOTP and WebAuthn session end until 00.87.00, and of application code
    f.store.save(f.store.findById(SID).orElseThrow().withStatus(SessionStatus.REVOKED));

    f.assertRevokedUntilRetentionEnds();
  }

  @Test
  @DisplayName("revokedAt(now) keeps the mark until T0 + 3 h, also on the raw store")
  void revokedAtIsAnchoredAtTheRevocation() {
    Fixture f = new Fixture();
    f.clock.now = T0.plus(Duration.ofHours(2));
    SessionRecord revoked = f.raw.findById(SID).orElseThrow().revokedAt(f.clock.now);
    assertEquals(f.clock.now, revoked.lastActivityAt());
    f.raw.save(revoked);

    f.assertRevokedUntilRetentionEnds();
  }

  @Test
  @DisplayName("StoreBackedSubjectSessionRegistry.unregister keeps its anchor at the revocation")
  void registryUnregisterKeepsTheAnchor() {
    Fixture f = new Fixture();
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(f.store, TenantId.DEFAULT, f.clock);
    f.clock.now = T0.plus(Duration.ofHours(2));
    registry.unregister(ALICE, SID.value());

    f.assertRevokedUntilRetentionEnds();
  }

  @Test
  @DisplayName("saving a record that is already REVOKED again does not extend its retention")
  void savingAnExistingMarkAgainDoesNotExtendIt() {
    Fixture f = new Fixture();
    f.clock.now = T0.plus(Duration.ofHours(2));
    f.store.save(f.store.findById(SID).orElseThrow().revokedAt(f.clock.now));
    f.clock.now = T0.plus(Duration.ofHours(2)).plus(Duration.ofMinutes(50));
    SessionRecord again = f.raw.findById(SID).orElseThrow();
    f.store.save(again);

    assertEquals(T0.plus(Duration.ofHours(2)), f.raw.findById(SID).orElseThrow().lastActivityAt());
    f.clock.now = T0.plus(Duration.ofHours(8)).plusSeconds(1);
    assertTrue(f.store.findById(SID).isEmpty());
  }

  @Test
  @DisplayName("revokedAt never moves the anchor backwards and keeps every other component")
  void revokedAtNeverMovesBackwards() {
    SessionRecord active = new SessionRecord(SID, ALICE, TenantId.DEFAULT, T0,
        T0.plusSeconds(60), JCustosVersion.INITIAL, SessionStatus.ACTIVE);

    SessionRecord early = active.revokedAt(T0);
    assertEquals(SessionStatus.REVOKED, early.status());
    assertEquals(T0.plusSeconds(60), early.lastActivityAt());

    SessionRecord late = active.revokedAt(T0.plusSeconds(600));
    assertEquals(T0.plusSeconds(600), late.lastActivityAt());
    assertEquals(active.createdAt(), late.createdAt());
    assertEquals(active.sessionId(), late.sessionId());
    assertEquals(active.securityVersionAtLogin(), late.securityVersionAtLogin());
    SessionRecord idempotent = late.revokedAt(T0.plusSeconds(600));
    assertEquals(late, idempotent);
    assertSame(SessionStatus.REVOKED, idempotent.status());
  }

  @Test
  @DisplayName("a retention below the absolute lifetime is reported when the store is built, the default is not")
  void shortRetentionIsReported() {
    TimeoutSessionPolicy<String> policy = new TimeoutSessionPolicy<>(
        TimeoutSessionPolicy.Config.defaults(), Clock.systemUTC(), NoopJCustosAuditService.INSTANCE);

    var shortRetention = AuditSinkFailureProbe.captureStdErr(() -> new SweepingSessionStore(
        new InMemorySessionStore(), policy, Duration.ofHours(1), Clock.systemUTC(), null));
    List<String> lines = AuditSinkFailureProbe.linesWith(shortRetention.stderr(),
        SweepingSessionStore.RETENTION_BELOW_LIFETIME);
    assertEquals(1, lines.size(), shortRetention.stderr());
    assertTrue(lines.getFirst().contains("PT1H") && lines.getFirst().contains("PT12H"),
        lines.getFirst());

    var defaultRetention = AuditSinkFailureProbe.captureStdErr(
        () -> new SweepingSessionStore(new InMemorySessionStore(), policy));
    assertTrue(AuditSinkFailureProbe.linesWith(defaultRetention.stderr(),
        SweepingSessionStore.RETENTION_BELOW_LIFETIME).isEmpty(), defaultRetention.stderr());
  }

  @Test
  @DisplayName("no shipped main source of the community repository revokes with withStatus(REVOKED)")
  void noMainSourceRevokesWithWithStatus() throws IOException {
    Path repository = Path.of("..").toAbsolutePath().normalize();
    List<String> offenders = new ArrayList<>();
    try (Stream<Path> files = Files.walk(repository)) {
      files.filter(RevocationRetentionAnchorTest::isShippedSource)
          .forEach(file -> {
            if (DIRECT_REVOCATION.matcher(read(file)).find()) {
              offenders.add(repository.relativize(file).toString());
            }
          });
    }
    assertTrue(offenders.isEmpty(), "revoke through SessionRecord.revokedAt(Instant): " + offenders);
  }

  private static boolean isShippedSource(Path file) {
    String path = file.toString().replace('\\', '/');
    if (path.contains("/target/") || path.contains("/.git/")) {
      return false;
    }
    boolean mainJava = path.endsWith(".java") && path.contains("/src/main/java/")
        // the persistence contract tests stores with records in every status on purpose
        && !path.contains("/jCustos-persistence-testkit/")
        // the single home of the revocation
        && !path.endsWith("/eu/jsentinel/jcustos/session/SessionRecord.java");
    boolean template = path.endsWith(".java.tmpl") && path.contains("/docs/skills/");
    return mainJava || template;
  }

  private static String read(Path file) {
    try {
      return Files.readString(file, StandardCharsets.UTF_8);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  /** One ACTIVE record created at T0 behind a sweeping store with a one-hour retention. */
  private static final class Fixture {
    final MutableClock clock = new MutableClock(T0);
    final InMemorySessionStore raw = new InMemorySessionStore();
    final SweepingSessionStore store;

    Fixture() {
      TimeoutSessionPolicy<String> policy = new TimeoutSessionPolicy<>(
          new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(8), false,
              "/login"), clock, NoopJCustosAuditService.INSTANCE);
      store = AuditSinkFailureProbe.captureStdErr(() -> new SweepingSessionStore(
          raw, policy, RETENTION, clock, NoopJCustosAuditService.INSTANCE)).result();
      raw.save(new SessionRecord(SID, ALICE, TenantId.DEFAULT, T0, T0, JCustosVersion.INITIAL,
          SessionStatus.ACTIVE));
    }

    void assertRevokedUntilRetentionEnds() {
      clock.now = T0.plus(Duration.ofHours(2));
      assertEquals(SessionStatus.REVOKED, store.findById(SID).orElseThrow().status());
      clock.now = T0.plus(Duration.ofHours(2)).plus(Duration.ofMinutes(59));
      assertEquals(SessionStatus.REVOKED, store.findById(SID).orElseThrow().status(),
          "the mark must outlive the retention counted from the login");
      assertEquals(1, store.findBySubject(TenantId.DEFAULT, ALICE).size());
      // SC080: past the retention the mark stays until the absolute lifetime (8 h) is over
      clock.now = T0.plus(Duration.ofHours(3)).plusSeconds(1);
      assertEquals(SessionStatus.REVOKED, store.findById(SID).orElseThrow().status(),
          "SC080: the mark must outlive the session it revokes");
      clock.now = T0.plus(Duration.ofHours(8)).plusSeconds(1);
      assertTrue(store.findById(SID).isEmpty(),
          "removed once the retention and the absolute lifetime have passed");
      assertTrue(raw.findById(SID).isEmpty());
    }
  }

  private static final class MutableClock extends Clock {
    Instant now;

    MutableClock(Instant now) {
      this.now = now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
