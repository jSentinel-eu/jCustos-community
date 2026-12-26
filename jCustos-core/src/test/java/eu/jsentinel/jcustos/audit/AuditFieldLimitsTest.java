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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL007 (CWE-770, CWE-779): text a client chooses without signing in - the user name of a login,
 * the client address, the route of an authorisation decision, the reason - is bounded to
 * {@link AuditFieldLimits#MAX_FIELD_LENGTH} in the record itself, so the ring buffer and the
 * audit store never hold more, and once more by {@link LoggingAuditSink} for every field it
 * writes. Until 00.87.00 a user name of two megabytes became a two-megabyte audit line and was
 * kept as it was by every sink. Real records, sinks, service and store. No mocks.
 */
@DisplayName("Audit field bounds (SL007)")
class AuditFieldLimitsTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final int TWO_MB = 2 * 1024 * 1024;
  private static final String HUGE = "u".repeat(TWO_MB);

  @Test
  @DisplayName("bound: within the limit the same instance; above it start + marker, exactly the limit, idempotent")
  void boundRules() {
    String atLimit = "x".repeat(AuditFieldLimits.MAX_FIELD_LENGTH);
    assertSame(atLimit, AuditFieldLimits.bound(atLimit));
    assertNull(AuditFieldLimits.bound(null));

    String bounded = AuditFieldLimits.bound(HUGE);
    assertEquals(AuditFieldLimits.MAX_FIELD_LENGTH, bounded.length());
    assertTrue(bounded.endsWith("~(len=" + TWO_MB + ")"), bounded);
    assertTrue(HUGE.startsWith(bounded.substring(0, bounded.indexOf('~'))));
    assertSame(bounded, AuditFieldLimits.bound(bounded), "bounding twice changes nothing");
  }

  @Test
  @DisplayName("bound never splits a surrogate pair")
  void surrogatePairIsKept() {
    // 1024 code units: the cut position falls between the two halves of a pair
    String marker = "~(len=2000)";
    int cut = AuditFieldLimits.MAX_FIELD_LENGTH - marker.length();
    String value = "a".repeat(cut - 1) + "😀" + "b".repeat(2000 - cut - 1);
    assertEquals(2000, value.length());
    String bounded = AuditFieldLimits.bound(value);
    assertFalse(Character.isHighSurrogate(bounded.charAt(bounded.indexOf('~') - 1)), bounded);
    assertTrue(bounded.length() <= AuditFieldLimits.MAX_FIELD_LENGTH);
  }

  @Test
  @DisplayName("records a client fills: every text component is bounded by the constructor")
  void recordsBoundTheirTextComponents() {
    LoginFailed failed = new LoginFailed(T0, HUGE, HUGE, HUGE);
    assertBounded(failed.username());
    assertBounded(failed.clientAddress());
    assertBounded(failed.reason());

    LoginSucceeded succeeded = new LoginSucceeded(T0, HUGE, HUGE, null);
    assertBounded(succeeded.username());
    assertBounded(succeeded.clientAddress());

    BruteForceLimitReached limit = new BruteForceLimitReached(T0, HUGE, HUGE, 5,
        Duration.ofMinutes(15));
    assertBounded(limit.username());
    assertBounded(limit.clientAddress());

    AccessGranted granted = new AccessGranted(T0, HUGE, HUGE);
    assertBounded(granted.subjectId());
    assertBounded(granted.route());

    AccessDenied denied = new AccessDenied(T0, HUGE, HUGE, HUGE);
    assertBounded(denied.subjectId());
    assertBounded(denied.route());
    assertBounded(denied.reason());

    StepUpChallenged stepUp = new StepUpChallenged(T0, HUGE, HUGE, "MFA", HUGE);
    assertBounded(stepUp.subjectId());
    assertBounded(stepUp.route());
    assertBounded(stepUp.reason());

    assertBounded(new SessionStale(T0, "alice", null, HUGE, 0L, 1L).route());
  }

  @Test
  @DisplayName("counter-check: a value within the bound is taken over unchanged, the same instance")
  void ordinaryValuesAreKept() {
    String name = "alice@example.com";
    String route = "/api/documents/42";
    LoginFailed failed = new LoginFailed(T0, name, "127.0.0.1", "Credentials rejected");
    assertSame(name, failed.username());
    AccessDenied denied = new AccessDenied(T0, null, route, "Unauthenticated");
    assertSame(route, denied.route());
  }

  @Test
  @DisplayName("acceptance: a 2 MB user name through ring buffer and logging sink - short line, fields behind it intact")
  void hugeUserNameThroughTheComposite() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    RingBufferAuditSink ring = new RingBufferAuditSink();
    CompositeAuditService audit = new CompositeAuditService(ring, new LoggingAuditSink(logger));

    try (AuditCorrelation.Scope ignored = AuditCorrelation.open("corr-sl007")) {
      audit.publish(new LoginFailed(T0, HUGE, "203.0.113.7", "Credentials rejected"));
    }

    String line = logger.firstMessage();
    assertTrue(line.length() < 4096, "line length " + line.length());
    assertTrue(line.contains("~(len=" + TWO_MB + ")"), line);
    assertTrue(line.endsWith(" client=203.0.113.7 reason=Credentials?rejected ts=" + T0
        + " corr=corr-sl007"), line);
    LoginFailed held = (LoginFailed) ring.query(AuditQuery.all()).getFirst();
    assertEquals(AuditFieldLimits.MAX_FIELD_LENGTH, held.username().length());
  }

  @Test
  @DisplayName("acceptance: the store behind StoreBackedJCustosAuditService holds the bounded route")
  void storeHoldsTheBoundedRoute() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore(10);
    new StoreBackedJCustosAuditService(store)
        .publish(new AccessDenied(T0, null, "/" + "r".repeat(100 * 1024), "Unauthenticated"));

    List<AuditEnvelope> stored = store.query(TenantId.DEFAULT, AuditQuery.all());
    assertEquals(1, stored.size());
    assertBounded(((AccessDenied) stored.getFirst().event()).route());
  }

  @Test
  @DisplayName("sink fallback: an over-long field of any record is cut on the line, ts= follows")
  void sinkBoundsEveryField() {
    // RoleAssigned is filled by an administrator and not bounded by its constructor
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    new LoggingAuditSink(logger).accept(new RoleAssigned(T0, "alice", HUGE, "root"));

    String line = logger.firstMessage();
    assertTrue(line.length() < 2 * AuditFieldLimits.MAX_FIELD_LENGTH, "length " + line.length());
    assertTrue(line.contains("~(len=" + TWO_MB + ") by=root ts=" + T0), line);
  }

  /** Exactly the bound, ending with the marker that names some original length. */
  private static void assertBounded(String value) {
    assertEquals(AuditFieldLimits.MAX_FIELD_LENGTH, value.length());
    assertTrue(value.matches("(?s).*" + java.util.regex.Pattern.quote(
            AuditFieldLimits.TRUNCATION_MARKER_PREFIX) + "\\d+"
            + java.util.regex.Pattern.quote(AuditFieldLimits.TRUNCATION_MARKER_SUFFIX)),
        value.substring(value.length() - 20));
  }
}
