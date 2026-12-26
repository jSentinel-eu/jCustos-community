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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL008 (CWE-778, CWE-770): the ring buffer behind audit queries keeps administrative changes
 * apart from request-driven noise, counts what it evicts and says so. Until 00.87.00 256 refused
 * logins removed an earlier {@link RoleAssigned} from the view without any trace. Real
 * {@link RingBufferAuditSink} and {@link CompositeAuditService}; the eviction warning is read
 * through the recording SLF4J logger of the test tree. No mocks.
 */
@DisplayName("RingBufferAuditSink - privileged events kept, eviction counted (SL008)")
class RingBufferAuditSinkEvictionTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");

  @Test
  @DisplayName("acceptance 1+2: one RoleAssigned, then 10 000 LoginFailed - the RoleAssigned stays, eviction counted")
  void privilegedEventSurvivesTheNoise() {
    RingBufferAuditSink ring = new RingBufferAuditSink();
    CompositeAuditService audit = new CompositeAuditService(ring);
    RoleAssigned role = new RoleAssigned(T0, "mallory", "ROLE_ADMIN", "mallory");
    audit.publish(role);
    int noise = 10_000;
    for (int i = 0; i < noise; i++) {
      audit.publish(new LoginFailed(T0.plusMillis(i + 1), "user-" + i, "203.0.113.9",
          "Credentials rejected"));
    }

    assertEquals(noise - RingBufferAuditSink.DEFAULT_CAPACITY, ring.evictedCount());
    // the latest evicted LoginFailed is number noise - capacity - 1, at T0 + (noise - capacity) ms
    assertEquals(Optional.of(T0.plusMillis(noise - RingBufferAuditSink.DEFAULT_CAPACITY)),
        ring.evictedUpTo());
    List<AuditEvent> roles = audit.query(AuditQuery.ofType(RoleAssigned.class));
    assertEquals(List.of(role), roles);
    assertEquals(RingBufferAuditSink.DEFAULT_CAPACITY + 1, ring.size());
  }

  @Test
  @DisplayName("query merges both buffers in arrival order, oldest first")
  void queryMergesInArrivalOrder() {
    RingBufferAuditSink ring = new RingBufferAuditSink(3, 2);
    LoginFailed f1 = failed(1);
    RoleAssigned r1 = new RoleAssigned(T0.plusSeconds(2), "alice", "ADMIN", "root");
    LoginFailed f2 = failed(3);
    UserCreated u1 = new UserCreated(T0.plusSeconds(4), "bob", "USER", "root");
    LoginFailed f3 = failed(5);
    List.of(f1, r1, f2, u1, f3).forEach(ring::accept);

    assertEquals(List.of(f1, r1, f2, u1, f3), ring.query(AuditQuery.all()));
    assertEquals(List.of(f1, r1), ring.query(new AuditQuery(Set.of(), null, null, null, 2)));
    assertEquals(0L, ring.evictedCount());
    assertEquals(Optional.empty(), ring.evictedUpTo());
  }

  @Test
  @DisplayName("each buffer evicts on its own; the privileged one only for privileged events")
  void buffersEvictIndependently() {
    RingBufferAuditSink ring = new RingBufferAuditSink(2, 1);
    RoleAssigned first = new RoleAssigned(T0, "alice", "ADMIN", "root");
    RoleRevoked second = new RoleRevoked(T0.plusSeconds(1), "alice", "ADMIN", "root");
    ring.accept(first);
    ring.accept(second);
    assertEquals(1L, ring.evictedCount());
    assertEquals(Optional.of(T0), ring.evictedUpTo());
    assertEquals(List.of(second), ring.query(AuditQuery.all()));

    ring.accept(failed(2));
    ring.accept(failed(3));
    assertEquals(1L, ring.evictedCount(), "ordinary events fill their own slots first");
    ring.accept(failed(4));
    assertEquals(2L, ring.evictedCount());
    assertTrue(ring.query(AuditQuery.all()).contains(second));
  }

  @Test
  @DisplayName("privileged: administrative changes only - not SessionInvalidated, not LoginFailed")
  void privilegedClassification() {
    assertTrue(RingBufferAuditSink.isPrivileged(new RoleAssigned(T0, "a", "R", "b")));
    assertTrue(RingBufferAuditSink.isPrivileged(new RoleRevoked(T0, "a", "R", "b")));
    assertTrue(RingBufferAuditSink.isPrivileged(new UserCreated(T0, "a", "R", "b")));
    assertTrue(RingBufferAuditSink.isPrivileged(new UserDeleted(T0, "a", "b")));
    assertTrue(RingBufferAuditSink.isPrivileged(new BootstrapAdminCreated(T0, "a", null)));
    assertTrue(RingBufferAuditSink.isPrivileged(new BootstrapStateReset(T0, "acme", true)));
    assertTrue(RingBufferAuditSink.isPrivileged(new CredentialStatusChanged(T0, "a",
        eu.jsentinel.jcustos.credential.store.CredentialStatus.ACTIVE,
        eu.jsentinel.jcustos.credential.store.CredentialStatus.MUST_CHANGE, "INC-1")));
    // every sign-in rotates the session: a signed-in client could flush a protected buffer
    assertFalse(RingBufferAuditSink.isPrivileged(
        new SessionInvalidated(T0, "a", "sid", "Rotation")));
    assertFalse(RingBufferAuditSink.isPrivileged(failed(0)));
    assertFalse(RingBufferAuditSink.isPrivileged(new AccessDenied(T0, null, "/x", "r")));
  }

  @Test
  @DisplayName("clear resets the counter; capacities are validated")
  void clearAndValidation() {
    RingBufferAuditSink ring = new RingBufferAuditSink(1, 1);
    ring.accept(failed(0));
    ring.accept(failed(1));
    assertEquals(1L, ring.evictedCount());
    ring.clear();
    assertEquals(0L, ring.evictedCount());
    assertEquals(Optional.empty(), ring.evictedUpTo());
    assertEquals(0, ring.size());
    assertThrows(IllegalArgumentException.class, () -> new RingBufferAuditSink(1, 0));
    assertEquals(RingBufferAuditSink.DEFAULT_PRIVILEGED_CAPACITY,
        new RingBufferAuditSink(5).privilegedCapacity());
  }

  @Test
  @DisplayName("audit/ring-buffer-evicting: once at the first eviction, then at most once per interval, no field value")
  void evictionWarningIsThrottled() {
    AtomicLong nanos = new AtomicLong(1_000L);
    RecordingRingBuffer recording = new RecordingRingBuffer(2, 2, nanos);
    RingBufferAuditSink ring = recording.sink;

    ring.accept(failed(0));
    ring.accept(failed(1));
    assertTrue(recording.warnings().isEmpty(), "no warning before the first eviction");
    for (int i = 2; i < 50; i++) {
      ring.accept(new LoginFailed(T0.plusSeconds(i), "secret-user-" + i, "198.51.100.77",
          "Credentials rejected"));
    }
    List<String> warnings = recording.warnings();
    assertEquals(1, warnings.size(), warnings.toString());
    String warning = warnings.getFirst();
    assertTrue(warning.startsWith(RingBufferAuditSink.EVICTING_CODE + ":"), warning);
    assertFalse(warning.contains("secret-user"), warning);
    assertFalse(warning.contains("198.51.100.77"), warning);

    nanos.addAndGet(RingBufferAuditSink.EVICTION_WARNING_INTERVAL.toNanos());
    ring.accept(failed(60));
    assertEquals(2, recording.warnings().size());
    assertTrue(recording.warnings().get(1).contains("(49 evicted so far)"),
        recording.warnings().get(1));
  }

  @Test
  @DisplayName("the default composite exposes the counter through ringBuffer()")
  void defaultCompositeExposesTheCounter() {
    DefaultCompositeAuditService audit = new DefaultCompositeAuditService();
    RoleAssigned role = new RoleAssigned(T0, "mallory", "ROLE_ADMIN", "mallory");
    audit.publish(role);
    for (int i = 0; i < 300; i++) {
      audit.publish(failed(i + 1));
    }
    assertEquals(300 - RingBufferAuditSink.DEFAULT_CAPACITY, audit.ringBuffer().evictedCount());
    assertSame(role, audit.query(AuditQuery.ofType(RoleAssigned.class)).getFirst());
  }

  private static LoginFailed failed(int second) {
    return new LoginFailed(T0.plusSeconds(second), "user", "203.0.113.9", "Credentials rejected");
  }

  /** A ring buffer whose framework logger is the recording SLF4J logger of the test tree. */
  private static final class RecordingRingBuffer {
    private final RecordingSlf4jLogger logger = new RecordingSlf4jLogger("ring-buffer-test");
    private final RingBufferAuditSink sink;

    RecordingRingBuffer(int capacity, int privilegedCapacity, AtomicLong nanos) {
      this.sink = new RingBufferAuditSink(capacity, privilegedCapacity, nanos::get, logger);
    }

    List<String> warnings() {
      List<String> out = new ArrayList<>();
      for (int i = 0; i < logger.messages.size(); i++) {
        if (logger.levels.get(i) == Level.WARN) {
          out.add(logger.messages.get(i));
        }
      }
      return out;
    }
  }
}
