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

import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB71 (CWE-684): no jCustos adapter advances a record's {@code lastActivityAt} while the
 * session is in use, so {@link SweepingSessionStore} must not judge the idle timeout from it.
 * Until 00.85.00 every record of a session in continuous use was persisted as
 * {@code EXPIRED} one idle timeout after the login and audited as
 * {@code SessionExpired(IdleTimeout)}. Real store, real registry, real
 * {@link TimeoutSessionPolicy}, real audit service over a ring buffer, an adjustable clock.
 */
@DisplayName("SB71: SweepingSessionStore sweeps the absolute lifetime, not a stale idle instant")
class SweepingSessionStoreIdleTest {

  private static final Instant T0 = Instant.parse("2026-12-01T08:00:00Z");
  private static final SubjectId ALICE = new SubjectId("alice");
  private static final String SID = "sid-alice";
  private static final Duration RETENTION = Duration.ofDays(30);

  /** One wiring: raw store, sweeping decorator, registry over the decorator, audit ring. */
  private static final class Fixture {
    final MutableClock clock = new MutableClock(T0);
    final InMemorySessionStore inner = new InMemorySessionStore();
    final RingBufferAuditSink ring = new RingBufferAuditSink();
    final SweepingSessionStore store;
    final StoreBackedSubjectSessionRegistry registry;

    Fixture(boolean recordIdleExpiry) {
      this(recordIdleExpiry, null);
    }

    Fixture(boolean recordIdleExpiry, SessionPolicy<?> customPolicy) {
      CompositeAuditService audit = new CompositeAuditService(ring);
      SessionPolicy<?> policy = customPolicy != null
          ? customPolicy
          : new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults("/login"), clock, audit);
      this.store = recordIdleExpiry
          ? SweepingSessionStore.withRecordIdleExpiry(inner, policy, RETENTION, clock, audit)
          : new SweepingSessionStore(inner, policy, RETENTION, clock, audit);
      this.registry = new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock);
      registry.register(ALICE, SID);
    }

    SessionStatus rawStatus() {
      return inner.findById(new SessionId(SID)).orElseThrow().status();
    }

    List<SessionExpired> expiredEvents() {
      return ring.query(AuditQuery.ofType(SessionExpired.class)).stream()
          .map(SessionExpired.class::cast)
          .toList();
    }
  }

  @Test
  @DisplayName("31 minutes after the login an untouched record stays ACTIVE on every read path, unaudited")
  void noIdleExpiryFromTheRecordByDefault() {
    Fixture f = new Fixture(false);
    f.clock.now = T0.plus(Duration.ofMinutes(31));

    assertEquals(SessionStatus.ACTIVE, f.store.findById(new SessionId(SID)).orElseThrow().status());
    assertEquals(SessionStatus.ACTIVE,
        f.store.findBySubject(TenantId.DEFAULT, ALICE).getFirst().status());
    assertEquals(SessionStatus.ACTIVE, f.store.findAll().getFirst().status());
    assertEquals(SessionStatus.ACTIVE, f.rawStatus(), "nothing was written to the store");
    assertEquals(T0, f.inner.findById(new SessionId(SID)).orElseThrow().lastActivityAt(),
        "the record is left exactly as the login wrote it");
    assertTrue(f.expiredEvents().isEmpty(), "no false SessionExpired(IdleTimeout): " + f.expiredEvents());
    assertTrue(f.registry.sessionsOf(ALICE).contains(SID),
        "the live session stays in the inventory");
  }

  @Test
  @DisplayName("past the absolute lifetime the first read expires the record, audited exactly once")
  void absoluteLifetimeStillExpires() {
    Fixture f = new Fixture(false);
    f.clock.now = T0.plus(Duration.ofHours(12)).plusSeconds(1);

    assertEquals(SessionStatus.EXPIRED, f.store.findById(new SessionId(SID)).orElseThrow().status());
    assertEquals(SessionStatus.EXPIRED, f.rawStatus(), "the transition is persisted");
    f.store.findAll();

    List<SessionExpired> events = f.expiredEvents();
    assertEquals(1, events.size(), "one event, the second read audits nothing: " + events);
    assertEquals(SessionExpired.REASON_ABSOLUTE_LIFETIME, events.getFirst().reason());
    assertTrue(f.registry.sessionsOf(ALICE).isEmpty());
  }

  @Test
  @DisplayName("a policy that checks the idle timeout first still ends the record by the absolute lifetime")
  void reversedPolicyOrderStillReportsAbsoluteLifetime() {
    MutableClock policyClock = new MutableClock(T0);
    Fixture f = new Fixture(false, new IdleFirstPolicy(policyClock));
    f.clock.now = T0.plus(Duration.ofHours(12)).plusSeconds(1);
    policyClock.now = f.clock.now;

    assertEquals(SessionStatus.EXPIRED, f.store.findAll().getFirst().status());
    List<SessionExpired> events = f.expiredEvents();
    assertEquals(1, events.size(), events.toString());
    assertEquals(SessionExpired.REASON_ABSOLUTE_LIFETIME, events.getFirst().reason(),
        "the sweep must not depend on the order the policy checks its limits in");
  }

  @Test
  @DisplayName("a policy that calls an activity at the read instant idle is not trusted with the record")
  void misbehavingIdlePolicyLeavesTheRecordAlone() {
    SessionPolicy<Object> alwaysIdle = new SessionPolicy<>() {
      @Override
      public SessionDecision beforeNavigation(SessionContext<Object> context) {
        return SessionDecision.Continue.INSTANCE;
      }

      @Override
      public SessionPolicyDecision evaluate(SessionMetadata metadata) {
        return SessionPolicyDecision.idleTimeout();
      }
    };
    Fixture f = new Fixture(false, alwaysIdle);
    f.clock.now = T0.plus(Duration.ofMinutes(31));

    assertEquals(SessionStatus.ACTIVE, f.store.findAll().getFirst().status());
    assertEquals(SessionStatus.ACTIVE, f.rawStatus());
    assertTrue(f.expiredEvents().isEmpty(), f.expiredEvents().toString());
  }

  @Test
  @DisplayName("withRecordIdleExpiry keeps the record-based idle sweep, and an advanced lastActivityAt keeps it ACTIVE")
  void recordIdleExpiryOptIn() {
    Fixture stale = new Fixture(true);
    stale.clock.now = T0.plus(Duration.ofMinutes(31));

    assertEquals(SessionStatus.EXPIRED, stale.store.findById(new SessionId(SID)).orElseThrow().status());
    assertEquals(SessionStatus.EXPIRED, stale.rawStatus());
    assertEquals(List.of(SessionExpired.REASON_IDLE_TIMEOUT),
        stale.expiredEvents().stream().map(SessionExpired::reason).toList());

    Fixture touched = new Fixture(true);
    touched.clock.now = T0.plus(Duration.ofMinutes(20));
    SessionRecord record = touched.inner.findById(new SessionId(SID)).orElseThrow();
    touched.store.save(record.withLastActivityAt(touched.clock.now));
    touched.clock.now = T0.plus(Duration.ofMinutes(31));

    assertEquals(SessionStatus.ACTIVE, touched.store.findAll().getFirst().status(),
        "an application that saves its activity keeps the session ACTIVE");
    assertTrue(touched.expiredEvents().isEmpty(), touched.expiredEvents().toString());
  }

  @Test
  @DisplayName("the retention sweep of terminal records is unchanged")
  void terminalRetentionUnchanged() {
    Fixture f = new Fixture(false);
    f.clock.now = T0.plus(Duration.ofHours(1));
    f.registry.clearAll(ALICE);
    assertEquals(SessionStatus.REVOKED, f.rawStatus());

    f.clock.now = T0.plus(Duration.ofHours(1)).plus(RETENTION).plusSeconds(1);

    assertTrue(f.store.findAll().isEmpty(), "the REVOKED record is purged after the retention");
    assertTrue(f.inner.findById(new SessionId(SID)).isEmpty());
  }

  /** A real policy written after the contract that checks the idle timeout before the lifetime. */
  private static final class IdleFirstPolicy implements SessionPolicy<Object> {
    private final Clock clock;

    IdleFirstPolicy(Clock clock) {
      this.clock = Objects.requireNonNull(clock);
    }

    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      return SessionDecision.Continue.INSTANCE;
    }

    @Override
    public SessionPolicyDecision evaluate(SessionMetadata metadata) {
      Instant now = clock.instant();
      if (now.isAfter(metadata.lastActivityAt().plus(Duration.ofMinutes(30)))) {
        return SessionPolicyDecision.idleTimeout();
      }
      if (now.isAfter(metadata.createdAt().plus(Duration.ofHours(12)))) {
        return SessionPolicyDecision.absoluteLifetimeExceeded();
      }
      return SessionPolicyDecision.active();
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
