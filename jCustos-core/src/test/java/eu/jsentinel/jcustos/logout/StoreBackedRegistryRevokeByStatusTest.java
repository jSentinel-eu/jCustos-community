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
package eu.jsentinel.jcustos.logout;

import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.InMemorySubjectStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB29 (CWE-613): {@link StoreBackedSubjectSessionRegistry#clearAll(SubjectId) clearAll} and
 * {@link StoreBackedSubjectSessionRegistry#unregister(SubjectId, String) unregister} end a
 * session by status and never delete a record - an existing {@code REVOKED} mark included.
 * Real store, real registry, real logout service, real audit service over a ring buffer.
 */
@DisplayName("SB29: StoreBackedSubjectSessionRegistry revokes by status")
class StoreBackedRegistryRevokeByStatusTest {

  private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");
  private static final SubjectId CAROL = new SubjectId("carol");
  private static final SubjectId BOB = new SubjectId("bob");
  private static final String STOLEN = "sid-carol-stolen";
  private static final String OTHER = "sid-carol-other";
  private static final String BOBS = "sid-bob";

  @Test
  @DisplayName("logout of all sessions keeps both records REVOKED, reports only the active one and audits it once")
  void clearAllRevokesByStatusAndKeepsAnEarlierRevocation() {
    InMemorySessionStore store = new InMemorySessionStore();
    MutableClock clock = new MutableClock(T0);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock);
    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);
    registry.register(BOB, BOBS);
    // the administrator revoked the stolen session by status before the incident response
    store.save(record(store, STOLEN).withStatus(SessionStatus.REVOKED));
    Instant revokedAt = record(store, STOLEN).lastActivityAt();

    RingBufferAuditSink ring = new RingBufferAuditSink();
    SubjectClearingLogoutService<String> service = new SubjectClearingLogoutService<>(
        new InMemorySubjectStore(), String.class, registry, new CompositeAuditService(ring));
    clock.now = T0.plusSeconds(120);

    service.logout(CAROL, LogoutScope.AllSessionsOfSubject);

    assertEquals(SessionStatus.REVOKED, record(store, STOLEN).status(),
        "the earlier revocation must not be removed");
    assertEquals(revokedAt, record(store, STOLEN).lastActivityAt(),
        "an existing REVOKED record is left exactly as it is");
    assertEquals(SessionStatus.REVOKED, record(store, OTHER).status());
    assertEquals(clock.now, record(store, OTHER).lastActivityAt(),
        "the revocation anchors the retention");
    assertTrue(registry.sessionsOf(CAROL).isEmpty());
    assertEquals(SessionStatus.ACTIVE, record(store, BOBS).status());

    List<LogoutPerformed> logouts = ring.query(AuditQuery.ofType(LogoutPerformed.class)).stream()
        .map(LogoutPerformed.class::cast).toList();
    assertEquals(1, logouts.size(), "only the session this call ended is audited: " + logouts);
    assertEquals(SessionRef.of(OTHER), logouts.get(0).sessionId());
    assertEquals("carol", logouts.get(0).subjectId());

    // the return value of clearAll itself: a second call finds nothing left to end
    assertTrue(registry.clearAll(CAROL).isEmpty(), "already revoked ids are not reported again");
  }

  @Test
  @DisplayName("clearAll returns only the ids that were not REVOKED before the call")
  void clearAllReturnsOnlyTheIdsItRevoked() {
    InMemorySessionStore store = new InMemorySessionStore();
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, new MutableClock(T0));
    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);
    store.save(record(store, STOLEN).withStatus(SessionStatus.REVOKED));

    Collection<String> revoked = registry.clearAll(CAROL);

    assertEquals(List.of(OTHER), List.copyOf(revoked));
  }

  @Test
  @DisplayName("register after the logout of all sessions does not revive either id")
  void registerAfterClearAllDoesNotRevive() {
    InMemorySessionStore store = new InMemorySessionStore();
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, new MutableClock(T0));
    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);
    store.save(record(store, STOLEN).withStatus(SessionStatus.REVOKED));
    registry.clearAll(CAROL);

    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);

    assertEquals(SessionStatus.REVOKED, record(store, STOLEN).status());
    assertEquals(SessionStatus.REVOKED, record(store, OTHER).status());
    assertTrue(registry.sessionsOf(CAROL).isEmpty());
  }

  @Test
  @DisplayName("clearAll turns an EXPIRED record into REVOKED, so register cannot replace it with a fresh ACTIVE one")
  void clearAllRevokesAnExpiredRecord() {
    InMemorySessionStore store = new InMemorySessionStore();
    MutableClock clock = new MutableClock(T0);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock);
    registry.register(CAROL, OTHER);
    store.save(record(store, OTHER).withStatus(SessionStatus.EXPIRED));
    clock.now = T0.plusSeconds(60);

    Collection<String> revoked = registry.clearAll(CAROL);

    assertEquals(List.of(OTHER), List.copyOf(revoked),
        "an EXPIRED record is not refused by the adapters, so this call ends it");
    assertEquals(SessionStatus.REVOKED, record(store, OTHER).status());
    assertEquals(clock.now, record(store, OTHER).lastActivityAt());
    registry.register(CAROL, OTHER);
    assertEquals(SessionStatus.REVOKED, record(store, OTHER).status(),
        "the EXPIRED-replacement branch of register must not bring the id back");
  }

  @Test
  @DisplayName("unregister keeps the record as REVOKED, and register with the same id does not revive it")
  void unregisterRevokesByStatus() {
    InMemorySessionStore store = new InMemorySessionStore();
    MutableClock clock = new MutableClock(T0);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock);
    registry.register(CAROL, OTHER);
    clock.now = T0.plusSeconds(30);

    registry.unregister(CAROL, OTHER);

    SessionRecord kept = record(store, OTHER);
    assertEquals(SessionStatus.REVOKED, kept.status(), "a revocation is a record, not a deletion");
    assertEquals(clock.now, kept.lastActivityAt());

    registry.register(CAROL, OTHER);
    assertEquals(SessionStatus.REVOKED, record(store, OTHER).status());
    assertTrue(registry.sessionsOf(CAROL).isEmpty());
  }

  @Test
  @DisplayName("unregister on a REVOKED id leaves the record and its lastActivityAt untouched")
  void unregisterOnRevokedIsANoOp() {
    InMemorySessionStore store = new InMemorySessionStore();
    MutableClock clock = new MutableClock(T0);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock);
    registry.register(CAROL, STOLEN);
    SessionRecord revoked = record(store, STOLEN).withStatus(SessionStatus.REVOKED);
    store.save(revoked);
    clock.now = T0.plus(Duration.ofDays(3));

    registry.unregister(CAROL, STOLEN);

    assertEquals(revoked, record(store, STOLEN),
        "the retention anchor of an existing revocation must not move");
  }

  @Test
  @DisplayName("unregister by another subject neither revokes nor deletes the record")
  void unregisterByForeignSubjectIsANoOp() {
    InMemorySessionStore store = new InMemorySessionStore();
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, new MutableClock(T0));
    registry.register(CAROL, OTHER);

    registry.unregister(BOB, OTHER);
    registry.unregister(BOB, "sid-unknown");

    assertEquals(SessionStatus.ACTIVE, record(store, OTHER).status());
    assertTrue(store.findById(new SessionId("sid-unknown")).isEmpty());
  }

  @Test
  @DisplayName("the retention sweep of SweepingSessionStore removes the REVOKED record after the retention window and the absolute lifetime, not before")
  void retentionSweepRemovesTheRevokedRecord() {
    InMemorySessionStore inner = new InMemorySessionStore();
    MutableClock clock = new MutableClock(T0);
    Duration retention = Duration.ofDays(30);
    TimeoutSessionPolicy<Object> policy = new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofDays(365), Duration.ofDays(400), false, "/login"),
        clock, null);
    SessionStore store = new SweepingSessionStore(inner, policy, retention, clock,
        new CompositeAuditService(new RingBufferAuditSink()));
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock);
    registry.register(CAROL, OTHER);
    clock.now = T0.plus(Duration.ofHours(1));
    registry.clearAll(CAROL);
    Instant revokedAt = clock.now;

    clock.now = revokedAt.plus(retention).minusSeconds(1);
    assertEquals(SessionStatus.REVOKED, record(store, OTHER).status(),
        "the REVOKED record stays until the retention window has passed");

    // SC080: past the retention the mark stays while the session's absolute lifetime (400 days)
    // is not over - a node that never saw the session would serve its token again
    clock.now = revokedAt.plus(retention).plusSeconds(1);
    assertEquals(SessionStatus.REVOKED, record(store, OTHER).status(),
        "the REVOKED record stays until the absolute lifetime has passed");

    clock.now = T0.plus(Duration.ofDays(400)).plusSeconds(1);
    assertTrue(store.findById(new SessionId(OTHER)).isEmpty(),
        "the retention sweep removes the terminal record");
    assertTrue(inner.findById(new SessionId(OTHER)).isEmpty(), "and deletes it from the store");
  }

  private static SessionRecord record(SessionStore store, String sessionId) {
    return store.findById(new SessionId(sessionId))
        .orElseThrow(() -> new AssertionError("record " + sessionId + " must still exist"));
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
