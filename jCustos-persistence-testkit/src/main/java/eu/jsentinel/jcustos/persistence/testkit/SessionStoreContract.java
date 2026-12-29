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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every {@link SessionStore} implementation must satisfy.
 *
 * <p>Capacity (SB89, since 00.85.00): a store whose number of records is bounded must not
 * evict a {@link SessionStatus#REVOKED} record within its retention to make room, because
 * that record is what tells every node that the session is over (JS-SEC-131, CWE-613). The
 * tests whose name starts with {@code SB89} build a small store through
 * {@link #newBoundedStore(int)}: at the bound an {@link SessionStatus#EXPIRED} record makes
 * room first, then the oldest {@link SessionStatus#ACTIVE} one; a revoked record stays,
 * however old; a store full of revoked records refuses a new session with an exception and
 * still updates the records it holds. A store that evicts its oldest record whatever its
 * status fails them. Every binding declares its bound; an unbounded store returns
 * {@code Optional.empty()}. The SB89 cases write records created at the current instant, so
 * the earlier end of a retention since 00.87.00 (SC110: a revocation whose session is past its
 * absolute lifetime and {@code SessionEvictionOrder.REVOKED_GRACE} may make room) does not
 * touch them.
 *
 * <p>Restart (SL199, since 00.87.00): {@code sl199RevocationSurvivesARestart} restarts the
 * store with {@link #reopen(SessionStore)}: a revoked session is not active again, a deleted one
 * stays deleted and an active one is still there. A durable store overrides {@code reopen}, a
 * store that lives as long as its process {@link #processScoped()}; a binding that does neither
 * fails it (see {@link StoreRestart}).</p>
 */
@DisplayName("SessionStore — contract")
public interface SessionStoreContract {

  /**
   * @return a fresh, empty {@code SessionStore}
   */
  SessionStore newStore();

  /**
   * A fresh, empty store of the kind under test that holds at most {@code maxRecords}
   * records, for the capacity tests (SB89). A store without a bound returns
   * {@code Optional.empty()}, which skips them as "store declared unbounded via
   * newBoundedStore(int)".
   *
   * <p>The tests write records whose {@code lastActivityAt} is the current wall-clock time;
   * a store that judges the retention of revoked records against a clock of its own must
   * keep them. The default fails the capacity tests with a message that asks the binding to
   * override this method.</p>
   *
   * @param maxRecords the bound; the contract asks for a small one
   * @return the store; empty for a store whose records are not bounded
   * @since 00.85.00
   */
  default Optional<SessionStore> newBoundedStore(int maxRecords) {
    return StoreBound.undeclared();
  }

  /**
   * Builds a sample session record.
   *
   * @param sid     session id
   * @param subject subject username
   * @param tenant  tenant scope
   * @return new {@code SessionRecord} in {@link SessionStatus#ACTIVE}
   */
  default SessionRecord sampleSession(String sid, String subject, TenantId tenant) {
    Instant now = Instant.parse("2026-01-01T00:00:00Z");
    return new SessionRecord(
        new SessionId(sid),
        new SubjectId(subject),
        tenant,
        now,
        now,
        JCustosVersion.INITIAL,
        SessionStatus.ACTIVE);
  }

  @Test
  @DisplayName("save persists a record that findById can retrieve")
  default void saveAndFind() {
    SessionStore store = newStore();
    SessionRecord record = sampleSession("sid-1", "alice", TenantId.DEFAULT);
    store.save(record);
    assertEquals(Optional.of(record), store.findById(new SessionId("sid-1")));
  }

  @Test
  @DisplayName("rekey moves the record to the surviving session id and drops the old one (JS-SEC-060)")
  default void rekeyMovesRecord() {
    SessionStore store = newStore();
    SessionRecord record = sampleSession("sid-old", "alice", TenantId.DEFAULT);
    store.save(record);

    assertTrue(store.rekey(new SessionId("sid-old"), new SessionId("sid-new")));

    assertEquals(Optional.empty(), store.findById(new SessionId("sid-old")), "old id must be gone");
    SessionRecord moved = store.findById(new SessionId("sid-new")).orElseThrow();
    assertEquals(record.subjectId(), moved.subjectId());
    assertEquals(record.createdAt(), moved.createdAt());
    assertEquals(record.status(), moved.status());
    assertEquals(1, store.findBySubject(TenantId.DEFAULT, new SubjectId("alice")).size(),
        "exactly one record must remain for the subject");

    assertFalse(store.rekey(new SessionId("missing"), new SessionId("sid-x")), "nothing to move");
    assertTrue(store.rekey(new SessionId("sid-new"), new SessionId("sid-new")), "same id is a no-op success");
    assertThrows(NullPointerException.class, () -> store.rekey(null, new SessionId("x")));
    assertThrows(NullPointerException.class, () -> store.rekey(new SessionId("x"), null));
  }

  @Test
  @DisplayName("save upserts on the SessionId")
  default void saveUpserts() {
    SessionStore store = newStore();
    SessionRecord first = sampleSession("sid-1", "alice", TenantId.DEFAULT);
    store.save(first);
    SessionRecord second = first.withStatus(SessionStatus.REVOKED);
    store.save(second);
    assertEquals(Optional.of(second), store.findById(new SessionId("sid-1")));
  }

  @Test
  @DisplayName("findById on an unknown id returns empty")
  default void findByIdMissing() {
    SessionStore store = newStore();
    assertTrue(store.findById(new SessionId("nope")).isEmpty());
  }

  @Test
  @DisplayName("save and findById reject null")
  default void saveFindRejectNulls() {
    SessionStore store = newStore();
    assertThrows(NullPointerException.class, () -> store.save(null));
    assertThrows(NullPointerException.class, () -> store.findById(null));
  }

  @Test
  @DisplayName("findBySubject returns every session of (tenant, subject) in insertion order")
  default void findBySubjectInsertionOrder() {
    SessionStore store = newStore();
    SessionRecord first = sampleSession("sid-1", "alice", TenantId.DEFAULT);
    SessionRecord second = sampleSession("sid-2", "alice", TenantId.DEFAULT);
    SessionRecord other = sampleSession("sid-3", "bob", TenantId.DEFAULT);
    store.save(first);
    store.save(second);
    store.save(other);

    assertEquals(List.of(first, second),
        store.findBySubject(TenantId.DEFAULT, new SubjectId("alice")));
  }

  @Test
  @DisplayName("findBySubject is tenant-scoped")
  default void findBySubjectIsTenantScoped() {
    SessionStore store = newStore();
    TenantId acme = new TenantId("acme");
    store.save(sampleSession("sid-1", "alice", TenantId.DEFAULT));
    SessionRecord acmeSession = sampleSession("sid-2", "alice", acme);
    store.save(acmeSession);

    assertEquals(List.of(acmeSession),
        store.findBySubject(acme, new SubjectId("alice")));
  }

  @Test
  @DisplayName("findBySubject includes every status, not just ACTIVE")
  default void findBySubjectIncludesAllStatuses() {
    SessionStore store = newStore();
    SessionRecord active = sampleSession("sid-1", "alice", TenantId.DEFAULT);
    SessionRecord revoked = sampleSession("sid-2", "alice", TenantId.DEFAULT)
        .withStatus(SessionStatus.REVOKED);
    store.save(active);
    store.save(revoked);

    List<SessionRecord> alice =
        store.findBySubject(TenantId.DEFAULT, new SubjectId("alice"));

    assertEquals(2, alice.size());
    assertTrue(alice.contains(revoked));
  }

  @Test
  @DisplayName("findBySubject returns an immutable empty list when nothing matches")
  default void findBySubjectEmptyImmutable() {
    SessionStore store = newStore();
    List<SessionRecord> empty =
        store.findBySubject(TenantId.DEFAULT, new SubjectId("ghost"));
    assertTrue(empty.isEmpty());
    assertThrows(UnsupportedOperationException.class,
        () -> empty.add(sampleSession("x", "ghost", TenantId.DEFAULT)));
  }

  @Test
  @DisplayName("findBySubject rejects null")
  default void findBySubjectRejectsNulls() {
    SessionStore store = newStore();
    assertThrows(NullPointerException.class,
        () -> store.findBySubject(null, new SubjectId("alice")));
    assertThrows(NullPointerException.class,
        () -> store.findBySubject(TenantId.DEFAULT, null));
  }

  @Test
  @DisplayName("SC019 findByTenant returns only that tenant's records, every status, in insertion order")
  default void findByTenantReturnsOnlyThatTenant() {
    SessionStore store = newStore();
    TenantId acme = new TenantId("acme");
    TenantId globex = new TenantId("globex");
    SessionRecord first = sampleSession("sid-1", "alice", acme);
    SessionRecord other = sampleSession("sid-2", "mallory", globex);
    SessionRecord revoked = sampleSession("sid-3", "bob", acme).withStatus(SessionStatus.REVOKED);
    store.save(first);
    store.save(other);
    store.save(revoked);

    assertEquals(List.of(first, revoked), store.findByTenant(acme));
    assertEquals(List.of(other), store.findByTenant(globex));
    List<SessionRecord> none = store.findByTenant(new TenantId("initech"));
    assertTrue(none.isEmpty());
    assertThrows(UnsupportedOperationException.class, () -> none.add(first));
    assertThrows(NullPointerException.class, () -> store.findByTenant(null));
  }

  @Test
  @DisplayName("delete removes the record and returns true; unknown id returns false")
  default void deleteLifecycle() {
    SessionStore store = newStore();
    store.save(sampleSession("sid-1", "alice", TenantId.DEFAULT));
    assertTrue(store.delete(new SessionId("sid-1")));
    assertTrue(store.findById(new SessionId("sid-1")).isEmpty());
    assertFalse(store.delete(new SessionId("ghost")));
  }

  @Test
  @DisplayName("delete rejects null")
  default void deleteRejectsNull() {
    SessionStore store = newStore();
    assertThrows(NullPointerException.class, () -> store.delete(null));
  }

  // ── capacity (SB89, since 00.85.00) ────────────────────────────────

  /**
   * A record of {@code alice} for the capacity tests, last active now - well within the
   * retention a store keeps revoked records for.
   */
  private static SessionRecord recentSession(String sid, SessionStatus status) {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return new SessionRecord(new SessionId(sid), new SubjectId("alice"), TenantId.DEFAULT,
        now, now, JCustosVersion.INITIAL, status);
  }

  private static boolean holds(SessionStore store, String sid) {
    return store.findById(new SessionId(sid)).isPresent();
  }

  @Test
  @DisplayName("SB89 (JS-SEC-131): at the bound the oldest ACTIVE record makes room - a REVOKED record stays, although it is the oldest")
  default void revokedRecordSurvivesTheBound() {
    SessionStore store = StoreBound.requireBounded(newBoundedStore(3));
    store.save(recentSession("revoked", SessionStatus.REVOKED));
    store.save(recentSession("a1", SessionStatus.ACTIVE));
    store.save(recentSession("a2", SessionStatus.ACTIVE));

    store.save(recentSession("a3", SessionStatus.ACTIVE));
    store.save(recentSession("a4", SessionStatus.ACTIVE));

    SessionRecord revoked = store.findById(new SessionId("revoked")).orElseThrow(
        () -> new AssertionError("the revocation was evicted to make room for a new session"));
    assertEquals(SessionStatus.REVOKED, revoked.status());
    assertTrue(holds(store, "a3") && holds(store, "a4"), "the new sessions are stored");
    assertFalse(holds(store, "a1") || holds(store, "a2"),
        "the oldest active records made room - the store holds at most 3");
  }

  @Test
  @DisplayName("SB89 (JS-SEC-131): at the bound an EXPIRED record makes room before any ACTIVE one, a REVOKED record stays")
  default void expiredRecordMakesRoomFirst() {
    SessionStore store = StoreBound.requireBounded(newBoundedStore(3));
    store.save(recentSession("a0", SessionStatus.ACTIVE));
    store.save(recentSession("expired", SessionStatus.EXPIRED));
    store.save(recentSession("revoked", SessionStatus.REVOKED));

    store.save(recentSession("new", SessionStatus.ACTIVE));

    assertFalse(holds(store, "expired"), "the expired record made room");
    assertTrue(holds(store, "a0"), "the active record stays while an expired one can go");
    assertTrue(holds(store, "revoked"), "the revocation stays");
    assertTrue(holds(store, "new"), "the new session is stored");
  }

  @Test
  @DisplayName("SB89 (JS-SEC-131): a store full of REVOKED records refuses a new session, keeps every revocation and still updates the records it holds")
  default void storeFullOfRevokedRecordsRefuses() {
    SessionStore store = StoreBound.requireBounded(newBoundedStore(2));
    SessionRecord first = recentSession("r1", SessionStatus.REVOKED);
    store.save(first);
    store.save(recentSession("r2", SessionStatus.REVOKED));

    assertThrows(RuntimeException.class,
        () -> store.save(recentSession("new", SessionStatus.ACTIVE)),
        "a store full of revocations must refuse a new session, not evict a revocation");

    assertFalse(holds(store, "new"), "nothing was added");
    assertEquals(SessionStatus.REVOKED,
        store.findById(new SessionId("r1")).orElseThrow().status(), "r1 is still revoked");
    assertEquals(SessionStatus.REVOKED,
        store.findById(new SessionId("r2")).orElseThrow().status(), "r2 is still revoked");
    // a known session is updated in place, the bound does not stand in the way
    SessionRecord touched = first.withLastActivityAt(first.lastActivityAt().plusSeconds(5));
    store.save(touched);
    assertEquals(Optional.of(touched), store.findById(new SessionId("r1")));
  }

  // ── SL199: restart (the SB90 pattern) ─────────────────────────────────

  /**
   * The store after a restart, for the restart tests of SL199 (since 00.87.00); see
   * {@link StoreRestart}. A durable store closes {@code store} and returns a new instance over
   * the same storage; a store that lives as long as its process overrides
   * {@link #processScoped()} instead. A binding that does neither fails the restart tests with
   * {@link StoreRestart#UNDECLARED}.
   *
   * @param store the store the test wrote to
   * @return the restarted store
   * @since 00.87.00
   */
  default SessionStore reopen(SessionStore store) {
    return store;
  }

  /**
   * @return {@code true} for a store that lives as long as its process, whose restart tests then
   *     read from the same instance; {@code false} (the default) for a durable store
   * @since 00.87.00
   */
  default boolean processScoped() {
    return false;
  }

  @Test
  @DisplayName("SL199: a revoked session stays revoked and a deleted one deleted after a restart")
  default void sl199RevocationSurvivesARestart() {
    SessionStore store = newStore();
    SessionRecord active = sampleSession("sid-active", "alice", TenantId.DEFAULT);
    SessionRecord revoked = sampleSession("sid-revoked", "alice", TenantId.DEFAULT);
    SessionRecord deleted = sampleSession("sid-deleted", "alice", TenantId.DEFAULT);
    store.save(active);
    store.save(revoked);
    store.save(deleted);
    store.save(revoked.withStatus(SessionStatus.REVOKED));
    assertTrue(store.delete(deleted.sessionId()));

    SessionStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertNotEquals(Optional.of(SessionStatus.ACTIVE),
        restarted.findById(revoked.sessionId()).map(SessionRecord::status),
        "a revoked session is active again after a restart");
    assertTrue(restarted.findById(deleted.sessionId()).isEmpty(),
        "a deleted session came back after a restart");
    assertEquals(Optional.of(SessionStatus.ACTIVE),
        restarted.findById(active.sessionId()).map(SessionRecord::status),
        "an active session was lost in the restart");
  }
}
