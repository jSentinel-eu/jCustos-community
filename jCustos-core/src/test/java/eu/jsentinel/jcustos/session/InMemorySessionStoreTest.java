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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("InMemorySessionStore")
class InMemorySessionStoreTest {

  private static final TenantId ACME = new TenantId("acme");
  private final InMemorySessionStore store = new InMemorySessionStore();

  private static SessionRecord session(String sid, String subject, TenantId tenant) {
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

  // ── save / findById ─────────────────────────────────────────────

  @Test
  @DisplayName("save persists a record that findById can retrieve")
  void saveAndFind() {
    SessionRecord record = session("sid-1", "alice", TenantId.DEFAULT);
    store.save(record);
    assertEquals(Optional.of(record), store.findById(new SessionId("sid-1")));
  }

  @Test
  @DisplayName("save upserts on the same SessionId (replaces the previous record)")
  void saveUpserts() {
    SessionRecord first = session("sid-1", "alice", TenantId.DEFAULT);
    store.save(first);
    SessionRecord second = first.withStatus(SessionStatus.REVOKED);
    store.save(second);
    assertEquals(Optional.of(second), store.findById(new SessionId("sid-1")));
  }

  @Test
  @DisplayName("findById on an unknown id returns Optional.empty()")
  void findByIdMissing() {
    assertTrue(store.findById(new SessionId("nope")).isEmpty());
  }

  @Test
  @DisplayName("save and findById reject null arguments")
  void saveFindRejectNulls() {
    assertThrows(NullPointerException.class, () -> store.save(null));
    assertThrows(NullPointerException.class, () -> store.findById(null));
  }

  // ── findBySubject ───────────────────────────────────────────────

  @Test
  @DisplayName("findBySubject returns every session of the (tenant, subject) pair in insertion order")
  void findBySubjectInsertionOrder() {
    SessionRecord first = session("sid-1", "alice", TenantId.DEFAULT);
    SessionRecord second = session("sid-2", "alice", TenantId.DEFAULT);
    SessionRecord otherSubject = session("sid-3", "bob", TenantId.DEFAULT);
    store.save(first);
    store.save(second);
    store.save(otherSubject);

    List<SessionRecord> alice =
        store.findBySubject(TenantId.DEFAULT, new SubjectId("alice"));

    assertEquals(List.of(first, second), alice);
  }

  @Test
  @DisplayName("findBySubject is tenant-scoped — sessions in another tenant do not leak")
  void findBySubjectIsTenantScoped() {
    store.save(session("sid-1", "alice", TenantId.DEFAULT));
    SessionRecord acmeSession = session("sid-2", "alice", ACME);
    store.save(acmeSession);

    List<SessionRecord> acmeOnly =
        store.findBySubject(ACME, new SubjectId("alice"));

    assertEquals(List.of(acmeSession), acmeOnly);
  }

  @Test
  @DisplayName("findBySubject returns sessions in every status, not just ACTIVE")
  void findBySubjectIncludesAllStatuses() {
    SessionRecord active = session("sid-1", "alice", TenantId.DEFAULT);
    SessionRecord revoked = session("sid-2", "alice", TenantId.DEFAULT)
        .withStatus(SessionStatus.REVOKED);
    store.save(active);
    store.save(revoked);

    List<SessionRecord> alice =
        store.findBySubject(TenantId.DEFAULT, new SubjectId("alice"));

    assertEquals(2, alice.size());
    assertTrue(alice.contains(revoked),
        "REVOKED sessions must be visible to the store query");
  }

  @Test
  @DisplayName("findBySubject returns an empty immutable list when nothing matches")
  void findBySubjectEmptyImmutable() {
    List<SessionRecord> empty =
        store.findBySubject(TenantId.DEFAULT, new SubjectId("ghost"));
    assertTrue(empty.isEmpty());
    assertThrows(UnsupportedOperationException.class,
        () -> empty.add(session("x", "ghost", TenantId.DEFAULT)));
  }

  @Test
  @DisplayName("findBySubject rejects null arguments")
  void findBySubjectRejectsNulls() {
    assertThrows(NullPointerException.class,
        () -> store.findBySubject(null, new SubjectId("alice")));
    assertThrows(NullPointerException.class,
        () -> store.findBySubject(TenantId.DEFAULT, null));
  }

  // ── delete ──────────────────────────────────────────────────────

  @Test
  @DisplayName("delete removes the record and returns true")
  void deleteExisting() {
    store.save(session("sid-1", "alice", TenantId.DEFAULT));
    assertTrue(store.delete(new SessionId("sid-1")));
    assertTrue(store.findById(new SessionId("sid-1")).isEmpty());
  }

  @Test
  @DisplayName("delete on an unknown id returns false")
  void deleteMissing() {
    assertFalse(store.delete(new SessionId("ghost")));
  }

  @Test
  @DisplayName("delete rejects null id")
  void deleteRejectsNull() {
    assertThrows(NullPointerException.class, () -> store.delete(null));
  }

  // ── RF08: quota per account ─────────────────────────────────────

  /**
   * RF08 (CWE-770, completes SL053 and SC110): one account holds at most
   * {@code maxRecordsPerSubject} records, so it can neither evict the sessions of other
   * accounts nor, by signing out everywhere, block their sign-in. Real store, real
   * {@link StoreBackedSubjectSessionRegistry}, a real {@link TimeoutSessionPolicy} registered at
   * the resolver and a clock the test moves. No mocks.
   */
  @Nested
  @DisplayName("RF08: quota per account")
  class QuotaPerAccount {

    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");
    private static final SubjectId VICTIM = new SubjectId("victim");
    private static final SubjectId ATTACKER = new SubjectId("attacker");

    private final MovableClock clock = new MovableClock(T0);

    @AfterEach
    void resetResolver() {
      JCustosServiceResolver.resetAll();
    }

    private SessionRecord active(String sid, String subject) {
      return new SessionRecord(new SessionId(sid), new SubjectId(subject), TenantId.DEFAULT,
          clock.instant(), clock.instant(), JCustosVersion.INITIAL, SessionStatus.ACTIVE);
    }

    private List<String> idsOf(InMemorySessionStore quotaStore, SubjectId subject) {
      return quotaStore.findBySubject(TenantId.DEFAULT, subject).stream()
          .map(record -> record.sessionId().value())
          .toList();
    }

    @Test
    @DisplayName("one account that signs in 20 times keeps 3 records, cannot evict the victim and,"
        + " signed out everywhere, refuses only its own new sessions")
    void floodingAccountCannotEvictOrBlockOthers() {
      JCustosServiceResolver.resetAll();
      JCustosServiceResolver.setSessionPolicy(
          new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults(), clock, null));
      InMemorySessionStore quotaStore = new InMemorySessionStore(10, 3, clock);
      StoreBackedSubjectSessionRegistry registry =
          new StoreBackedSubjectSessionRegistry(quotaStore, TenantId.DEFAULT, clock);

      registry.register(VICTIM, "victim-1");
      for (int i = 0; i < 20; i++) {
        registry.register(ATTACKER, "attacker-" + i);
      }

      assertEquals(SessionStatus.ACTIVE, quotaStore.findById(new SessionId("victim-1"))
          .orElseThrow(() -> new AssertionError("the flood evicted the victim's session"))
          .status());
      assertEquals(List.of("attacker-17", "attacker-18", "attacker-19"),
          idsOf(quotaStore, ATTACKER), "the attacker keeps its three newest records");
      assertEquals(17, quotaStore.evictionCount());

      // "sign out everywhere": three revocations within their retention and the lifetime
      assertEquals(3, registry.clearAll(ATTACKER).size());

      registry.register(VICTIM, "victim-2");
      assertEquals(List.of("victim-1", "victim-2"), idsOf(quotaStore, VICTIM),
          "the victim still signs in");

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> registry.register(ATTACKER, "attacker-new"));
      assertTrue(refused.getMessage().startsWith(InMemorySessionStore.SUBJECT_QUOTA_EXCEEDED_CODE),
          refused.getMessage());
      assertFalse(refused.getMessage().contains("attacker"),
          "the refusal names neither subject nor session");
      assertFalse(quotaStore.findById(new SessionId("attacker-new")).isPresent());
      assertEquals(List.of("attacker-17", "attacker-18", "attacker-19"),
          idsOf(quotaStore, ATTACKER), "no revocation within its retention was given up");
      quotaStore.findBySubject(TenantId.DEFAULT, ATTACKER).forEach(record ->
          assertEquals(SessionStatus.REVOKED, record.status()));

      // past the absolute lifetime and the grace the revocations protect nothing any more
      clock.advance(TimeoutSessionPolicy.Config.defaults().absoluteLifetime()
          .plus(SessionEvictionOrder.REVOKED_GRACE).plusMinutes(1));
      registry.register(ATTACKER, "attacker-later");
      assertEquals(List.of("attacker-18", "attacker-19", "attacker-later"),
          idsOf(quotaStore, ATTACKER), "the oldest retired revocation made room");
    }

    @Test
    @DisplayName("at its quota an account displaces its own oldest active record, never another"
        + " account's, also when the store is full")
    void quotaEvictsOwnOldestActive() {
      InMemorySessionStore quotaStore = new InMemorySessionStore(4, 2, clock);
      quotaStore.save(active("v-1", "victim"));
      quotaStore.save(active("v-2", "victim"));
      quotaStore.save(active("a-1", "attacker"));
      quotaStore.save(active("a-2", "attacker"));
      for (int i = 3; i < 50; i++) {
        quotaStore.save(active("a-" + i, "attacker"));
      }
      assertEquals(List.of("v-1", "v-2"), idsOf(quotaStore, VICTIM));
      assertEquals(List.of("a-48", "a-49"), idsOf(quotaStore, ATTACKER));
      assertEquals(4, quotaStore.findAll().size());
    }

    @Test
    @DisplayName("an update keeps its place, a delete leaves the index, a revocation of a new id"
        + " is never refused by the quota")
    void indexFollowsUpdatesAndDeletes() {
      InMemorySessionStore quotaStore = new InMemorySessionStore(100, 3, clock);
      quotaStore.save(active("s-1", "alice"));
      quotaStore.save(active("s-2", "alice"));
      quotaStore.save(active("s-3", "alice"));
      quotaStore.save(active("s-1", "alice").withLastActivityAt(T0.plusSeconds(5)));
      assertEquals(List.of("s-1", "s-2", "s-3"), idsOf(quotaStore, new SubjectId("alice")),
          "an update of a known session neither evicts nor moves it");
      assertEquals(0, quotaStore.evictionCount());

      assertTrue(quotaStore.delete(new SessionId("s-2")));
      assertEquals(List.of("s-1", "s-3"), idsOf(quotaStore, new SubjectId("alice")));
      quotaStore.save(active("s-4", "alice"));
      quotaStore.save(active("s-5", "alice"));
      assertEquals(List.of("s-3", "s-4", "s-5"), idsOf(quotaStore, new SubjectId("alice")),
          "the quota displaced the oldest active record");

      quotaStore.save(active("s-6", "alice").revokedAt(T0));
      assertEquals(4, quotaStore.findBySubject(TenantId.DEFAULT, new SubjectId("alice")).size(),
          "a record that is not active passes the quota");
    }

    @Test
    @DisplayName("the quota is per tenant and subject; the default is 64, a quota below 1 is refused")
    void quotaPerTenantAndDefaults() {
      InMemorySessionStore quotaStore = new InMemorySessionStore(100, 1, clock);
      quotaStore.save(active("d-1", "alice"));
      quotaStore.save(new SessionRecord(new SessionId("acme-1"), new SubjectId("alice"), ACME,
          T0, T0, JCustosVersion.INITIAL, SessionStatus.ACTIVE));
      assertEquals(2, quotaStore.findAll().size(), "alice of acme is another account");

      assertEquals(64, InMemorySessionStore.DEFAULT_MAX_RECORDS_PER_SUBJECT);
      assertEquals(InMemorySessionStore.DEFAULT_MAX_RECORDS_PER_SUBJECT,
          new InMemorySessionStore().maxRecordsPerSubject());
      assertEquals(InMemorySessionStore.DEFAULT_MAX_RECORDS_PER_SUBJECT,
          new InMemorySessionStore(10, clock).maxRecordsPerSubject());
      assertEquals("sessions/in-memory-store-subject-quota-exceeded",
          InMemorySessionStore.SUBJECT_QUOTA_EXCEEDED_CODE);
      assertThrows(IllegalArgumentException.class, () -> new InMemorySessionStore(10, 0, clock));
    }
  }

  /** A clock the test moves forward. */
  private static final class MovableClock extends Clock {
    private volatile Instant now;

    MovableClock(Instant now) {
      this.now = now;
    }

    void advance(Duration by) {
      now = now.plus(by);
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
