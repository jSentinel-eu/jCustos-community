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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.SessionEvictionOrder;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC110 (CWE-770, CWE-613): one account must not be able to fill the bounded session store with
 * revocations that refuse every new session for 30 days. A revocation makes room once the
 * registered policy calls the session's absolute lifetime over, and one account holds at most
 * {@link EclipseStoreSessionStore#MAX_RECORDS_PER_SUBJECT} records. Real storages on a temp
 * directory, the real {@link StoreBackedSubjectSessionRegistry} for "sign out everywhere", the
 * real {@link TimeoutSessionPolicy} and a clock the test moves. No mocks.
 */
@DisplayName("SC110 - a revocation flood of one account does not block the session store")
class EclipseStoreSessionStoreRevocationFloodTest {

  private static final Instant T0 = Instant.parse("2026-12-22T10:00:00Z");
  private static final SubjectId MALLORY = SubjectId.of("mallory");
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final String CAPACITY_CODE = "persistence/session-store-capacity-exceeded";
  /** The default absolute lifetime, twelve hours, and a little more than the grace. */
  private static final Duration PAST_LIFETIME =
      TimeoutSessionPolicy.Config.defaults().absoluteLifetime()
          .plus(SessionEvictionOrder.REVOKED_GRACE).plusMinutes(1);

  /** A clock the test sets; store, registry and policy read it. */
  private static final class TestClock extends Clock {
    private Instant now = T0;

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

  @TempDir
  Path tempDir;

  private final TestClock clock = new TestClock();

  @BeforeEach
  void registerThePolicy() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setSessionPolicy(
        new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults(), clock, null));
  }

  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  private EclipseStoreJCustosStorage open(String name, int bound) {
    return EclipseStoreJCustosStorage.openAt(tempDir.resolve(name), bound, clock);
  }

  private SessionRecord login(SubjectId subject, String id) {
    return new SessionRecord(new SessionId(id), subject, TenantId.DEFAULT, clock.now, clock.now,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE);
  }

  private static long count(SessionStore store, SubjectId subject, SessionStatus status) {
    return store.findBySubject(TenantId.DEFAULT, subject).stream()
        .filter(record -> record.status() == status).count();
  }

  private void floodAndSignOutEverywhere(SessionStore store, int logins) {
    for (int i = 0; i < logins; i++) {
      store.save(login(MALLORY, "mallory-" + i));
    }
    new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock).clearAll(MALLORY);
  }

  @Test
  @DisplayName("case A: revocations within the lifetime still refuse; past the absolute lifetime they make room")
  void revocationsMakeRoomPastTheAbsoluteLifetime() {
    try (EclipseStoreJCustosStorage storage = open("a", 50)) {
      SessionStore store = storage.sessionStore();
      floodAndSignOutEverywhere(store, 50);
      assertEquals(50, count(store, MALLORY, SessionStatus.REVOKED));

      clock.now = T0.plus(Duration.ofHours(1));
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> store.save(login(ALICE, "alice-1")));
      assertTrue(refused.getMessage().startsWith(CAPACITY_CODE), refused.getMessage());
      assertEquals(50, count(store, MALLORY, SessionStatus.REVOKED),
          "a revocation within the session's lifetime is never evicted (JS-SEC-131)");

      clock.now = T0.plus(PAST_LIFETIME);
      store.save(login(ALICE, "alice-2"));

      assertEquals(1, count(store, ALICE, SessionStatus.ACTIVE));
      assertEquals(49, count(store, MALLORY, SessionStatus.REVOKED),
          "exactly one revocation of a session past its lifetime made room");
    }
    try (EclipseStoreJCustosStorage reopened = open("a", 50)) {
      assertEquals(49, count(reopened.sessionStore(), MALLORY, SessionStatus.REVOKED),
          "the remaining revocations survive a restart");
    }
  }

  @Test
  @DisplayName("case B: one account holds at most 64 records; a quota full of revocations refuses that account only")
  void quotaPerAccount() {
    try (EclipseStoreJCustosStorage storage = open("b", 100)) {
      SessionStore store = storage.sessionStore();
      for (int i = 0; i < 100; i++) {
        store.save(login(MALLORY, "mallory-" + i));
      }
      assertEquals(EclipseStoreSessionStore.MAX_RECORDS_PER_SUBJECT,
          store.findBySubject(TenantId.DEFAULT, MALLORY).size());
      assertTrue(store.findById(new SessionId("mallory-0")).isEmpty(),
          "the account's oldest session made room");
      assertTrue(store.findById(new SessionId("mallory-99")).isPresent());

      new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock).clearAll(MALLORY);
      store.save(login(ALICE, "alice-1"));
      assertEquals(1, count(store, ALICE, SessionStatus.ACTIVE),
          "another account signs in without waiting");

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> store.save(login(MALLORY, "mallory-100")));
      assertTrue(refused.getMessage().startsWith(
          EclipseStoreSessionStore.SUBJECT_QUOTA_EXCEEDED_CODE), refused.getMessage());
      assertEquals(EclipseStoreSessionStore.MAX_RECORDS_PER_SUBJECT,
          count(store, MALLORY, SessionStatus.REVOKED), "every revocation was kept");
      store.save(login(ALICE, "alice-2"));
      assertEquals(2, count(store, ALICE, SessionStatus.ACTIVE));

      clock.now = T0.plus(PAST_LIFETIME);
      store.save(login(MALLORY, "mallory-101"));
      assertEquals(EclipseStoreSessionStore.MAX_RECORDS_PER_SUBJECT - 1,
          count(store, MALLORY, SessionStatus.REVOKED),
          "past the lifetime the account's oldest revocation makes room for its new session");
    }
  }

  @Test
  @DisplayName("case B: the index by account is rebuilt on open and counts the other accounts' records out")
  void quotaIndexIsRebuiltOnOpen() {
    int quota = EclipseStoreSessionStore.MAX_RECORDS_PER_SUBJECT;
    try (EclipseStoreJCustosStorage storage = open("b3", 1_000)) {
      SessionStore store = storage.sessionStore();
      for (int i = 0; i < quota; i++) {
        store.save(login(MALLORY, "mallory-" + i));
        store.save(login(ALICE, "alice-" + i));
      }
    }
    try (EclipseStoreJCustosStorage reopened = open("b3", 1_000)) {
      SessionStore store = reopened.sessionStore();
      assertEquals(quota, store.findBySubject(TenantId.DEFAULT, MALLORY).size());
      store.save(login(MALLORY, "mallory-new"));

      assertTrue(store.findById(new SessionId("mallory-0")).isEmpty(),
          "after the restart the account's own oldest session made room");
      assertEquals(quota, store.findBySubject(TenantId.DEFAULT, MALLORY).size());
      assertEquals(quota, store.findBySubject(TenantId.DEFAULT, ALICE).size(),
          "the records of another account are not counted and not touched");
      assertEquals("mallory-new", store.findBySubject(TenantId.DEFAULT, MALLORY)
          .get(quota - 1).sessionId().value(), "the index keeps the order of the table");
    }
  }

  @Test
  @DisplayName("case B: a revocation or expiry of a new id is never refused by the quota")
  void quotaNeverRefusesARestriction() {
    try (EclipseStoreJCustosStorage storage = open("b2", 200)) {
      SessionStore store = storage.sessionStore();
      floodAndSignOutEverywhere(store, EclipseStoreSessionStore.MAX_RECORDS_PER_SUBJECT);

      store.save(login(MALLORY, "mallory-revoked").withStatus(SessionStatus.REVOKED));

      assertEquals(EclipseStoreSessionStore.MAX_RECORDS_PER_SUBJECT + 1L,
          count(store, MALLORY, SessionStatus.REVOKED));
    }
  }

  @Test
  @DisplayName("case C: a policy without an absolute lifetime keeps the retention of 30 days")
  void noLifetimeKeepsTheRetention() {
    JCustosServiceResolver.setSessionPolicy(NoopSessionPolicy.instance());
    try (EclipseStoreJCustosStorage storage = open("c", 50)) {
      SessionStore store = storage.sessionStore();
      floodAndSignOutEverywhere(store, 50);

      clock.now = T0.plus(PAST_LIFETIME);
      assertThrows(IllegalStateException.class, () -> store.save(login(ALICE, "alice-1")));
      assertEquals(50, count(store, MALLORY, SessionStatus.REVOKED));

      clock.now = T0.plus(SessionEvictionOrder.REVOKED_RETENTION);
      store.save(login(ALICE, "alice-2"));
      assertEquals(49, count(store, MALLORY, SessionStatus.REVOKED));
    }
  }

  @Test
  @DisplayName("the grace: a revocation of a session past its lifetime stays for five minutes")
  void graceAfterTheRevocation() {
    try (EclipseStoreJCustosStorage storage = open("grace", 1)) {
      SessionStore store = storage.sessionStore();
      store.save(login(MALLORY, "old"));
      clock.now = T0.plus(Duration.ofHours(13));
      new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, clock).clearAll(MALLORY);

      clock.now = clock.now.plus(Duration.ofMinutes(4));
      assertThrows(IllegalStateException.class, () -> store.save(login(ALICE, "alice-1")));
      assertFalse(store.findById(new SessionId("old")).isEmpty());

      clock.now = clock.now.plus(Duration.ofMinutes(2));
      store.save(login(ALICE, "alice-2"));
      assertTrue(store.findById(new SessionId("old")).isEmpty());
    }
  }
}
