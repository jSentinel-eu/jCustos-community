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

import eu.jsentinel.jcustos.authentication.LegacyRefreshTokenStore;
import eu.jsentinel.jcustos.authentication.RefreshTokenRecord;
import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.authentication.TokenService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract every {@link RefreshTokenStore} implementation must
 * satisfy.
 *
 * <p>The tests whose name starts with {@code JS-SEC-129} cover the atomic
 * operations added in 00.84.00 — {@link RefreshTokenStore#rotate},
 * {@link RefreshTokenStore#saveUnlessInvalidated} and the marking
 * {@link RefreshTokenStore#deleteBySubject(TenantId, SubjectId, Instant)}. A
 * store that implements them passes; a store that keeps the former defaults
 * - since 00.87.00 (SC055) by extending {@code LegacyRefreshTokenStore} - does
 * not, because they keep the races of the earlier releases. Such a store
 * overrides {@link #implementsAtomicRotation()} to return {@code false} until
 * it has caught up, which skips these tests and documents the gap in its own
 * test class; at run time {@code TokenService} still logs
 * {@code authentication/legacy-refresh-store-not-atomic} for it. With the
 * default, {@code sc055StoreDoesNotKeepTheLegacyOperations} checks that the
 * store does not keep one of the legacy implementations.</p>
 *
 * <p>The tests whose name starts with {@code SB09} drive a real
 * {@link TokenService} over the store under test: a refresh-token family that
 * cannot be walked to its end - longer than the walk's safety bound, cyclic, or
 * with a missing successor - must end in the revocation of every refresh token
 * of the subject, never leave the head of the chain alive.</p>
 *
 * <p>The test whose name starts with {@code SB05} rotates one token far more
 * often than the store's bound through a real {@link TokenService}: the store
 * must stay within its bound, keep the newest token rotatable and still
 * recognise the replay of the token consumed last. It runs for a store that
 * {@link #newBoundedStore(int)} can build with an explicit bound.</p>
 *
 * <p>Concurrency cases covered (SL198, since 00.87.00): concurrent rotations of
 * one record ({@code concurrentRotateHasOneWinner}), a revocation of the
 * subject racing a rotation ({@code revocationAndRotationDoNotInterleave}) and
 * a revocation racing {@link RefreshTokenStore#saveUnlessInvalidated} of a
 * record created before it ({@code revocationAndGuardedSaveDoNotInterleave}).
 * Each race runs 200 rounds; a store whose atomic operations check and write in
 * two steps fails them. A revocation of one token
 * ({@link RefreshTokenStore#markRevoked}) racing its rotation has no single
 * correct outcome and is checked sequentially only
 * ({@code rotateRefusesInactiveRecord}).</p>
 *
 * <p>Restart (SL199, since 00.87.00): the SPI promises that the invalid-before mark survives a
 * restart of a persistent store. {@code sl199MarkAndRotationSurviveARestart} restarts the store
 * with {@link #reopen(RefreshTokenStore)}: the deleted tokens stay deleted, the mark still
 * refuses a record created before it, and a rotated record still names its successor and
 * cannot be rotated again. {@code sc108InvalidBeforeMarkHoldsAfterARestart} (SC108) checks the
 * mark after a restart in both atomic operations, at its boundary, in its tenant and subject
 * scope, and that an earlier mark set after the restart does not move the stored one back;
 * {@code sc108RecordStateSurvivesARestart}, which runs for every binding, checks that a token
 * revoked with {@link RefreshTokenStore#markRevoked} or replaced with
 * {@link RefreshTokenStore#markReplaced} keeps that state. A durable store overrides
 * {@code reopen}, a store that lives as long as its process {@link #processScoped()}; a binding
 * that does neither fails them (see {@link StoreRestart}).</p>
 *
 * <p>Tenant scope (SL204, since 00.87.00): both variants of
 * {@link RefreshTokenStore#deleteBySubject(TenantId, SubjectId)} are checked to stay within the
 * tenant they are given. {@code deleteBySubjectTenantScoped} and
 * {@code invalidBeforeMarkRefusesOlderRecords} store records of the same subject name in a second
 * tenant before the deletion; a store that deletes by subject alone - a {@code DELETE} that
 * filters on the subject column only - fails them.</p>
 */
@DisplayName("RefreshTokenStore — contract")
public interface RefreshTokenStoreContract {

  /**
   * @return a fresh, empty {@code RefreshTokenStore}
   */
  RefreshTokenStore newStore();

  /**
   * @return {@code true} (the default) when the store under test overrides
   *     the atomic operations of JS-SEC-129; {@code false} skips their tests
   */
  default boolean implementsAtomicRotation() {
    return true;
  }

  /**
   * SC055: a store that claims the atomic operations does not keep the non-atomic ones of
   * {@link LegacyRefreshTokenStore} - for example through a base class it extends.
   *
   * @since 00.87.00
   */
  @Test
  @DisplayName("SC055: a store with atomic rotation keeps no legacy implementation")
  default void sc055StoreDoesNotKeepTheLegacyOperations() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    assertTrue(LegacyRefreshTokenStore.isAtomic(store),
        "the store keeps a non-atomic implementation of LegacyRefreshTokenStore: "
            + store.getClass().getName());
  }

  /**
   * Builds a fresh, empty store bounded at {@code maxEntries} records (SB05,
   * CWE-770). The default returns empty, which skips the {@code SB05} test; a
   * bounded store overrides it.
   *
   * @param maxEntries the bound; at least 1
   * @return the bounded store, or empty when the store under test has no bound
   *     that a test can set
   * @since 00.84.30
   */
  default Optional<RefreshTokenStore> newBoundedStore(int maxEntries) {
    return Optional.empty();
  }

  Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
  Instant EXPIRY = T0.plusSeconds(3600);
  /**
   * Rounds of the two-thread races of SL198.
   *
   * @since 00.87.00
   */
  int RACE_ROUNDS = 200;
  SubjectId ALICE = new SubjectId("alice");
  SubjectId BOB = new SubjectId("bob");

  /**
   * Builds a sample fresh token record.
   *
   * @param hash    token hash
   * @param subject subject
   * @return new record
   */
  default RefreshTokenRecord token(String hash, SubjectId subject) {
    return token(hash, TenantId.DEFAULT, subject);
  }

  /**
   * Builds a sample fresh token record in {@code tenant} (SL204).
   *
   * @param hash    token hash
   * @param tenant  tenant the token is issued in
   * @param subject subject
   * @return new record
   * @since 00.87.00
   */
  default RefreshTokenRecord token(String hash, TenantId tenant, SubjectId subject) {
    return new RefreshTokenRecord(
        hash, tenant, subject, T0, EXPIRY,
        Optional.empty(), Optional.empty());
  }

  @Test
  @DisplayName("save + findByHash round-trip")
  default void saveAndFind() {
    RefreshTokenStore store = newStore();
    RefreshTokenRecord r = token("h1", ALICE);
    store.save(r);
    assertEquals(Optional.of(r), store.findByHash("h1"));
  }

  @Test
  @DisplayName("markReplaced links predecessor → successor; second call returns false")
  default void markReplacedLifecycle() {
    RefreshTokenStore store = newStore();
    store.save(token("h1", ALICE));
    assertTrue(store.markReplaced("h1", "h2", T0.plusSeconds(60)));
    assertEquals(Optional.of("h2"),
        store.findByHash("h1").orElseThrow().replacedByHash());
    assertFalse(store.markReplaced("h1", "h3", T0.plusSeconds(120)));
    assertFalse(store.markReplaced("ghost", "h-new", T0.plusSeconds(60)));
  }

  @Test
  @DisplayName("markRevoked flips a not-yet-revoked record; idempotent")
  default void markRevokedIdempotent() {
    RefreshTokenStore store = newStore();
    store.save(token("h1", ALICE));
    assertTrue(store.markRevoked("h1", T0.plusSeconds(60)));
    assertTrue(store.findByHash("h1").orElseThrow().isRevoked());
    assertFalse(store.markRevoked("h1", T0.plusSeconds(120)));
  }

  @Test
  @DisplayName("deleteBySubject drops every record of the subject")
  default void deleteBySubject() {
    RefreshTokenStore store = newStore();
    store.save(token("h1", ALICE));
    store.save(token("h2", ALICE));
    store.markReplaced("h2", "h3", T0.plusSeconds(60));
    store.save(token("h4", BOB));

    assertEquals(2, store.deleteBySubject(TenantId.DEFAULT, ALICE));
    assertTrue(store.findByHash("h4").isPresent());
  }

  @Test
  @DisplayName("SL204: deleteBySubject drops the subject's records in the given tenant only")
  default void deleteBySubjectTenantScoped() {
    RefreshTokenStore store = newStore();
    TenantId acme = new TenantId("acme");
    store.save(token("default-active", ALICE));
    store.save(token("default-replaced", ALICE));
    store.markReplaced("default-replaced", "default-successor", T0.plusSeconds(60));
    store.save(token("acme-active", acme, ALICE));
    store.save(token("acme-replaced", acme, ALICE));
    store.markReplaced("acme-replaced", "acme-successor", T0.plusSeconds(60));

    assertEquals(2, store.deleteBySubject(TenantId.DEFAULT, ALICE),
        "only the records of the subject in the default tenant are counted");
    assertTrue(store.findByHash("default-active").isEmpty());
    assertTrue(store.findByHash("default-replaced").isEmpty());
    assertTrue(store.findByHash("acme-active").isPresent(),
        "a record of the same subject name in another tenant must survive the deletion");
    assertTrue(store.findByHash("acme-replaced").isPresent(),
        "a replaced record of the same subject name in another tenant must survive the deletion");

    store.save(token("default-again", ALICE));
    assertEquals(2, store.deleteBySubject(acme, ALICE));
    assertTrue(store.findByHash("acme-active").isEmpty());
    assertTrue(store.findByHash("acme-replaced").isEmpty());
    assertTrue(store.findByHash("default-again").isPresent(),
        "deleting in another tenant must leave the default tenant alone");
  }

  @Test
  @DisplayName("purgeExpired drops every record at or before now")
  default void purgeExpired() {
    RefreshTokenStore store = newStore();
    RefreshTokenRecord shortLived = new RefreshTokenRecord(
        "h-short", TenantId.DEFAULT, ALICE, T0, T0.plusSeconds(60),
        Optional.empty(), Optional.empty());
    store.save(shortLived);
    store.save(token("h-long", ALICE));

    assertEquals(1, store.purgeExpired(T0.plusSeconds(60)));
    assertTrue(store.findByHash("h-long").isPresent());
  }

  @Test
  @DisplayName("JS-SEC-129: rotate claims the old record and stores the successor together")
  default void rotateClaimsAndStores() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    store.save(token("h1", ALICE));
    RefreshTokenRecord successor = token("h2", ALICE);

    assertTrue(store.rotate("h1", successor, T0.plusSeconds(60)));

    assertEquals(Optional.of("h2"), store.findByHash("h1").orElseThrow().replacedByHash());
    assertEquals(Optional.of(successor), store.findByHash("h2"));
  }

  @Test
  @DisplayName("JS-SEC-129: rotate refuses a replaced, revoked, expired or unknown record and stores no successor")
  default void rotateRefusesInactiveRecord() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    Instant now = T0.plusSeconds(60);

    store.save(token("replaced", ALICE));
    assertTrue(store.rotate("replaced", token("r-1", ALICE), now));
    assertFalse(store.rotate("replaced", token("r-2", ALICE), now), "already replaced");
    assertTrue(store.findByHash("r-2").isEmpty());
    assertEquals(Optional.of("r-1"),
        store.findByHash("replaced").orElseThrow().replacedByHash(),
        "a refused rotation must not overwrite the existing link");

    store.save(token("revoked", ALICE));
    assertTrue(store.markRevoked("revoked", T0.plusSeconds(30)));
    assertFalse(store.rotate("revoked", token("v-1", ALICE), now),
        "a revoked record must not be rotated (the lost logout of JS-SEC-129)");
    assertTrue(store.findByHash("v-1").isEmpty());
    assertFalse(store.findByHash("revoked").orElseThrow().isReplaced());

    store.save(new RefreshTokenRecord("expired", TenantId.DEFAULT, ALICE, T0,
        T0.plusSeconds(60), Optional.empty(), Optional.empty()));
    assertFalse(store.rotate("expired", token("e-1", ALICE), now), "expired at now");
    assertTrue(store.findByHash("e-1").isEmpty());

    assertFalse(store.rotate("ghost", token("g-1", ALICE), now));
    assertTrue(store.findByHash("g-1").isEmpty());
  }

  @Test
  @DisplayName("JS-SEC-129: of concurrent rotations of one record exactly one wins, and only its successor exists")
  default void concurrentRotateHasOneWinner() throws Exception {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    store.save(token("h1", ALICE));
    int threads = 12;
    CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      List<Future<Boolean>> outcomes = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        String successorHash = "s-" + i;
        Callable<Boolean> task = () -> {
          start.await();
          return store.rotate("h1", token(successorHash, ALICE), T0.plusSeconds(60));
        };
        outcomes.add(pool.submit(task));
      }
      start.countDown();
      List<String> winners = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        if (outcomes.get(i).get(30, TimeUnit.SECONDS)) {
          winners.add("s-" + i);
        }
      }
      assertEquals(1, winners.size(), "exactly one rotation may claim the record");
      for (int i = 0; i < threads; i++) {
        assertEquals(winners.contains("s-" + i), store.findByHash("s-" + i).isPresent(),
            "only the winner's successor may be stored (s-" + i + ")");
      }
      assertEquals(Optional.of(winners.getFirst()),
          store.findByHash("h1").orElseThrow().replacedByHash());
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @DisplayName("JS-SEC-129: deleteBySubject with an instant leaves a mark that refuses older records")
  default void invalidBeforeMarkRefusesOlderRecords() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    store.save(token("h1", ALICE));
    store.save(token("h-bob", BOB));
    // SL204: the same subject name in another tenant, stored before the deletion
    store.save(token("acme-alice-before", new TenantId("acme"), ALICE));
    Instant revokedAt = T0.plusSeconds(100);

    assertEquals(1, store.deleteBySubject(TenantId.DEFAULT, ALICE, revokedAt),
        "only the record of the subject in the default tenant is counted");
    assertTrue(store.findByHash("acme-alice-before").isPresent(),
        "a record of the same subject name in another tenant must survive the deletion");

    RefreshTokenRecord older = new RefreshTokenRecord("older", TenantId.DEFAULT, ALICE,
        revokedAt.minusMillis(1), EXPIRY, Optional.empty(), Optional.empty());
    assertFalse(store.saveUnlessInvalidated(older),
        "a record created before the revocation must not be stored after it");
    assertTrue(store.findByHash("older").isEmpty());

    RefreshTokenRecord atMark = new RefreshTokenRecord("at-mark", TenantId.DEFAULT, ALICE,
        revokedAt, EXPIRY, Optional.empty(), Optional.empty());
    assertTrue(store.saveUnlessInvalidated(atMark), "a record created at the mark is new");
    assertTrue(store.findByHash("at-mark").isPresent());

    // Other subjects and other tenants carry no mark.
    assertTrue(store.saveUnlessInvalidated(token("bob-2", BOB)));
    assertTrue(store.saveUnlessInvalidated(new RefreshTokenRecord("acme-alice",
        new TenantId("acme"), ALICE, T0, EXPIRY, Optional.empty(), Optional.empty())));
    assertTrue(store.findByHash("h-bob").isPresent());
  }

  @Test
  @DisplayName("SC016: a pair issued for an authentication before the subject's mark is refused, one at the mark is stored")
  default void sc016AuthenticationBeforeTheMarkIsRefused() {
    assumeTrue(implementsAtomicRotation());
    FamilyWalkFixture f = new FamilyWalkFixture(newStore(), T0);
    Instant authenticatedAt = f.clock.instant();
    f.clock.advance();
    Instant mark = f.clock.instant();
    f.service.revokeAll(ALICE);
    f.clock.advance();

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> f.service.issue(ALICE, authenticatedAt),
        "a password step taken before the revocation must not yield a pair after it");
    assertTrue(refused.getMessage().startsWith(TokenService.SUPERSEDED_CODE),
        refused.getMessage());

    String plain = f.service.issue(ALICE, mark).refreshToken();
    assertTrue(f.isActive(plain), "an authentication at the mark is served");
  }

  @Test
  @DisplayName("JS-SEC-129: rotate refuses a successor that is older than the subject's mark, without spending the old record")
  default void rotateChecksTheMark() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    Instant revokedAt = T0.plusSeconds(100);
    store.deleteBySubject(TenantId.DEFAULT, ALICE, revokedAt);
    RefreshTokenRecord current = new RefreshTokenRecord("current", TenantId.DEFAULT, ALICE,
        revokedAt, EXPIRY, Optional.empty(), Optional.empty());
    assertTrue(store.saveUnlessInvalidated(current));

    RefreshTokenRecord stale = new RefreshTokenRecord("stale", TenantId.DEFAULT, ALICE,
        revokedAt.minusSeconds(1), EXPIRY, Optional.empty(), Optional.empty());
    assertFalse(store.rotate("current", stale, revokedAt.plusSeconds(1)));
    assertTrue(store.findByHash("stale").isEmpty());
    assertFalse(store.findByHash("current").orElseThrow().isReplaced());

    RefreshTokenRecord fresh = new RefreshTokenRecord("fresh", TenantId.DEFAULT, ALICE,
        revokedAt.plusSeconds(1), EXPIRY, Optional.empty(), Optional.empty());
    assertTrue(store.rotate("current", fresh, revokedAt.plusSeconds(1)));
  }

  @Test
  @DisplayName("JS-SEC-129: an earlier instant does not move the mark back")
  default void markOnlyMovesForward() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    store.deleteBySubject(TenantId.DEFAULT, ALICE, T0.plusSeconds(100));
    store.deleteBySubject(TenantId.DEFAULT, ALICE, T0.plusSeconds(10));

    assertFalse(store.saveUnlessInvalidated(new RefreshTokenRecord("between",
        TenantId.DEFAULT, ALICE, T0.plusSeconds(50), EXPIRY,
        Optional.empty(), Optional.empty())));
  }

  @Test
  @DisplayName("SL198: a revocation racing a rotation never leaves a live token of the subject, in 200 rounds")
  default void revocationAndRotationDoNotInterleave() throws Exception {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    for (int round = 0; round < RACE_ROUNDS; round++) {
      String old = "old-" + round;
      String next = "next-" + round;
      Instant now = T0.plusSeconds(round);
      store.save(new RefreshTokenRecord(old, TenantId.DEFAULT, ALICE, now, EXPIRY,
          Optional.empty(), Optional.empty()));
      RefreshTokenRecord successor = new RefreshTokenRecord(next, TenantId.DEFAULT, ALICE,
          now, EXPIRY, Optional.empty(), Optional.empty());
      ContractRace.<Object>run(2, i -> i == 0
          ? () -> store.rotate(old, successor, now)
          : () -> store.deleteBySubject(TenantId.DEFAULT, ALICE, now));
      assertTrue(store.findByHash(old).isEmpty(), "round " + round);
      assertTrue(store.findByHash(next).isEmpty(),
          "round " + round + ": the successor must not survive the revocation");
    }
  }

  @Test
  @DisplayName("SL198: a record created before a racing revocation is never stored after it, in 200 rounds")
  default void revocationAndGuardedSaveDoNotInterleave() throws Exception {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    for (int round = 0; round < RACE_ROUNDS; round++) {
      String hash = "issued-" + round;
      Instant revokedAt = T0.plusSeconds(round + 1L);
      RefreshTokenRecord issued = new RefreshTokenRecord(hash, TenantId.DEFAULT, ALICE,
          revokedAt.minusMillis(1), EXPIRY, Optional.empty(), Optional.empty());
      ContractRace.<Object>run(2, i -> i == 0
          ? () -> store.saveUnlessInvalidated(issued)
          : () -> store.deleteBySubject(TenantId.DEFAULT, ALICE, revokedAt));
      assertTrue(store.findByHash(hash).isEmpty(),
          "round " + round + ": a record read before the revocation outlived it");
    }
  }

  @Test
  @DisplayName("JS-SEC-129: invalid arguments of the atomic operations are rejected")
  default void atomicOperationsRejectInvalidArguments() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    assertThrows(IllegalArgumentException.class,
        () -> store.rotate("", token("h2", ALICE), T0));
    assertThrows(NullPointerException.class, () -> store.rotate("h1", null, T0));
    assertThrows(NullPointerException.class,
        () -> store.rotate("h1", token("h2", ALICE), null));
    assertThrows(IllegalArgumentException.class,
        () -> store.rotate("h1", token("h1", ALICE), T0),
        "a successor must not reuse the hash it replaces");
    assertThrows(NullPointerException.class, () -> store.saveUnlessInvalidated(null));
    assertThrows(NullPointerException.class,
        () -> store.deleteBySubject(TenantId.DEFAULT, ALICE, null));
    assertThrows(NullPointerException.class,
        () -> store.deleteBySubject(null, ALICE, T0));
    assertThrows(NullPointerException.class,
        () -> store.deleteBySubject(TenantId.DEFAULT, null, T0));
  }

  @Test
  @DisplayName("SB09: a replay after more rotations than the walk's bound leaves no token of the chain alive")
  default void sb09ReplayAfterLongChainRevokesHead() {
    FamilyWalkFixture f = new FamilyWalkFixture(newStore(), T0);
    String[] chain = f.stealAndRotate(ALICE);

    assertTrue(f.service.rotate(chain[0]).isEmpty(), "the owner's replay is refused");

    assertTrue(f.service.rotate(chain[1]).isEmpty(),
        "the thief's newest token must not rotate after the replay");
    assertFalse(f.isActive(chain[1]), "the head of the chain must not stay active");
    assertEquals(1, f.refusals(InternalAuditEventType.REFRESH_TOKEN_REPLAY));
    assertEquals(1, f.refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE));
  }

  @Test
  @DisplayName("SB09: a logout after more rotations than the walk's bound ends the whole chain")
  default void sb09LogoutAfterLongChainRevokesHead() {
    FamilyWalkFixture f = new FamilyWalkFixture(newStore(), T0);
    String[] chain = f.stealAndRotate(ALICE);

    f.service.revoke(chain[0]);

    assertTrue(f.service.rotate(chain[1]).isEmpty(),
        "the thief's newest token must not rotate after the logout");
    assertFalse(f.isActive(chain[1]), "the head of the chain must not stay active");
  }

  @Test
  @DisplayName("SB09: a cyclic chain terminates and revokes every token of the subject, leaving the mark")
  default void sb09CyclicChainFailsClosed() {
    RefreshTokenStore store = newStore();
    FamilyWalkFixture f = new FamilyWalkFixture(store, T0);
    TokenService.TokenPair other = f.service.issue(ALICE);
    TokenService.TokenPair bobs = f.service.issue(BOB);
    String a = f.hasher.hash("plain-a".toCharArray());
    String b = f.hasher.hash("plain-b".toCharArray());
    store.save(token(a, ALICE));
    store.save(token(b, ALICE));
    assertTrue(store.markReplaced(a, b, T0));
    assertTrue(store.markReplaced(b, a, T0));
    f.clock.set(T0.plusSeconds(60));

    assertTrue(f.service.rotate("plain-a").isEmpty());

    assertEquals(1, f.refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE));
    assertTrue(f.service.rotate(other.refreshToken()).isEmpty(),
        "an unrelated token of the subject is revoked as well");
    assertTrue(f.service.rotate(bobs.refreshToken()).isPresent(), "another subject is untouched");
    if (implementsAtomicRotation()) {
      RefreshTokenRecord older = new RefreshTokenRecord("older", TenantId.DEFAULT, ALICE,
          T0.plusSeconds(30), EXPIRY, Optional.empty(), Optional.empty());
      assertFalse(store.saveUnlessInvalidated(older),
          "the subject-wide revocation leaves the \"invalid before\" mark");
    }
  }

  @Test
  @DisplayName("SB09: a link to a successor the store does not hold ends in a subject-wide revocation")
  default void sb09MissingSuccessorFailsClosed() {
    RefreshTokenStore store = newStore();
    FamilyWalkFixture f = new FamilyWalkFixture(store, T0);
    TokenService.TokenPair other = f.service.issue(ALICE);
    String a = f.hasher.hash("plain-a".toCharArray());
    store.save(token(a, ALICE));
    assertTrue(store.markReplaced(a, f.hasher.hash("never-stored".toCharArray()), T0));
    f.clock.set(T0.plusSeconds(60));

    assertTrue(f.service.rotate("plain-a").isEmpty());

    assertEquals(1, f.refusals(InternalAuditEventType.REFRESH_TOKEN_FAMILY_WALK_INCOMPLETE));
    assertTrue(f.service.rotate(other.refreshToken()).isEmpty(),
        "every token of the subject is revoked");
  }

  @Test
  @DisplayName("SB05: one token rotated far beyond the bound keeps the store bounded and the newest token rotatable")
  default void sb05BoundedUnderRotation() {
    int bound = 64;
    Optional<RefreshTokenStore> bounded = newBoundedStore(bound);
    assumeTrue(bounded.isPresent(), "the store under test has no bound a test can set");
    // the wall clock: a store that judges expiry by its own clock sees live records
    FamilyWalkFixture f = new FamilyWalkFixture(bounded.get(), Instant.now());

    String head = f.service.issue(ALICE).refreshToken();
    for (int i = 0; i < 2_000; i++) {
      f.clock.advance();
      head = f.service.rotate(head).orElseThrow(
          () -> new AssertionError("a rotation of the newest token was refused")).refreshToken();
    }
    f.clock.advance();
    String consumed = head;
    String newest = f.service.rotate(consumed).orElseThrow().refreshToken();
    assertTrue(f.isActive(newest), "the newest token is active");

    f.clock.advance();
    assertTrue(f.service.rotate(consumed).isEmpty(), "the replay of the last consumed token is refused");
    assertEquals(1, f.refusals(InternalAuditEventType.REFRESH_TOKEN_REPLAY),
        "the anchor of the last rotation is still held, so the replay is recognised");
    assertFalse(f.isActive(newest), "the replay ends the chain");

    int held = f.store.purgeExpired(Instant.MAX);
    assertTrue(held <= bound, () -> "the store holds " + held + " records, more than its bound " + bound);
  }

  @Test
  @DisplayName("invalid arguments are rejected uniformly")
  default void invalidArgumentsRejected() {
    RefreshTokenStore store = newStore();
    assertThrows(IllegalArgumentException.class, () -> store.findByHash(""));
    assertThrows(NullPointerException.class, () -> store.save(null));
    assertThrows(IllegalArgumentException.class,
        () -> store.markReplaced("", "h2", T0.plusSeconds(60)));
    assertThrows(IllegalArgumentException.class,
        () -> store.markReplaced("h1", "", T0.plusSeconds(60)));
    assertThrows(NullPointerException.class,
        () -> store.markReplaced("h1", "h2", null));
    assertThrows(IllegalArgumentException.class,
        () -> store.markRevoked("", T0.plusSeconds(60)));
    assertThrows(NullPointerException.class, () -> store.markRevoked("h1", null));
    assertThrows(NullPointerException.class, () -> store.deleteBySubject(null, ALICE));
    assertThrows(NullPointerException.class,
        () -> store.deleteBySubject(TenantId.DEFAULT, null));
    assertThrows(NullPointerException.class, () -> store.purgeExpired(null));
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
  default RefreshTokenStore reopen(RefreshTokenStore store) {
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
  @DisplayName("SL199: the invalid-before mark and a rotation survive a restart")
  default void sl199MarkAndRotationSurviveARestart() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    store.save(token("bob-1", BOB));
    assertTrue(store.rotate("bob-1", token("bob-2", BOB), T0.plusSeconds(10)));
    store.save(token("alice-1", ALICE));
    Instant revokedAt = T0.plusSeconds(100);
    assertEquals(1, store.deleteBySubject(TenantId.DEFAULT, ALICE, revokedAt));

    RefreshTokenStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertTrue(restarted.findByHash("alice-1").isEmpty(),
        "a token deleted before the restart came back");
    RefreshTokenRecord older = new RefreshTokenRecord("alice-older", TenantId.DEFAULT, ALICE,
        revokedAt.minusMillis(1), EXPIRY, Optional.empty(), Optional.empty());
    assertFalse(restarted.saveUnlessInvalidated(older),
        "the invalid-before mark was lost in the restart");
    assertTrue(restarted.findByHash("alice-older").isEmpty());
    assertEquals(Optional.of("bob-2"), restarted.findByHash("bob-1").orElseThrow().replacedByHash(),
        "the rotation was lost in the restart");
    assertFalse(restarted.rotate("bob-1", token("bob-3", BOB), T0.plusSeconds(20)),
        "a rotated record must stay spent after a restart");
    assertTrue(restarted.findByHash("bob-2").isPresent());
  }

  /**
   * SC108 (since 00.87.00): the state of a single record survives a restart. A token revoked
   * with {@link RefreshTokenStore#markRevoked} stays revoked and one replaced with
   * {@link RefreshTokenStore#markReplaced} keeps the link to its successor, the replay anchor of
   * {@link TokenService#rotate}. Unlike the mark tests this one runs for every binding: a store
   * that keeps the records durably but holds {@code revokedAt} or {@code replacedByHash} in
   * process memory makes a revoked token usable again after a restart.
   *
   * @since 00.87.00
   */
  @Test
  @DisplayName("SC108: a revocation and a replacement of a record survive a restart")
  default void sc108RecordStateSurvivesARestart() {
    RefreshTokenStore store = newStore();
    store.save(token("revoked", ALICE));
    store.save(token("replaced", ALICE));
    store.save(token("live", ALICE));
    assertTrue(store.markRevoked("revoked", T0.plusSeconds(10)));
    assertTrue(store.markReplaced("replaced", "successor", T0.plusSeconds(20)));
    store.save(new RefreshTokenRecord("successor", TenantId.DEFAULT, ALICE,
        T0.plusSeconds(20), EXPIRY, Optional.empty(), Optional.empty()));

    RefreshTokenStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertTrue(restarted.findByHash("revoked").orElseThrow().isRevoked(),
        "the revocation was lost in the restart");
    assertFalse(restarted.markRevoked("revoked", T0.plusSeconds(30)),
        "a revoked record must stay revoked after a restart");
    assertEquals(Optional.of("successor"),
        restarted.findByHash("replaced").orElseThrow().replacedByHash(),
        "the replacement was lost in the restart");
    assertFalse(restarted.markReplaced("replaced", "other", T0.plusSeconds(30)),
        "a replaced record must stay replaced after a restart");
    assertTrue(restarted.findByHash("live").orElseThrow().isActive(T0.plusSeconds(30)));
    assertTrue(restarted.findByHash("successor").orElseThrow().isActive(T0.plusSeconds(30)));
    if (implementsAtomicRotation()) {
      assertFalse(restarted.rotate("revoked", token("from-revoked", ALICE), T0.plusSeconds(30)),
          "a revoked record must not be rotatable after a restart");
      assertFalse(restarted.rotate("replaced", token("from-replaced", ALICE), T0.plusSeconds(30)),
          "a replaced record must not be rotatable after a restart");
      assertTrue(restarted.findByHash("from-revoked").isEmpty());
      assertTrue(restarted.findByHash("from-replaced").isEmpty());
      assertTrue(restarted.rotate("live", token("from-live", ALICE), T0.plusSeconds(30)));
    }
  }

  /**
   * SC108 (since 00.87.00): after a restart the invalid-before mark refuses older records in
   * both atomic operations and admits a record created at the mark; it stays scoped to its
   * tenant and subject; and the stored maximum is kept, so an earlier mark set after the restart
   * does not move it back.
   *
   * @since 00.87.00
   */
  @Test
  @DisplayName("SC108: after a restart the invalid-before mark still refuses, admits and only moves forward")
  default void sc108InvalidBeforeMarkHoldsAfterARestart() {
    assumeTrue(implementsAtomicRotation());
    RefreshTokenStore store = newStore();
    TenantId acme = new TenantId("acme");
    Instant mark = T0.plusSeconds(100);
    store.save(token("alice-1", ALICE));
    store.save(token("acme-alice-1", acme, ALICE));
    store.save(token("bob-1", BOB));
    assertEquals(1, store.deleteBySubject(TenantId.DEFAULT, ALICE, mark));

    RefreshTokenStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertFalse(restarted.saveUnlessInvalidated(new RefreshTokenRecord("alice-older",
            TenantId.DEFAULT, ALICE, mark.minusMillis(1), EXPIRY, Optional.empty(),
            Optional.empty())),
        "the invalid-before mark was lost in the restart");
    assertTrue(restarted.findByHash("alice-older").isEmpty());
    assertTrue(restarted.saveUnlessInvalidated(new RefreshTokenRecord("alice-at-mark",
            TenantId.DEFAULT, ALICE, mark, EXPIRY, Optional.empty(), Optional.empty())),
        "a record created at the mark is new");
    assertFalse(restarted.rotate("alice-at-mark", new RefreshTokenRecord("alice-stale",
            TenantId.DEFAULT, ALICE, mark.minusMillis(1), EXPIRY, Optional.empty(),
            Optional.empty()), mark.plusSeconds(1)),
        "rotate must check the mark after a restart");
    assertTrue(restarted.findByHash("alice-stale").isEmpty());
    assertFalse(restarted.findByHash("alice-at-mark").orElseThrow().isReplaced(),
        "a refused rotation must not spend the old record");

    assertTrue(restarted.findByHash("acme-alice-1").isPresent());
    assertTrue(restarted.findByHash("bob-1").isPresent());
    assertTrue(restarted.saveUnlessInvalidated(new RefreshTokenRecord("acme-alice-older", acme,
            ALICE, mark.minusMillis(1), EXPIRY, Optional.empty(), Optional.empty())),
        "the mark of one tenant must not reach the same subject name in another tenant");
    assertTrue(restarted.saveUnlessInvalidated(new RefreshTokenRecord("bob-older",
            TenantId.DEFAULT, BOB, mark.minusMillis(1), EXPIRY, Optional.empty(),
            Optional.empty())),
        "the mark of one subject must not reach another subject");

    restarted.deleteBySubject(TenantId.DEFAULT, ALICE, T0.plusSeconds(10));
    assertFalse(restarted.saveUnlessInvalidated(new RefreshTokenRecord("alice-between",
            TenantId.DEFAULT, ALICE, T0.plusSeconds(50), EXPIRY, Optional.empty(),
            Optional.empty())),
        "an earlier mark after the restart moved the stored mark back");
  }
}
