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

import eu.jsentinel.jcustos.authentication.ApiKeyRecord;
import eu.jsentinel.jcustos.authentication.ApiKeyStore;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every {@link ApiKeyStore} implementation must satisfy.
 *
 * <p>The tests whose name starts with {@code SB87} cover the interplay of
 * {@link ApiKeyStore#markUsed(String, Instant)} and
 * {@link ApiKeyStore#revoke(String, Instant)} on the same key, sequentially
 * and concurrently. A store whose {@code markUsed} reads the whole record and
 * writes it back without a lock, a column update or a version check passes
 * every other test, but a revocation that arrives between its read and its
 * write is silently undone and the revoked key authenticates again. Such a
 * store fails {@link #revocationSurvivesConcurrentUse()}; a store that
 * rebuilds the record from a subset of its fields fails
 * {@link #markUsedKeepsRevocation()} or
 * {@link #markUsedDoesNotTouchOtherFields()}. There is no opt-out: a store
 * that fails them can lose a revocation.</p>
 *
 * <p>Restart (SL199, since 00.87.00): {@code sl199RevocationSurvivesARestart} restarts the
 * store with {@link #reopen(ApiKeyStore)}: a revoked key is still revoked at its time, a
 * deleted one stays deleted. A durable store overrides {@code reopen}, a store that lives as
 * long as its process {@link #processScoped()}; a binding that does neither fails it (see
 * {@link StoreRestart}).</p>
 */
@DisplayName("ApiKeyStore — contract")
public interface ApiKeyStoreContract {

  /**
   * @return a fresh, empty {@code ApiKeyStore}
   */
  ApiKeyStore newStore();

  Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
  Instant EXPIRY = T0.plusSeconds(3600);
  SubjectId ALICE = new SubjectId("alice");
  SubjectId BOB = new SubjectId("bob");

  /**
   * Builds a sample API-key record.
   *
   * @param hash    key hash
   * @param subject subject
   * @param name    human-readable label
   * @return new record
   */
  default ApiKeyRecord key(String hash, SubjectId subject, String name) {
    return new ApiKeyRecord(
        hash, TenantId.DEFAULT, subject, name,
        Set.of(new PermissionName("doc:read")),
        T0, Optional.of(EXPIRY), Optional.empty(), Optional.empty());
  }

  @Test
  @DisplayName("save + findByHash round-trip")
  default void saveAndFind() {
    ApiKeyStore store = newStore();
    ApiKeyRecord r = key("h1", ALICE, "ci");
    store.save(r);
    assertEquals(Optional.of(r), store.findByHash("h1"));
  }

  @Test
  @DisplayName("listBySubject returns records in insertion order")
  default void listBySubjectInsertionOrder() {
    ApiKeyStore store = newStore();
    ApiKeyRecord a = key("h1", ALICE, "ci");
    ApiKeyRecord b = key("h2", ALICE, "report");
    ApiKeyRecord other = key("h3", BOB, "ci");
    store.save(a);
    store.save(b);
    store.save(other);

    assertEquals(List.of(a, b), store.listBySubject(TenantId.DEFAULT, ALICE));
  }

  @Test
  @DisplayName("listBySubject is tenant-scoped")
  default void listBySubjectTenantScoped() {
    ApiKeyStore store = newStore();
    ApiKeyRecord defaultKey = key("h1", ALICE, "ci");
    ApiKeyRecord acmeKey = new ApiKeyRecord(
        "h2", new TenantId("acme"), ALICE, "ci", Set.of(),
        T0, Optional.of(EXPIRY), Optional.empty(), Optional.empty());
    store.save(defaultKey);
    store.save(acmeKey);

    assertEquals(List.of(acmeKey), store.listBySubject(new TenantId("acme"), ALICE));
  }

  @Test
  @DisplayName("markUsed updates lastUsedAt and returns true; unknown returns false")
  default void markUsedLifecycle() {
    ApiKeyStore store = newStore();
    store.save(key("h1", ALICE, "ci"));
    assertTrue(store.markUsed("h1", T0.plusSeconds(60)));
    assertEquals(Optional.of(T0.plusSeconds(60)),
        store.findByHash("h1").orElseThrow().lastUsedAt());
    assertFalse(store.markUsed("ghost", T0.plusSeconds(60)));
  }

  @Test
  @DisplayName("SB87: markUsed on a revoked key keeps the revocation")
  default void markUsedKeepsRevocation() {
    ApiKeyStore store = newStore();
    store.save(key("h1", ALICE, "ci"));
    assertTrue(store.revoke("h1", T0.plusSeconds(60)));
    assertTrue(store.markUsed("h1", T0.plusSeconds(120)));

    ApiKeyRecord stored = store.findByHash("h1").orElseThrow();
    assertTrue(stored.isRevoked(), "markUsed must not undo a revocation");
    assertEquals(Optional.of(T0.plusSeconds(60)), stored.revokedAt());
    assertEquals(Optional.of(T0.plusSeconds(120)), stored.lastUsedAt());
  }

  @Test
  @DisplayName("SB87: markUsed changes lastUsedAt only")
  default void markUsedDoesNotTouchOtherFields() {
    ApiKeyStore store = newStore();
    ApiKeyRecord original = new ApiKeyRecord(
        "h1", new TenantId("acme"), ALICE, "deploy",
        Set.of(new PermissionName("doc:read"), new PermissionName("doc:write")),
        T0, Optional.of(EXPIRY), Optional.of(T0.plusSeconds(10)), Optional.empty());
    store.save(original);
    Instant at = T0.plusSeconds(60);

    assertTrue(store.markUsed("h1", at));

    assertEquals(Optional.of(original.withLastUsedAt(at)), store.findByHash("h1"),
        "tenant, subject, name, scopes, creation, expiry and revocation must stay as stored");
  }

  /**
   * Plays 200 rounds; each saves a fresh key, lets eight threads mark it used
   * and revokes it once while they do. A {@code markUsed} that writes back a
   * copy read before the revocation clears {@code revokedAt} again and fails
   * the round. Every wait is bounded, so a store that hangs fails the test
   * instead of blocking the run.
   *
   * @throws Exception when a thread of the round fails or times out
   */
  @Test
  @DisplayName("SB87: a revocation survives markUsed calls running at the same time")
  default void revocationSurvivesConcurrentUse() throws Exception {
    ApiKeyStore store = newStore();
    int users = 8;
    int rounds = 200;
    int maxCallsPerUser = 32;
    ExecutorService pool = Executors.newFixedThreadPool(users + 1);
    try {
      for (int round = 0; round < rounds; round++) {
        String hash = "race-" + round;
        store.save(key(hash, ALICE, "race"));
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch inUse = new CountDownLatch(users);
        CountDownLatch revocationDone = new CountDownLatch(1);
        Instant usedAt = T0.plusSeconds(1);
        List<Future<Integer>> uses = new ArrayList<>();
        for (int u = 0; u < users; u++) {
          uses.add(pool.submit(() -> {
            start.await();
            int calls = 0;
            try {
              store.markUsed(hash, usedAt);
              calls++;
            } finally {
              inUse.countDown();
            }
            // keep using the key until the revocation is through, bounded so
            // that a lock which lets the users barge cannot starve revoke
            while (revocationDone.getCount() > 0 && calls < maxCallsPerUser
                && !Thread.currentThread().isInterrupted()) {
              store.markUsed(hash, usedAt);
              calls++;
            }
            // and use it once more after the revocation
            if (!revocationDone.await(30, TimeUnit.SECONDS)) {
              throw new IllegalStateException("the revocation did not finish");
            }
            store.markUsed(hash, usedAt);
            return calls + 1;
          }));
        }
        Future<Boolean> revocation = pool.submit(() -> {
          try {
            start.await();
            // revoke while every user thread is inside its markUsed loop
            if (!inUse.await(30, TimeUnit.SECONDS)) {
              throw new IllegalStateException("the markUsed threads did not start");
            }
            return store.revoke(hash, T0.plusSeconds(2));
          } finally {
            revocationDone.countDown();
          }
        });
        start.countDown();

        assertTrue(revocation.get(30, TimeUnit.SECONDS),
            "round " + round + ": revoke of an active key must return true");
        for (Future<Integer> use : uses) {
          use.get(30, TimeUnit.SECONDS);
        }
        ApiKeyRecord stored = store.findByHash(hash).orElseThrow();
        assertTrue(stored.isRevoked(),
            "round " + round + ": a markUsed running at the same time undid the revocation");
        assertEquals(Optional.of(T0.plusSeconds(2)), stored.revokedAt(),
            "round " + round + ": revokedAt must be the instant of the one revocation");
        assertFalse(store.revoke(hash, T0.plusSeconds(3)),
            "round " + round + ": the key must stay revoked");
      }
    } finally {
      pool.shutdownNow();
      // bounded, so a store that hangs cannot block the test run
      pool.awaitTermination(30, TimeUnit.SECONDS);
    }
  }

  @Test
  @DisplayName("revoke flips a not-yet-revoked record; second call is idempotent")
  default void revokeIdempotent() {
    ApiKeyStore store = newStore();
    store.save(key("h1", ALICE, "ci"));
    assertTrue(store.revoke("h1", T0.plusSeconds(60)));
    assertTrue(store.findByHash("h1").orElseThrow().isRevoked());
    assertFalse(store.revoke("h1", T0.plusSeconds(120)));
  }

  @Test
  @DisplayName("deleteByHash drops the record; unknown returns false")
  default void deleteByHash() {
    ApiKeyStore store = newStore();
    store.save(key("h1", ALICE, "ci"));
    assertTrue(store.deleteByHash("h1"));
    assertTrue(store.findByHash("h1").isEmpty());
    assertFalse(store.deleteByHash("h1"));
  }

  @Test
  @DisplayName("purgeExpired drops records whose expiresAt is at or before now")
  default void purgeExpired() {
    ApiKeyStore store = newStore();
    ApiKeyRecord shortLived = new ApiKeyRecord(
        "h-short", TenantId.DEFAULT, ALICE, "tmp", Set.of(),
        T0, Optional.of(T0.plusSeconds(60)), Optional.empty(), Optional.empty());
    ApiKeyRecord longLived = key("h-long", ALICE, "ci");
    store.save(shortLived);
    store.save(longLived);

    assertEquals(1, store.purgeExpired(T0.plusSeconds(60)));
    assertTrue(store.findByHash("h-long").isPresent());
  }

  @Test
  @DisplayName("blank / null arguments are rejected uniformly")
  default void invalidArgumentsRejected() {
    ApiKeyStore store = newStore();
    assertThrows(IllegalArgumentException.class, () -> store.findByHash(""));
    assertThrows(NullPointerException.class, () -> store.save(null));
    assertThrows(NullPointerException.class, () -> store.listBySubject(null, ALICE));
    assertThrows(NullPointerException.class,
        () -> store.listBySubject(TenantId.DEFAULT, null));
    assertThrows(IllegalArgumentException.class,
        () -> store.markUsed("", T0.plusSeconds(60)));
    assertThrows(NullPointerException.class, () -> store.markUsed("h1", null));
    assertThrows(IllegalArgumentException.class,
        () -> store.revoke("", T0.plusSeconds(60)));
    assertThrows(IllegalArgumentException.class, () -> store.deleteByHash(""));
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
  default ApiKeyStore reopen(ApiKeyStore store) {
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
  @DisplayName("SL199: a revoked key stays revoked and a deleted one deleted after a restart")
  default void sl199RevocationSurvivesARestart() {
    ApiKeyStore store = newStore();
    store.save(key("h-revoked", ALICE, "ci"));
    store.save(key("h-live", ALICE, "cli"));
    store.save(key("h-deleted", BOB, "old"));
    Instant revokedAt = T0.plusSeconds(10);
    assertTrue(store.revoke("h-revoked", revokedAt));
    assertTrue(store.deleteByHash("h-deleted"));

    ApiKeyStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    ApiKeyRecord revoked = restarted.findByHash("h-revoked")
        .orElseThrow(() -> new AssertionError("a revoked key was lost in the restart"));
    assertTrue(revoked.isRevoked(), "a revoked key is valid again after a restart");
    assertEquals(Optional.of(revokedAt), revoked.revokedAt());
    assertTrue(restarted.findByHash("h-deleted").isEmpty(), "a deleted key came back");
    assertFalse(restarted.findByHash("h-live").orElseThrow().isRevoked());
  }
}
