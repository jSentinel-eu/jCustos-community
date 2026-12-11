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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore;
import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore.PresentedHash;
import eu.jsentinel.jcustos.oauth2.api.RefreshTokenFamilyStore.RotationResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract every {@link RefreshTokenFamilyStore} implementation must satisfy.
 *
 * <p>The tests without a prefix cover rotation and reuse detection as they stand
 * since 00.77: the current hash rotates, any other hash revokes the family, and
 * {@link RefreshTokenFamilyStore#classify} never changes anything — not even its
 * {@code default}.</p>
 *
 * <p>The tests whose name starts with {@code R9} cover the issued-hash history added
 * in 00.84.10: {@link RefreshTokenFamilyStore#classify} tells the current hash, a
 * hash the family issued and rotated away, and a hash it never issued apart. It is
 * what lets the authorisation server of the enterprise edition refuse a made-up
 * secret under a known family id without revoking the family. A store that
 * overrides {@code classify} passes; a store that still inherits the
 * {@code default} does not, because the default keeps no history. Such a store
 * overrides {@link #implementsIssuedHashHistory()} to return {@code false} until
 * it has caught up, which skips these tests and documents the gap in its own test
 * class.</p>
 *
 * <p>The tests whose name starts with {@code SB50} cover the limit of that history
 * (00.84.20): once a family has rotated away more hashes than the store keeps, a hash
 * outside the history is never {@link PresentedHash#UNKNOWN} — the store answers
 * {@link PresentedHash#PREVIOUSLY_ISSUED} if it still knows the hash, otherwise
 * {@link PresentedHash#UNDETERMINED}. Otherwise a thief who rotates a stolen token past
 * the history would make the victim's copy look made up and keep the family.</p>
 *
 * <p>The tests whose name starts with {@code SB90} (00.85.00) cover what the SPI demands
 * of revocation beyond a single process: a family revoked by reuse or by
 * {@link RefreshTokenFamilyStore#revokeFamily} stays revoked across a restart, a family
 * the store never recorded is refused ({@link RotationResult#REUSE_DETECTED}) and never
 * created by {@code detectReuse} or {@code consumeAndRotate}, and
 * {@link RefreshTokenFamilyStore#recordIssued} after a revocation starts the family afresh
 * without bringing back a hash from before the revocation.</p>
 *
 * <p>Every binding says what a restart means for its store (since 00.85.00, SB90): a
 * store backed by durable storage overrides {@link #reopen} and returns a new instance
 * over the same storage, a store that lives as long as its process overrides
 * {@link #processScoped()} to return {@code true}. The restart tests then prove that the
 * issued-hash history and every revocation survive a restart, which is the point of
 * keeping them in the store. A binding that does neither fails the restart tests with a
 * message naming both hooks.</p>
 *
 * @since 00.84.10
 */
@ExperimentalJCustosApi
@DisplayName("RefreshTokenFamilyStore — contract")
public interface RefreshTokenFamilyStoreContract {

  /**
   * @return a fresh, empty {@code RefreshTokenFamilyStore}
   */
  RefreshTokenFamilyStore newStore();

  /**
   * @return {@code true} (the default) when the store under test overrides
   *     {@link RefreshTokenFamilyStore#classify} (R9); {@code false} skips its tests
   */
  default boolean implementsIssuedHashHistory() {
    return true;
  }

  /**
   * Simulates a restart. A store backed by durable storage closes {@code store} and
   * returns a new instance over the same storage; the restart tests then read the
   * issued-hash history and the revocations from that instance. The default returns
   * {@code store} itself, which is only right for a store that lives as long as its
   * process: a binding that keeps the default must also override
   * {@link #processScoped()}, otherwise the restart tests fail (since 00.85.00, SB90).
   *
   * @param store the store the test wrote to
   * @return the store to read from after the "restart"
   */
  default RefreshTokenFamilyStore reopen(RefreshTokenFamilyStore store) {
    return store;
  }

  /**
   * Declares that the store under test lives as long as its process, so a restart has
   * nothing to prove and {@link #reopen} may return the store itself. The default
   * {@code false} makes a restart test fail when {@link #reopen} returns the store
   * itself: a durable store overrides {@link #reopen} instead, so that its restart is
   * really tested.
   *
   * @return {@code true} for a store without durable storage, such as an in-memory store
   * @since 00.85.00
   */
  default boolean processScoped() {
    return false;
  }

  String FAMILY = "family-a";
  String OTHER_FAMILY = "family-b";

  /**
   * The hash of a synthetic refresh token, as the callers compute it: hex SHA-256.
   *
   * @param token synthetic token value
   * @return lower-case hex SHA-256 of its UTF-8 bytes
   */
  default String hash(String token) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
          .digest(token.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /**
   * The store a restart test reads from: {@link #reopen} of {@code before}, which must be
   * a new instance unless the binding declared its store {@link #processScoped()} (SB90).
   *
   * @param before the store the test wrote to
   * @return the store after the "restart"
   */
  private RefreshTokenFamilyStore restarted(RefreshTokenFamilyStore before) {
    return StoreRestart.requireRestarted(before, reopen(before), processScoped());
  }

  /**
   * Records {@code FAMILY} with {@code t0} and rotates it {@code rotations} times to
   * {@code t1 … t<rotations>}.
   *
   * @param store     the store under test
   * @param rotations number of rotations
   */
  default void issueAndRotate(RefreshTokenFamilyStore store, int rotations) {
    store.recordIssued(FAMILY, hash("t0"));
    for (int i = 1; i <= rotations; i++) {
      assertEquals(RotationResult.ROTATED,
          store.consumeAndRotate(FAMILY, hash("t" + (i - 1)), hash("t" + i)), "rotation " + i);
    }
  }

  // ── rotation and reuse detection (00.77) ───────────────────────────

  @Test
  @DisplayName("the current hash rotates; replaying the rotated one revokes the whole family")
  default void rotateThenReplayRevokes() {
    RefreshTokenFamilyStore store = newStore();
    store.recordIssued(FAMILY, hash("t0"));
    assertEquals(RotationResult.ROTATED, store.detectReuse(FAMILY, hash("t0")),
        "the pre-check of the current hash neither rotates nor revokes");
    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY, hash("t0"), hash("t1")));
    assertEquals(RotationResult.REUSE_DETECTED,
        store.consumeAndRotate(FAMILY, hash("t0"), hash("t2")), "replay of t0");
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(FAMILY, hash("t1")),
        "the whole family is revoked");
  }

  @Test
  @DisplayName("detectReuse and consumeAndRotate still revoke on any hash that is not current")
  default void anyNonCurrentHashRevokes() {
    RefreshTokenFamilyStore store = newStore();
    store.recordIssued(FAMILY, hash("t0"));
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(FAMILY, hash("made-up")));
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(FAMILY, hash("t0")));

    store.recordIssued(OTHER_FAMILY, hash("o0"));
    assertEquals(RotationResult.REUSE_DETECTED,
        store.consumeAndRotate(OTHER_FAMILY, hash("made-up"), hash("o1")));
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(OTHER_FAMILY, hash("o0")));
  }

  @Test
  @DisplayName("revokeFamily ends one family and leaves the others alone")
  default void revokeFamilyIsPerFamily() {
    RefreshTokenFamilyStore store = newStore();
    store.recordIssued(FAMILY, hash("t0"));
    store.recordIssued(OTHER_FAMILY, hash("o0"));
    store.revokeFamily(FAMILY);
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(FAMILY, hash("t0")));
    assertEquals(RotationResult.ROTATED, store.detectReuse(OTHER_FAMILY, hash("o0")));
  }

  @Test
  @DisplayName("a rotation to the same hash (the token was kept) leaves it current")
  default void rotationToTheSameHash() {
    RefreshTokenFamilyStore store = newStore();
    store.recordIssued(FAMILY, hash("t0"));
    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY, hash("t0"), hash("t0")));
    assertEquals(RotationResult.ROTATED, store.detectReuse(FAMILY, hash("t0")));
  }

  @Test
  @DisplayName("classify changes nothing - not for the current, an earlier, a made-up hash or an unknown family")
  default void classifyHasNoSideEffect() {
    RefreshTokenFamilyStore store = newStore();
    issueAndRotate(store, 2);
    for (String token : List.of("t0", "t1", "t2", "made-up")) {
      assertNotNull(store.classify(FAMILY, hash(token)), token);
    }
    assertNotNull(store.classify("no-such-family", hash("t2")));
    assertEquals(RotationResult.ROTATED, store.detectReuse(FAMILY, hash("t2")),
        "the family is still alive and t2 still current");
    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY, hash("t2"), hash("t3")));
  }

  @Test
  @DisplayName("classify rejects null arguments")
  default void classifyRejectsNull() {
    RefreshTokenFamilyStore store = newStore();
    assertThrows(NullPointerException.class, () -> store.classify(null, hash("t0")));
    assertThrows(NullPointerException.class, () -> store.classify(FAMILY, null));
  }

  @Test
  @DisplayName("of 16 parallel rotations of the current hash exactly one succeeds")
  default void rotationIsAtomic() throws Exception {
    RefreshTokenFamilyStore store = newStore();
    int threads = 16;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      for (int round = 0; round < 10; round++) {
        String family = "race-" + round;
        store.recordIssued(family, hash(family + "-t0"));
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<RotationResult>> outcomes = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
          String next = hash(family + "-next-" + i);
          Callable<RotationResult> rotation = () -> {
            ready.countDown();
            start.await();
            return store.consumeAndRotate(family, hash(family + "-t0"), next);
          };
          outcomes.add(pool.submit(rotation));
        }
        assertTrue(ready.await(10, TimeUnit.SECONDS), "callers did not start");
        start.countDown();
        int rotated = 0;
        for (Future<RotationResult> outcome : outcomes) {
          if (outcome.get(30, TimeUnit.SECONDS) == RotationResult.ROTATED) {
            rotated++;
          }
        }
        assertEquals(1, rotated, "round " + round + ": exactly one presentation may rotate");
      }
    } finally {
      pool.shutdownNow();
    }
  }

  // ── R9: the issued-hash history (00.84.10) ─────────────────────────

  @Test
  @DisplayName("R9: classify tells the current, an earlier issued and a never-issued hash apart")
  default void classifiesIssuedHashes() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore store = newStore();
    store.recordIssued(FAMILY, hash("t0"));
    assertEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash("t0")));
    assertEquals(PresentedHash.UNKNOWN, store.classify(FAMILY, hash("made-up")));

    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY, hash("t0"), hash("t1")));
    assertEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash("t1")));
    assertEquals(PresentedHash.PREVIOUSLY_ISSUED, store.classify(FAMILY, hash("t0")));
    assertEquals(PresentedHash.UNKNOWN, store.classify(FAMILY, hash("made-up")));
  }

  @Test
  @DisplayName("R9: a hash of one family is unknown to another, and an unknown family knows no hash")
  default void historyIsPerFamily() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore store = newStore();
    issueAndRotate(store, 1);
    store.recordIssued(OTHER_FAMILY, hash("o0"));
    assertEquals(PresentedHash.UNKNOWN, store.classify(OTHER_FAMILY, hash("t0")));
    assertEquals(PresentedHash.UNKNOWN, store.classify(OTHER_FAMILY, hash("t1")));
    assertEquals(PresentedHash.UNKNOWN, store.classify("no-such-family", hash("t1")));
  }

  @Test
  @DisplayName("R9: the history holds at least ISSUED_HASH_HISTORY hashes, the current one included")
  default void historyHoldsTheDocumentedMinimum() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore store = newStore();
    int rotations = RefreshTokenFamilyStore.ISSUED_HASH_HISTORY - 1;
    issueAndRotate(store, rotations);
    assertEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash("t" + rotations)));
    for (int i = 0; i < rotations; i++) {
      assertEquals(PresentedHash.PREVIOUSLY_ISSUED, store.classify(FAMILY, hash("t" + i)), "t" + i);
    }
    assertEquals(PresentedHash.UNKNOWN, store.classify(FAMILY, hash("made-up")),
        "within the documented minimum the history is complete");

    // SB50: one rotation more and the oldest hash may leave the history - never as UNKNOWN.
    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY,
        hash("t" + rotations), hash("t" + (rotations + 1))));
    assertNotEquals(PresentedHash.UNKNOWN, store.classify(FAMILY, hash("t0")));
  }

  /**
   * The answers a store may give for a hash that is not current, after the family has
   * rotated {@code rotations} times: within the documented minimum the history is
   * complete; beyond it an earlier hash is never {@link PresentedHash#UNKNOWN} (SB50).
   */
  private static void assertBeyondTheHistory(RefreshTokenFamilyStore store,
                                             RefreshTokenFamilyStoreContract contract,
                                             int rotations) {
    assertEquals(PresentedHash.CURRENT,
        store.classify(FAMILY, contract.hash("t" + rotations)), "after " + rotations);
    int kept = RefreshTokenFamilyStore.ISSUED_HASH_HISTORY - 1;
    for (int i = 0; i < rotations; i++) {
      PresentedHash presented = store.classify(FAMILY, contract.hash("t" + i));
      if (i >= rotations - kept) {
        assertEquals(PresentedHash.PREVIOUSLY_ISSUED, presented,
            "t" + i + " after " + rotations + " rotations is within the documented minimum");
      } else {
        assertTrue(presented == PresentedHash.PREVIOUSLY_ISSUED
                || presented == PresentedHash.UNDETERMINED,
            "t" + i + " after " + rotations + " rotations must not be " + presented);
      }
    }
    PresentedHash madeUp = store.classify(FAMILY, contract.hash("made-up"));
    assertTrue(madeUp == PresentedHash.UNKNOWN || madeUp == PresentedHash.UNDETERMINED,
        "a made-up hash after " + rotations + " rotations must not be " + madeUp);
  }

  @Test
  @DisplayName("SB50: at the edge of the history (15, 16, 17 rotations) an earlier hash is never UNKNOWN")
  default void historyEdge() {
    assumeTrue(implementsIssuedHashHistory());
    int minimum = RefreshTokenFamilyStore.ISSUED_HASH_HISTORY;
    for (int rotations : new int[] {minimum - 1, minimum, minimum + 1}) {
      RefreshTokenFamilyStore store = newStore();
      issueAndRotate(store, rotations);
      assertBeyondTheHistory(store, this, rotations);
    }
  }

  @Test
  @DisplayName("SB50: after 40 rotations the first hash is not UNKNOWN, nor after a restart")
  default void historyBeyondItsReachIsNeverUnknown() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore before = newStore();
    int rotations = 40;
    issueAndRotate(before, rotations);
    assertNotEquals(PresentedHash.UNKNOWN, before.classify(FAMILY, hash("t0")));
    assertBeyondTheHistory(before, this, rotations);

    RefreshTokenFamilyStore after = restarted(before);
    assertNotEquals(PresentedHash.UNKNOWN, after.classify(FAMILY, hash("t0")));
    assertBeyondTheHistory(after, this, rotations);
    assertEquals(RotationResult.REUSE_DETECTED, after.detectReuse(FAMILY, hash("t0")),
        "the caller's fallback for an undetermined hash revokes the family");
  }

  @Test
  @DisplayName("R9: classifying a made-up hash many times never revokes the family")
  default void madeUpHashesDoNotRevoke() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore store = newStore();
    issueAndRotate(store, 3);
    for (int i = 0; i < 100; i++) {
      assertEquals(PresentedHash.UNKNOWN, store.classify(FAMILY, hash("made-up-" + i)));
    }
    assertEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash("t3")));
    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY, hash("t3"), hash("t4")));
    assertEquals(PresentedHash.PREVIOUSLY_ISSUED, store.classify(FAMILY, hash("t3")));
  }

  @Test
  @DisplayName("R9: a revoked family has no current hash")
  default void revokedFamilyHasNoCurrentHash() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore store = newStore();
    issueAndRotate(store, 2);
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(FAMILY, hash("t0")), "reuse");
    for (String token : List.of("t0", "t1", "t2")) {
      assertNotEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash(token)), token);
    }

    store.recordIssued(OTHER_FAMILY, hash("o0"));
    assertEquals(PresentedHash.CURRENT, store.classify(OTHER_FAMILY, hash("o0")));
    store.revokeFamily(OTHER_FAMILY);
    assertNotEquals(PresentedHash.CURRENT, store.classify(OTHER_FAMILY, hash("o0")));
  }

  @Test
  @DisplayName("R9: a rotation to the same hash keeps it current")
  default void rotationToTheSameHashStaysCurrent() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore store = newStore();
    store.recordIssued(FAMILY, hash("t0"));
    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY, hash("t0"), hash("t0")));
    assertEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash("t0")));
  }

  @Test
  @DisplayName("R9: after a restart the history is still there - an earlier hash is reuse, a made-up one is unknown")
  default void historySurvivesARestart() {
    assumeTrue(implementsIssuedHashHistory());
    RefreshTokenFamilyStore before = newStore();
    issueAndRotate(before, 3);
    before.recordIssued(OTHER_FAMILY, hash("o0"));

    RefreshTokenFamilyStore after = restarted(before);
    assertEquals(PresentedHash.CURRENT, after.classify(FAMILY, hash("t3")));
    assertEquals(PresentedHash.PREVIOUSLY_ISSUED, after.classify(FAMILY, hash("t1")));
    assertEquals(PresentedHash.UNKNOWN, after.classify(FAMILY, hash("made-up")));
    assertEquals(PresentedHash.CURRENT, after.classify(OTHER_FAMILY, hash("o0")));
    assertEquals(RotationResult.ROTATED, after.consumeAndRotate(FAMILY, hash("t3"), hash("t4")));
    assertEquals(PresentedHash.PREVIOUSLY_ISSUED, after.classify(FAMILY, hash("t3")));
  }
  // ── SB90: revocation across a restart, unknown and re-recorded families (00.85.00) ──

  @Test
  @DisplayName("SB90: after a restart a family revoked by reuse or by revokeFamily stays revoked, a live one still rotates")
  default void revocationSurvivesARestart() {
    RefreshTokenFamilyStore before = newStore();
    issueAndRotate(before, 2);
    assertEquals(RotationResult.REUSE_DETECTED, before.detectReuse(FAMILY, hash("t0")),
        "replaying t0 revokes the family");
    before.recordIssued(OTHER_FAMILY, hash("o0"));
    before.revokeFamily(OTHER_FAMILY);
    String liveFamily = "family-c";
    before.recordIssued(liveFamily, hash("c0"));

    RefreshTokenFamilyStore after = restarted(before);
    // The hash that was current at the revocation comes first: a store that re-revokes on
    // an earlier hash must not hide a revocation it lost.
    Map<String, List<String>> revoked = new LinkedHashMap<>();
    revoked.put(FAMILY, List.of("t2", "t1", "t0"));
    revoked.put(OTHER_FAMILY, List.of("o0"));
    if (implementsIssuedHashHistory()) {
      revoked.forEach((family, tokens) -> tokens.forEach(token ->
          assertNotEquals(PresentedHash.CURRENT, after.classify(family, hash(token)),
              family + " with " + token + " after a restart: a revoked family has no current hash")));
    }
    revoked.forEach((family, tokens) -> {
      for (String token : tokens) {
        String what = family + " with " + token + " after a restart";
        assertEquals(RotationResult.REUSE_DETECTED, after.detectReuse(family, hash(token)),
            what + ": the revocation must be durable");
        assertEquals(RotationResult.REUSE_DETECTED,
            after.consumeAndRotate(family, hash(token), hash("n")),
            what + ": the revocation must be durable");
      }
    });

    if (implementsIssuedHashHistory()) {
      assertEquals(PresentedHash.CURRENT, after.classify(liveFamily, hash("c0")));
    }
    assertEquals(RotationResult.ROTATED, after.consumeAndRotate(liveFamily, hash("c0"), hash("c1")),
        "a family that was not revoked still rotates after a restart");
    assertEquals(RotationResult.ROTATED, after.detectReuse(liveFamily, hash("c1")));
  }

  @Test
  @DisplayName("SB90: a family the store never recorded is refused, and refusing it does not create it")
  default void unknownFamilyIsRefused() {
    RefreshTokenFamilyStore store = newStore();
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse("never-recorded", hash("x")),
        "detectReuse: an unknown token is reuse");
    assertEquals(RotationResult.REUSE_DETECTED,
        store.consumeAndRotate("never-recorded-2", hash("x"), hash("y")),
        "consumeAndRotate: an unknown family must not be created on the fly");
    if (implementsIssuedHashHistory()) {
      assertEquals(PresentedHash.UNKNOWN, store.classify("never-recorded-2", hash("y")),
          "the refused rotation must not have recorded the new hash");
    }
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse("never-recorded-2", hash("y")),
        "the refused rotation must not have created the family");
  }

  @Test
  @DisplayName("SB90: recordIssued after a revocation starts the family afresh, its old hashes stay refused")
  default void recordIssuedAfterRevocationStartsAfresh() {
    RefreshTokenFamilyStore store = newStore();
    issueAndRotate(store, 1);
    store.revokeFamily(FAMILY);
    store.recordIssued(FAMILY, hash("r0"));
    if (implementsIssuedHashHistory()) {
      assertEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash("r0")));
      for (String token : List.of("t0", "t1")) {
        assertNotEquals(PresentedHash.CURRENT, store.classify(FAMILY, hash(token)),
            token + " from before the revocation");
      }
    }
    assertEquals(RotationResult.ROTATED, store.consumeAndRotate(FAMILY, hash("r0"), hash("r1")),
        "the family recorded afresh rotates");
    assertEquals(RotationResult.REUSE_DETECTED,
        store.consumeAndRotate(FAMILY, hash("t1"), hash("x")),
        "the current hash from before the revocation is reuse, not current");
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(FAMILY, hash("r1")),
        "the reuse revoked the family recorded afresh");

    store.recordIssued(OTHER_FAMILY, hash("o0"));
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(OTHER_FAMILY, hash("made-up")));
    store.recordIssued(OTHER_FAMILY, hash("p0"));
    assertEquals(RotationResult.REUSE_DETECTED, store.detectReuse(OTHER_FAMILY, hash("o0")),
        "after a revocation by reuse the old current hash stays refused");
  }
}
