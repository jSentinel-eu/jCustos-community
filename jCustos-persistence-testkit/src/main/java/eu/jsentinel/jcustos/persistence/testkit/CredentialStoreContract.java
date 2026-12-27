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
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract every {@link CredentialStore} implementation must satisfy.
 *
 * <p>The SPI has no insert operation - credentials are created by the
 * application's own registration path - so the contract asks the store under
 * test to be created with its rows: {@link #newStore(CredentialRecord...)}.</p>
 *
 * <p>The tests whose name starts with {@code JS-SEC-161} cover the rotation
 * proof added in 00.84.00: the store persists
 * {@link CredentialRecord#secretChangedAt()} and
 * {@link CredentialRecord#compromisedSince()}, a status change moves the
 * compromise marker as {@link CredentialRecord#withStatus} does, a new secret
 * written with {@link CredentialStore#replaceSecretIfCurrent} records the
 * change and clears the marker, a rehash keeps both, and
 * {@link CredentialStore#updateStatusIfUnchanged} compares the whole record.
 * Since 00.87.00 (SL044) {@link CredentialStore#replaceSecretIfUnchanged}
 * compares the whole record as well, so a status set between the read and
 * the write of a password change does not lose its compromise marker.
 * Without them {@code CredentialLifecycleService} cannot refuse to re-enable a
 * credential whose compromised secret was never replaced. A store that still
 * inherits the SPI defaults overrides {@link #implementsRotationProof()} to
 * return {@code false} until it has caught up, which skips these tests and
 * documents the gap in its own test class.</p>
 *
 * <h2>Concurrent writes (SB88, CWE-362)</h2>
 * <p>Since 00.85.00 the contract also races the writes against each other.
 * Every compare-and-swap operation is run by 16 threads with one witness in
 * several rounds, and exactly one of them must win. A status change and a
 * concurrent hash write on the same row
 * ({@link #statusAndHashWritesDoNotOverwriteEachOther()},
 * {@link #statusAndNewSecretWritesDoNotOverwriteEachOther()}) must each keep
 * the other's columns: when both report
 * {@link CredentialUpdateResult.Updated}, the row holds the new status
 * <em>and</em> the new hash. A store that compares the witness atomically but
 * writes back a whole row it computed from an earlier read - a hand-written
 * {@code UPDATE ... SET <all columns> WHERE username = ? AND encoded_hash = ?},
 * an ORM {@code merge} without {@code @Version} - passed the contract until
 * 00.84.10 and silently undid a concurrent {@code COMPROMISED} or
 * {@code LOCKED}. Such a store now fails; the remedy is a version guard
 * ({@code WHERE version = ?}) or column updates that set only the columns the
 * operation owns. A race cannot prove the absence of a fault, so the rounds
 * raise the chance of catching one; a store whose writes overlap only in a
 * rare window may still pass.</p>
 *
 * <p>Restart (SL199, since 00.87.00): {@code sl199CompromiseSurvivesARestart} restarts the
 * store with {@link #reopen(CredentialStore)}: a {@code COMPROMISED} status and its
 * {@link CredentialRecord#compromisedSince()} are still there. A durable store overrides
 * {@code reopen}, a store that lives as long as its process {@link #processScoped()}; a binding
 * that does neither fails it (see {@link StoreRestart}).</p>
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
@DisplayName("CredentialStore — contract")
public interface CredentialStoreContract {

  /**
   * @param rows the records the store holds when the test starts
   * @return a fresh store holding exactly {@code rows}
   */
  CredentialStore newStore(CredentialRecord... rows);

  /**
   * @return {@code true} (the default) when the store under test keeps the
   *     rotation proof of JS-SEC-161; {@code false} skips its tests
   */
  default boolean implementsRotationProof() {
    return true;
  }

  Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
  Instant T1 = T0.plusSeconds(60);
  Instant T2 = T0.plusSeconds(120);
  Instant T3 = T0.plusSeconds(180);

  /**
   * @param username user name
   * @param status   status
   * @return a fresh record at version 1, secret set at {@link #T0}
   */
  default CredentialRecord row(String username, CredentialStatus status) {
    return CredentialRecord.initial(username, "encoded-" + username + "-v0", status, T0);
  }

  @Test
  @DisplayName("findByUsername returns the stored row; an unknown name is empty")
  default void findReturnsTheRow() {
    CredentialRecord alice = row("alice", CredentialStatus.ACTIVE);
    CredentialStore store = newStore(alice);
    assertEquals(alice.encodedHash(), store.findByUsername("alice").orElseThrow().encodedHash());
    assertEquals(CredentialStatus.ACTIVE, store.findByUsername("alice").orElseThrow().status());
    assertTrue(store.findByUsername("nobody").isEmpty());
  }

  @Test
  @DisplayName("updateHashIfCurrent swaps on a matching witness and is Stale or NotFound otherwise")
  default void hashCompareAndSwap() {
    CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
    assertSame(CredentialUpdateResult.Stale.INSTANCE,
        store.updateHashIfCurrent("alice", "not-the-witness", "encoded-x", T1));
    assertSame(CredentialUpdateResult.NotFound.INSTANCE,
        store.updateHashIfCurrent("nobody", "w", "encoded-x", T1));

    CredentialUpdateResult.Updated updated = assertInstanceOf(CredentialUpdateResult.Updated.class,
        store.updateHashIfCurrent("alice", "encoded-alice-v0", "encoded-alice-v1", T1));
    assertEquals("encoded-alice-v1", updated.newRecord().encodedHash());
    assertEquals("encoded-alice-v1", store.findByUsername("alice").orElseThrow().encodedHash());
    assertTrue(store.findByUsername("alice").orElseThrow().version() > 1L);
  }

  @Test
  @DisplayName("updateStatusIfCurrent swaps on a matching status and is Stale or NotFound otherwise")
  default void statusCompareAndSwap() {
    CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
    assertSame(CredentialUpdateResult.Stale.INSTANCE,
        store.updateStatusIfCurrent("alice", CredentialStatus.LOCKED, CredentialStatus.ACTIVE, T1));
    assertSame(CredentialUpdateResult.NotFound.INSTANCE,
        store.updateStatusIfCurrent("nobody", CredentialStatus.ACTIVE, CredentialStatus.LOCKED, T1));
    assertInstanceOf(CredentialUpdateResult.Updated.class,
        store.updateStatusIfCurrent("alice", CredentialStatus.ACTIVE, CredentialStatus.LOCKED, T1));
    assertEquals(CredentialStatus.LOCKED, store.findByUsername("alice").orElseThrow().status());
  }

  /**
   * Runs {@code threads} calls at once, each on a thread of its own, behind
   * one shared start signal, and returns their results in call order. The
   * pool is shut down in every case; a call may take 30 seconds.
   *
   * @param threads number of concurrent calls; at least one
   * @param call    builds call {@code i} for {@code i} in {@code [0, threads)}
   * @param <T>     result type of the calls
   * @return the results, in the order of {@code i}
   * @throws Exception when a call failed or did not finish in time
   * @since 00.85.00
   */
  default <T> List<T> race(int threads, IntFunction<Callable<T>> call) throws Exception {
    return ContractRace.run(threads, call);
  }

  @Test
  @DisplayName("of 16 concurrent hash swaps with one witness exactly one wins, in 50 rounds")
  default void hashSwapIsAtomic() throws Exception {
    for (int round = 0; round < 50; round++) {
      CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
      List<CredentialUpdateResult> outcomes = this.<CredentialUpdateResult>race(16, i -> () ->
          store.updateHashIfCurrent("alice", "encoded-alice-v0", "encoded-alice-" + i, T1));
      assertOneWinner(store, outcomes, "updateHashIfCurrent", round);
    }
  }

  // ── SB88: concurrent writes ─────────────────────────────────────────

  @Test
  @DisplayName("SB88: of 16 concurrent status swaps with one expected status exactly one wins, in 50 rounds")
  default void statusSwapIsAtomic() throws Exception {
    for (int round = 0; round < 50; round++) {
      CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
      List<CredentialUpdateResult> outcomes = this.<CredentialUpdateResult>race(16, i -> () ->
          store.updateStatusIfCurrent("alice", CredentialStatus.ACTIVE, CredentialStatus.LOCKED,
              T1.plusMillis(i)));
      assertOneWinner(store, outcomes, "updateStatusIfCurrent", round);
    }
  }

  @Test
  @DisplayName("SB88: of 16 concurrent new secrets over one witness exactly one wins, in 50 rounds")
  default void newSecretSwapIsAtomic() throws Exception {
    for (int round = 0; round < 50; round++) {
      CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
      List<CredentialUpdateResult> outcomes = this.<CredentialUpdateResult>race(16, i -> () ->
          store.replaceSecretIfCurrent("alice", "encoded-alice-v0", "encoded-alice-new-" + i, T1));
      assertOneWinner(store, outcomes, "replaceSecretIfCurrent", round);
    }
  }

  @Test
  @DisplayName("SB88: of 16 concurrent status changes over one judged record exactly one wins, in 50 rounds")
  default void unchangedStatusSwapIsAtomic() throws Exception {
    for (int round = 0; round < 50; round++) {
      CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
      CredentialRecord judged = store.findByUsername("alice").orElseThrow();
      List<CredentialUpdateResult> outcomes = this.<CredentialUpdateResult>race(16, i -> () ->
          store.updateStatusIfUnchanged(judged, CredentialStatus.LOCKED, T1.plusMillis(i)));
      assertOneWinner(store, outcomes, "updateStatusIfUnchanged", round);
    }
  }

  @Test
  @DisplayName("SB88: a status change and a concurrent rehash keep each other's columns, in 200 rounds")
  default void statusAndHashWritesDoNotOverwriteEachOther() throws Exception {
    for (int round = 0; round < 200; round++) {
      CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
      Callable<CredentialUpdateResult> compromise = () -> store.updateStatusIfCurrent(
          "alice", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED, T1);
      Callable<CredentialUpdateResult> rehash = () -> store.updateHashIfCurrent(
          "alice", "encoded-alice-v0", "encoded-alice-v1", T2);
      List<CredentialUpdateResult> outcomes =
          this.<CredentialUpdateResult>race(2, i -> i == 0 ? compromise : rehash);
      CredentialRecord stored = store.findByUsername("alice").orElseThrow();

      if (bothUpdated(outcomes)) {
        int r = round;
        assertEquals(CredentialStatus.COMPROMISED, stored.status(),
            () -> "a hash write undid the concurrent status change (round " + r + ")");
        assertEquals("encoded-alice-v1", stored.encodedHash(),
            () -> "a status change undid the concurrent hash write (round " + r + ")");
        if (implementsRotationProof()) {
          assertEquals(T1, stored.compromisedSince(),
              () -> "a hash write undid the concurrent compromise marker (round " + r + ")");
        }
        assertWrittenByOneOf(stored, outcomes, round);
      } else {
        assertOnlyTheWinnerStored(stored, outcomes, round);
      }
    }
  }

  @Test
  @DisplayName("SB88 / JS-SEC-161: a status change and a concurrent new secret keep each other's columns, in 200 rounds")
  default void statusAndNewSecretWritesDoNotOverwriteEachOther() throws Exception {
    assumeTrue(implementsRotationProof());
    for (int round = 0; round < 200; round++) {
      CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
      Callable<CredentialUpdateResult> compromise = () -> store.updateStatusIfCurrent(
          "alice", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED, T1);
      Callable<CredentialUpdateResult> newSecret = () -> store.replaceSecretIfCurrent(
          "alice", "encoded-alice-v0", "encoded-alice-v1", T2);
      List<CredentialUpdateResult> outcomes =
          this.<CredentialUpdateResult>race(2, i -> i == 0 ? compromise : newSecret);
      CredentialRecord stored = store.findByUsername("alice").orElseThrow();

      if (bothUpdated(outcomes)) {
        int r = round;
        // Either order is fine: status first leaves COMPROMISED with the marker
        // set again at T2 by CredentialRecord, secret first leaves the marker at T1.
        assertEquals(CredentialStatus.COMPROMISED, stored.status(),
            () -> "a new secret undid the concurrent status change (round " + r + ")");
        assertEquals("encoded-alice-v1", stored.encodedHash(),
            () -> "a status change undid the concurrent new secret (round " + r + ")");
        assertEquals(T2, stored.secretChangedAt(),
            () -> "a status change undid the recorded rotation (round " + r + ")");
        assertNotNull(stored.compromisedSince(),
            () -> "a new secret undid the concurrent compromise marker (round " + r + ")");
        assertTrue(stored.secretRotationRequired());
        assertWrittenByOneOf(stored, outcomes, round);
      } else {
        assertOnlyTheWinnerStored(stored, outcomes, round);
      }
    }
  }

  private static boolean bothUpdated(List<CredentialUpdateResult> outcomes) {
    return outcomes.stream().allMatch(CredentialUpdateResult.Updated.class::isInstance);
  }

  private static List<CredentialRecord> winners(List<CredentialUpdateResult> outcomes) {
    return outcomes.stream()
        .filter(CredentialUpdateResult.Updated.class::isInstance)
        .map(outcome -> ((CredentialUpdateResult.Updated) outcome).newRecord())
        .toList();
  }

  /** Exactly one call won, the others are Stale, and the row is the winner's record. */
  private static void assertOneWinner(CredentialStore store, List<CredentialUpdateResult> outcomes,
                                      String operation, int round) {
    List<CredentialRecord> winners = winners(outcomes);
    assertEquals(1, winners.size(), () -> operation + ": " + winners.size() + " of "
        + outcomes.size() + " calls with one witness won (round " + round + ")");
    long stale = outcomes.stream().filter(CredentialUpdateResult.Stale.class::isInstance).count();
    assertEquals(outcomes.size() - 1L, stale,
        () -> operation + ": every losing call must be Stale (round " + round + ")");
    assertEquals(winners.getFirst(), store.findByUsername("alice").orElseThrow(),
        () -> operation + ": the stored row is not the winner's record (round " + round + ")");
  }

  /** Both calls won: the row is the record the later of them reported. */
  private static void assertWrittenByOneOf(CredentialRecord stored,
                                           List<CredentialUpdateResult> outcomes, int round) {
    assertTrue(winners(outcomes).contains(stored),
        () -> "the stored row is neither write's reported record (round " + round + ")");
  }

  /** One call was refused: the row shows the winner's write and nothing of the other. */
  private static void assertOnlyTheWinnerStored(CredentialRecord stored,
                                                List<CredentialUpdateResult> outcomes,
                                                int round) {
    List<CredentialRecord> winners = winners(outcomes);
    assertEquals(1, winners.size(),
        () -> "two writes over matching witnesses, and neither won (round " + round + ")");
    assertTrue(outcomes.stream().noneMatch(CredentialUpdateResult.NotFound.class::isInstance),
        () -> "the row went missing during the race (round " + round + ")");
    assertEquals(winners.getFirst(), stored,
        () -> "the stored row mixes both writes although one was refused (round " + round + ")");
  }

  // ── JS-SEC-161: rotation proof ──────────────────────────────────────

  @Test
  @DisplayName("JS-SEC-161: the store declares that it keeps the rotation proof")
  default void declaresTheProof() {
    assumeTrue(implementsRotationProof());
    assertTrue(newStore().recordsSecretRotation());
  }

  @Test
  @DisplayName("JS-SEC-161: both components are persisted as handed in")
  default void componentsArePersisted() {
    assumeTrue(implementsRotationProof());
    CredentialRecord seeded = new CredentialRecord("alice", "encoded-alice-v0",
        CredentialStatus.DISABLED, 3L, T0, T2, T1, T2);
    CredentialStore store = newStore(seeded);
    CredentialRecord read = store.findByUsername("alice").orElseThrow();
    assertEquals(T1, read.secretChangedAt());
    assertEquals(T2, read.compromisedSince());
    assertTrue(read.secretRotationRequired());
  }

  @Test
  @DisplayName("JS-SEC-161: entering COMPROMISED sets the marker, leaving it keeps the marker")
  default void statusChangesMoveTheMarker() {
    assumeTrue(implementsRotationProof());
    CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
    store.updateStatusIfCurrent("alice", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED, T1);
    assertEquals(T1, store.findByUsername("alice").orElseThrow().compromisedSince());

    store.updateStatusIfCurrent("alice", CredentialStatus.COMPROMISED, CredentialStatus.DISABLED, T2);
    CredentialRecord disabled = store.findByUsername("alice").orElseThrow();
    assertEquals(CredentialStatus.DISABLED, disabled.status());
    assertEquals(T1, disabled.compromisedSince(), "the marker outlives the status");
    assertTrue(disabled.secretRotationRequired());
  }

  @Test
  @DisplayName("JS-SEC-161: replaceSecretIfCurrent records the change and clears the marker; a rehash does neither")
  default void newSecretClearsTheMarkerRehashDoesNot() {
    assumeTrue(implementsRotationProof());
    CredentialStore store = newStore(new CredentialRecord("alice", "encoded-alice-v0",
        CredentialStatus.MUST_CHANGE, 2L, T0, T1, T0, T1));

    assertInstanceOf(CredentialUpdateResult.Updated.class,
        store.updateHashIfCurrent("alice", "encoded-alice-v0", "encoded-alice-rehashed", T2));
    CredentialRecord rehashed = store.findByUsername("alice").orElseThrow();
    assertEquals(T1, rehashed.compromisedSince(), "a rehash is the same secret");
    assertEquals(T0, rehashed.secretChangedAt());

    assertSame(CredentialUpdateResult.Stale.INSTANCE,
        store.replaceSecretIfCurrent("alice", "encoded-alice-v0", "encoded-alice-v1", T3));
    assertSame(CredentialUpdateResult.NotFound.INSTANCE,
        store.replaceSecretIfCurrent("nobody", "w", "encoded-x", T3));
    CredentialUpdateResult.Updated changed = assertInstanceOf(CredentialUpdateResult.Updated.class,
        store.replaceSecretIfCurrent("alice", "encoded-alice-rehashed", "encoded-alice-v1", T3));
    assertEquals(T3, changed.newRecord().secretChangedAt());

    CredentialRecord read = store.findByUsername("alice").orElseThrow();
    assertEquals("encoded-alice-v1", read.encodedHash());
    assertEquals(T3, read.secretChangedAt());
    assertNull(read.compromisedSince());
    assertFalse(read.secretRotationRequired());
  }

  @Test
  @DisplayName("JS-SEC-161: updateStatusIfUnchanged compares the whole record, not only the status")
  default void statusUpdateComparesTheWholeRecord() {
    assumeTrue(implementsRotationProof());
    CredentialStore store = newStore(row("alice", CredentialStatus.DISABLED));
    CredentialRecord judged = store.findByUsername("alice").orElseThrow();
    store.updateStatusIfCurrent("alice", CredentialStatus.DISABLED, CredentialStatus.COMPROMISED, T1);
    store.updateStatusIfCurrent("alice", CredentialStatus.COMPROMISED, CredentialStatus.DISABLED, T2);

    assertSame(CredentialUpdateResult.Stale.INSTANCE,
        store.updateStatusIfUnchanged(judged, CredentialStatus.ACTIVE, T3),
        "DISABLED again, but not the record that was judged");
    assertEquals(CredentialStatus.DISABLED, store.findByUsername("alice").orElseThrow().status());

    CredentialRecord current = store.findByUsername("alice").orElseThrow();
    assertInstanceOf(CredentialUpdateResult.Updated.class,
        store.updateStatusIfUnchanged(current, CredentialStatus.LOCKED, T3));
    assertEquals(CredentialStatus.LOCKED, store.findByUsername("alice").orElseThrow().status());
    assertEquals(T1, store.findByUsername("alice").orElseThrow().compromisedSince());
  }

  // ── SL044: a new secret over the judged record ──────────────────────

  @Test
  @DisplayName("SL044: replaceSecretIfUnchanged refuses a record whose status changed twice since it was judged")
  default void newSecretComparesTheWholeRecord() {
    assumeTrue(implementsRotationProof());
    CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
    CredentialRecord judged = store.findByUsername("alice").orElseThrow();
    // the administrator's response to a leak, while a change computes its hashes
    store.updateStatusIfCurrent("alice", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED, T1);
    store.updateStatusIfCurrent("alice", CredentialStatus.COMPROMISED, CredentialStatus.DISABLED, T2);

    assertSame(CredentialUpdateResult.Stale.INSTANCE,
        store.replaceSecretIfUnchanged(judged, "encoded-alice-attacker", T3),
        "same hash, but not the record that was judged");
    CredentialRecord kept = store.findByUsername("alice").orElseThrow();
    assertEquals("encoded-alice-v0", kept.encodedHash(), "the hash is unchanged");
    assertEquals(CredentialStatus.DISABLED, kept.status());
    assertEquals(T1, kept.compromisedSince(), "the compromise marker stays set");
    assertTrue(kept.secretRotationRequired());

    assertSame(CredentialUpdateResult.NotFound.INSTANCE,
        store.replaceSecretIfUnchanged(row("nobody", CredentialStatus.ACTIVE), "encoded-x", T3));
    CredentialUpdateResult.Updated changed = assertInstanceOf(CredentialUpdateResult.Updated.class,
        store.replaceSecretIfUnchanged(kept, "encoded-alice-v1", T3));
    assertEquals(T3, changed.newRecord().secretChangedAt());
    CredentialRecord read = store.findByUsername("alice").orElseThrow();
    assertEquals("encoded-alice-v1", read.encodedHash());
    assertEquals(CredentialStatus.DISABLED, read.status(), "the status is not the write's to change");
    assertNull(read.compromisedSince(), "the judged record's write records the rotation");
    assertFalse(read.secretRotationRequired());
  }

  @Test
  @DisplayName("SL044: of 16 concurrent new secrets over one judged record exactly one wins, in 50 rounds")
  default void unchangedNewSecretSwapIsAtomic() throws Exception {
    assumeTrue(implementsRotationProof());
    for (int round = 0; round < 50; round++) {
      CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE));
      CredentialRecord judged = store.findByUsername("alice").orElseThrow();
      List<CredentialUpdateResult> outcomes = this.<CredentialUpdateResult>race(16, i -> () ->
          store.replaceSecretIfUnchanged(judged, "encoded-alice-new-" + i, T1));
      assertOneWinner(store, outcomes, "replaceSecretIfUnchanged", round);
    }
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
  default CredentialStore reopen(CredentialStore store) {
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
  @DisplayName("SL199: a compromised status and its compromisedSince survive a restart")
  default void sl199CompromiseSurvivesARestart() {
    CredentialStore store = newStore(row("alice", CredentialStatus.ACTIVE),
        row("bob", CredentialStatus.ACTIVE));
    store.updateStatusIfCurrent("alice", CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED,
        T1);
    assertEquals(CredentialStatus.COMPROMISED,
        store.findByUsername("alice").orElseThrow().status());

    CredentialStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    CredentialRecord alice = restarted.findByUsername("alice").orElseThrow();
    assertEquals(CredentialStatus.COMPROMISED, alice.status(),
        "the compromised status was lost in the restart");
    if (implementsRotationProof()) {
      assertEquals(T1, alice.compromisedSince(), "compromisedSince was lost in the restart");
    }
    assertEquals(CredentialStatus.ACTIVE, restarted.findByUsername("bob").orElseThrow().status());
  }
}
