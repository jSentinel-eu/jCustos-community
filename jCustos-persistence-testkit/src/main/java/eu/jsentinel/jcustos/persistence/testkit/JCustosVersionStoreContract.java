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
import eu.jsentinel.jcustos.session.JCustosVersionCheck;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStatus;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.LongStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every {@link JCustosVersionStore} implementation must
 * satisfy.
 *
 * <p>Concurrency case covered (SL200, since 00.87.00): {@value #CONCURRENT_CALLS}
 * concurrent increments of one key return the distinct versions 1 to
 * {@value #CONCURRENT_CALLS} and leave the last as current
 * ({@code concurrentIncrementsAreDistinct}). A store that reads the version,
 * adds one and writes it back without a lock hands two sessions the same
 * version, so a credential change that should invalidate one of them does
 * not.</p>
 *
 * <p>Restart (SL199, since 00.87.00): {@code sl199VersionDoesNotFallBackOnARestart} restarts the
 * store with {@link #reopen(JCustosVersionStore)}: the version of a subject is the one before
 * the restart, and the next increment continues from it. A durable store overrides
 * {@code reopen}, a store that lives as long as its process {@link #processScoped()}; a binding
 * that does neither fails it (see {@link StoreRestart}).</p>
 *
 * <p>Monotonic reset (SL054, since 00.87.00): {@code reset} raises the version like
 * {@code increment} and never sets it back to {@link JCustosVersion#INITIAL}. The cases
 * {@code resetReturnsToInitial} and {@code resetThenIncrement} of earlier versions asserted the
 * opposite and are replaced: a store that still drops the counter fails
 * {@code sl054ResetNeverRevivesARefusedSnapshot} and its ABA twin.</p>
 */
@DisplayName("JCustosVersionStore — contract")
public interface JCustosVersionStoreContract {

  /**
   * @return a fresh, empty {@code JCustosVersionStore}
   */
  JCustosVersionStore newStore();

  SubjectId ALICE = new SubjectId("alice");
  SubjectId BOB = new SubjectId("bob");
  TenantId ACME = new TenantId("acme");

  /**
   * Builds a key in the default tenant.
   *
   * @param subject subject identifier
   * @return new key
   */
  default JCustosVersionKey key(SubjectId subject) {
    return new JCustosVersionKey(TenantId.DEFAULT, subject);
  }

  @Test
  @DisplayName("current on an unknown key returns INITIAL")
  default void unknownReturnsInitial() {
    JCustosVersionStore store = newStore();
    assertEquals(JCustosVersion.INITIAL, store.current(key(ALICE)));
  }

  @Test
  @DisplayName("first increment transitions INITIAL → 1")
  default void firstIncrementFromInitial() {
    JCustosVersionStore store = newStore();
    JCustosVersion v1 = store.increment(key(ALICE));
    assertEquals(new JCustosVersion(1), v1);
    assertEquals(v1, store.current(key(ALICE)));
  }

  @Test
  @DisplayName("further increments produce monotonic values")
  default void incrementsMonotonic() {
    JCustosVersionStore store = newStore();
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    JCustosVersion v3 = store.increment(key(ALICE));
    assertEquals(new JCustosVersion(3), v3);
    assertEquals(v3, store.current(key(ALICE)));
  }

  @Test
  @DisplayName("SL054: reset raises the version above every value issued before")
  default void sl054ResetRaisesTheVersion() {
    JCustosVersionStore store = newStore();
    store.increment(key(ALICE));
    JCustosVersion before = store.increment(key(ALICE));
    store.reset(key(ALICE));
    assertTrue(store.current(key(ALICE)).value() > before.value(),
        "reset set the version back: " + store.current(key(ALICE)));
    assertEquals(new JCustosVersion(before.value() + 2), store.increment(key(ALICE)));
  }

  @Test
  @DisplayName("SL054: reset of an unknown key invalidates the INITIAL snapshot")
  default void sl054ResetOfUnknownKeyInvalidatesInitial() {
    JCustosVersionStore store = newStore();
    store.reset(key(ALICE));
    assertEquals(new JCustosVersion(1), store.current(key(ALICE)));
  }

  @Test
  @DisplayName("SL054: a snapshot refused after an increment stays refused after a reset")
  default void sl054ResetNeverRevivesARefusedSnapshot() {
    JCustosVersionStore store = newStore();
    JCustosVersionCheck check = new JCustosVersionCheck(store);
    JCustosVersion snapshot = store.current(key(ALICE));
    store.increment(key(ALICE));
    assertInstanceOf(JCustosVersionStatus.Drifted.class, check.check(key(ALICE), snapshot));
    store.reset(key(ALICE));
    assertInstanceOf(JCustosVersionStatus.Drifted.class, check.check(key(ALICE), snapshot),
        "a reset made a refused snapshot current again");
  }

  @Test
  @DisplayName("SL054: no ABA - increment, increment, reset, increment never revives snapshot 1")
  default void sl054ResetHasNoAba() {
    JCustosVersionStore store = newStore();
    JCustosVersionCheck check = new JCustosVersionCheck(store);
    JCustosVersion first = store.increment(key(ALICE));
    store.increment(key(ALICE));
    store.reset(key(ALICE));
    store.increment(key(ALICE));
    assertInstanceOf(JCustosVersionStatus.Drifted.class, check.check(key(ALICE), first));
  }

  @Test
  @DisplayName("versions are independent across subjects")
  default void subjectsIndependent() {
    JCustosVersionStore store = newStore();
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    store.increment(key(BOB));
    assertEquals(new JCustosVersion(2), store.current(key(ALICE)));
    assertEquals(new JCustosVersion(1), store.current(key(BOB)));
  }

  @Test
  @DisplayName("tenant is part of the key — independent versions per tenant for the same subject")
  default void tenantPartOfKey() {
    JCustosVersionStore store = newStore();
    JCustosVersionKey defaultScope = new JCustosVersionKey(TenantId.DEFAULT, ALICE);
    JCustosVersionKey acmeScope = new JCustosVersionKey(ACME, ALICE);
    store.increment(defaultScope);
    store.increment(defaultScope);
    store.increment(acmeScope);
    assertEquals(new JCustosVersion(2), store.current(defaultScope));
    assertEquals(new JCustosVersion(1), store.current(acmeScope));
  }

  @Test
  @DisplayName("all methods reject null key")
  default void rejectNulls() {
    JCustosVersionStore store = newStore();
    assertThrows(NullPointerException.class, () -> store.current(null));
    assertThrows(NullPointerException.class, () -> store.increment(null));
    assertThrows(NullPointerException.class, () -> store.reset(null));
  }

  /**
   * Number of concurrent increments of the SL200 race.
   *
   * @since 00.87.00
   */
  int CONCURRENT_CALLS = 16;

  @Test
  @DisplayName("SL200: concurrent increments of one key return distinct versions and count every call")
  default void concurrentIncrementsAreDistinct() throws Exception {
    JCustosVersionStore store = newStore();
    JCustosVersionKey key = key(ALICE);
    List<JCustosVersion> versions = ContractRace.run(CONCURRENT_CALLS,
        i -> () -> store.increment(key));

    assertEquals(LongStream.rangeClosed(1, CONCURRENT_CALLS)
            .mapToObj(JCustosVersion::new)
            .collect(Collectors.toSet()),
        Set.copyOf(versions), "two increments returned the same version: " + versions);
    assertEquals(new JCustosVersion(CONCURRENT_CALLS), store.current(key),
        "an increment was lost");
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
  default JCustosVersionStore reopen(JCustosVersionStore store) {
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
  @DisplayName("SL199: the version does not fall back on a restart")
  default void sl199VersionDoesNotFallBackOnARestart() {
    JCustosVersionStore store = newStore();
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    store.increment(key(ALICE));
    store.increment(key(BOB));
    store.reset(key(BOB));

    JCustosVersionStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertEquals(new JCustosVersion(3), restarted.current(key(ALICE)),
        "the version fell back in the restart");
    assertEquals(new JCustosVersion(4), restarted.increment(key(ALICE)));
    assertEquals(new JCustosVersion(2), restarted.current(key(BOB)), "a reset came undone");
  }

  @Test
  @DisplayName("SL054: a snapshot refused before a reset stays refused across a restart")
  default void sl054RefusedSnapshotStaysRefusedAcrossRestart() {
    JCustosVersionStore store = newStore();
    JCustosVersion snapshot = store.current(key(ALICE));
    store.increment(key(ALICE));
    store.reset(key(ALICE));

    JCustosVersionStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertInstanceOf(JCustosVersionStatus.Drifted.class,
        new JCustosVersionCheck(restarted).check(key(ALICE), snapshot),
        "the refused snapshot is current again after reset and restart");
    assertEquals(new JCustosVersion(2), restarted.current(key(ALICE)));
  }
}
