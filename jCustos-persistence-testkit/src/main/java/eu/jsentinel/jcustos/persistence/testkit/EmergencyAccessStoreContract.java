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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptCounter;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptDecision;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptLimit;
import eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract every {@link EmergencyAccessStore} must satisfy (00.86.00, S12; Architecture-WebAuthn
 * 8.2; CWE-307, CWE-362, CWE-770): the first PUK of a tenant is stored once, and a PUK is
 * replaced only by compare-and-set from the record that was read - of many concurrent set-ups
 * or uses of the same PUK exactly one succeeds; no operation removes a PUK; concurrent attempts
 * on a host never exceed the limit, wrong PUKs lock the host out, and hosts and tenants count
 * apart; an outcome without an admitted attempt records nothing; a bound that refuses a new
 * host and changes nothing else; PUK and counters survive a restart.
 *
 * <p>A binding implements {@link #newStore()}, declares its bound ({@link #newBoundedStore(int)},
 * SB89) and its restart ({@link #reopen} or {@link #processScoped()}, SB90).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@DisplayName("EmergencyAccessStore contract (S12)")
public interface EmergencyAccessStoreContract {

  /** Number of threads of the race tests. */
  int RACE_THREADS = 32;
  /** Instant of most tests. */
  Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  /** Tenant of most tests. */
  TenantId TENANT = TenantId.DEFAULT;
  /** A second tenant. */
  TenantId OTHER_TENANT = new TenantId("contract-other-tenant");
  /** Host of most tests. */
  String HOST = "host-a";
  /** The limit of the tests. */
  EmergencyAttemptLimit LIMIT = EmergencyAttemptLimit.DEFAULT;

  /** @return a fresh, empty store without a bound the tests could reach */
  EmergencyAccessStore newStore();

  /**
   * A fresh store holding at most {@code maxCounters} counters (tenant and host pairs), or empty
   * for a store without a bound. The default fails the capacity test (SB89).
   *
   * @param maxCounters the bound
   * @return the store, or empty
   */
  default Optional<EmergencyAccessStore> newBoundedStore(int maxCounters) {
    return StoreBound.undeclared();
  }

  /**
   * The store after a restart; see {@link StoreRestart}. The host command and the application
   * are different processes, so a durable store returns a new instance over the same storage.
   *
   * @param store the store the test wrote to
   * @return the restarted store
   */
  default EmergencyAccessStore reopen(EmergencyAccessStore store) {
    return store;
  }

  /** @return {@code true} for a store that lives as long as its process */
  default boolean processScoped() {
    return false;
  }

  // ---------------------------------------------------------------- helpers

  /**
   * @param tenant the tenant
   * @param hash   the stand-in of a PUK hash
   * @return the first PUK record of {@code tenant}, issued at {@link #T0}
   */
  default EmergencyPukRecord first(TenantId tenant, String hash) {
    return EmergencyPukRecord.first(tenant, hash, T0);
  }

  // ---------------------------------------------------------------- install

  @Test
  @DisplayName("the first PUK is stored once; a second set-up changes nothing")
  default void installOnce() {
    EmergencyAccessStore store = newStore();
    assertEquals(Optional.empty(), store.findPuk(TENANT));
    assertTrue(store.installPuk(first(TENANT, "hash-1")));
    assertFalse(store.installPuk(first(TENANT, "hash-2")));
    assertEquals("hash-1", store.findPuk(TENANT).orElseThrow().pukHash());
    assertEquals(Optional.empty(), store.findPuk(OTHER_TENANT), "tenants are separate");
    assertThrows(IllegalArgumentException.class,
        () -> store.installPuk(first(OTHER_TENANT, "x").next("y", T0)));
    assertEquals(Optional.empty(), store.findPuk(OTHER_TENANT),
        "a refused set-up stores nothing");
  }

  @Test
  @DisplayName("of 32 concurrent set-ups exactly one stores its PUK")
  default void concurrentInstall() throws Exception {
    EmergencyAccessStore store = newStore();
    List<Boolean> outcomes = ContractRace.run(RACE_THREADS,
        i -> () -> store.installPuk(first(TENANT, "hash-" + i)));
    assertEquals(1, outcomes.stream().filter(Boolean::booleanValue).count());
    int winner = outcomes.indexOf(Boolean.TRUE);
    assertEquals("hash-" + winner, store.findPuk(TENANT).orElseThrow().pukHash(),
        "the stored PUK is the winner's");
  }

  // ---------------------------------------------------------------- replace

  @Test
  @DisplayName("a PUK is replaced only from the record that was read, by its next generation")
  default void replaceByCompareAndSet() {
    EmergencyAccessStore store = newStore();
    EmergencyPukRecord one = first(TENANT, "hash-1");
    store.installPuk(one);
    EmergencyPukRecord two = one.next("hash-2", T0.plusSeconds(1));
    assertTrue(store.replacePuk(one, two));
    assertEquals(two, store.findPuk(TENANT).orElseThrow());
    assertFalse(store.replacePuk(one, one.next("hash-3", T0)), "a stale record replaces nothing");
    assertEquals(two, store.findPuk(TENANT).orElseThrow());
    assertThrows(IllegalArgumentException.class, () -> store.replacePuk(two, two));
    assertThrows(IllegalArgumentException.class, () -> store.replacePuk(two,
        first(OTHER_TENANT, "x").next("y", T0).next("z", T0)));
    assertEquals(two, store.findPuk(TENANT).orElseThrow(), "a refused replace changes nothing");
    assertFalse(store.replacePuk(first(OTHER_TENANT, "x"),
            first(OTHER_TENANT, "x").next("y", T0)),
        "nothing to replace for a tenant without a PUK");
    assertEquals(Optional.empty(), store.findPuk(OTHER_TENANT));
  }

  @Test
  @DisplayName("of 32 concurrent uses of the same PUK exactly one replaces it")
  default void concurrentReplace() throws Exception {
    EmergencyAccessStore store = newStore();
    EmergencyPukRecord one = first(TENANT, "hash-1");
    store.installPuk(one);
    List<Boolean> outcomes = ContractRace.run(RACE_THREADS,
        i -> () -> store.replacePuk(one, one.next("hash-next-" + i, T0)));
    assertEquals(1, outcomes.stream().filter(Boolean::booleanValue).count());
    EmergencyPukRecord stored = store.findPuk(TENANT).orElseThrow();
    assertEquals(2, stored.generation());
    assertEquals("hash-next-" + outcomes.indexOf(Boolean.TRUE), stored.pukHash(),
        "the stored PUK is the winner's");
  }

  // ---------------------------------------------------------------- counters

  @Test
  @DisplayName("of 32 concurrent attempts exactly the limit is admitted")
  default void concurrentAttempts() throws Exception {
    EmergencyAccessStore store = newStore();
    List<EmergencyAttemptDecision> decisions = ContractRace.run(RACE_THREADS,
        i -> () -> store.admitAttempt(TENANT, HOST, T0, LIMIT));
    assertEquals(LIMIT.maxAttemptsPerWindow(), decisions.stream()
        .filter(EmergencyAttemptDecision.Admitted.class::isInstance).count());
    assertEquals(LIMIT.maxAttemptsPerWindow(),
        store.counter(TENANT, HOST).orElseThrow().attemptsInWindow());
  }

  @Test
  @DisplayName("wrong PUKs lock the host out; another host and another tenant count apart")
  default void lockoutPerHost() {
    EmergencyAccessStore store = newStore();
    Instant at = T0;
    for (int i = 0; i < LIMIT.maxConsecutiveFailures(); i++) {
      assertInstanceOf(EmergencyAttemptDecision.Admitted.class,
          store.admitAttempt(TENANT, HOST, at, LIMIT));
      store.recordOutcome(TENANT, HOST, AttemptOutcome.FAILURE, at, LIMIT);
      at = at.plus(Duration.ofMinutes(30));
    }
    assertInstanceOf(EmergencyAttemptDecision.LockedOut.class,
        store.admitAttempt(TENANT, HOST, at, LIMIT));
    assertInstanceOf(EmergencyAttemptDecision.Admitted.class,
        store.admitAttempt(TENANT, "host-b", at, LIMIT));
    assertInstanceOf(EmergencyAttemptDecision.Admitted.class,
        store.admitAttempt(OTHER_TENANT, HOST, at, LIMIT));
    assertEquals(Optional.empty(), store.counter(TENANT, "host-c"));
  }

  @Test
  @DisplayName("an outcome without an admitted attempt records nothing")
  default void outcomeWithoutAttempt() {
    EmergencyAccessStore store = newStore();
    store.recordOutcome(TENANT, HOST, AttemptOutcome.FAILURE, T0, LIMIT);
    assertEquals(Optional.empty(), store.counter(TENANT, HOST));
  }

  // ---------------------------------------------------------------- bound (SB89)

  @Test
  @DisplayName("a full store refuses a new host and keeps counting the known ones")
  default void boundRefusesNewHost() {
    int bound = 4;
    EmergencyAccessStore store = StoreBound.requireBounded(newBoundedStore(bound));
    for (int i = 0; i < bound; i++) {
      store.admitAttempt(TENANT, "host-" + i, T0, LIMIT);
    }
    assertThrows(IllegalStateException.class,
        () -> store.admitAttempt(TENANT, "one-too-many", T0, LIMIT));
    assertEquals(Optional.empty(), store.counter(TENANT, "one-too-many"));
    assertInstanceOf(EmergencyAttemptDecision.Admitted.class,
        store.admitAttempt(TENANT, "host-0", T0, LIMIT), "a known host is still counted");
    assertEquals(2, store.counter(TENANT, "host-0").orElseThrow().attemptsInWindow());
    assertTrue(store.installPuk(first(TENANT, "hash-1")), "the PUK does not count");
  }

  // ---------------------------------------------------------------- restart (SB90)

  @Test
  @DisplayName("PUK, counter and lockout survive a restart")
  default void survivesRestart() {
    EmergencyAccessStore store = newStore();
    EmergencyPukRecord one = first(TENANT, "hash-1");
    store.installPuk(one);
    Instant at = T0;
    for (int i = 0; i < LIMIT.maxConsecutiveFailures(); i++) {
      store.admitAttempt(TENANT, HOST, at, LIMIT);
      store.recordOutcome(TENANT, HOST, AttemptOutcome.FAILURE, at, LIMIT);
      at = at.plus(Duration.ofMinutes(30));
    }
    EmergencyAttemptCounter before = store.counter(TENANT, HOST).orElseThrow();

    EmergencyAccessStore restarted =
        StoreRestart.requireRestarted(store, reopen(store), processScoped());

    assertEquals(one, restarted.findPuk(TENANT).orElseThrow());
    assertEquals(before, restarted.counter(TENANT, HOST).orElseThrow());
    assertInstanceOf(EmergencyAttemptDecision.LockedOut.class,
        restarted.admitAttempt(TENANT, HOST, at, LIMIT), "the lockout runs on");
    assertTrue(restarted.replacePuk(one, one.next("hash-2", at)),
        "the restarted store replaces from the record read before the restart");
  }
}
