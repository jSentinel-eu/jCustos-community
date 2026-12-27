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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BruteForceLimitReached;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptStatus;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract every {@link LoginAttemptStore} implementation must
 * satisfy.
 *
 * <p>The tests on the attempt operations in this interface hold for a
 * store that extends the non-atomic {@code LegacyLoginAttemptStore} (the SPI
 * defaults before 00.87.00, SL014) as well as for one that implements them
 * atomically. What only an atomic implementation can
 * promise — reservations, the sweep of outdated counters of other keys,
 * parallel requests — is in {@link AtomicLoginAttemptStoreContract}.
 *
 * <p>The window (ER55, since 00.87.00): the tests whose name starts with
 * {@code ER55} hold every store, {@code LegacyLoginAttemptStore} included, to the window of
 * {@code AttemptLimits} - an inactivity window anchored at the last failure. A
 * counter whose last failure lies a full window back and that holds no live
 * lockout is forgotten by the next failure; failures closer together add up and
 * lock; a lockout that ends within the window leaves the count standing, and a
 * lockout longer than the window is not cut short. Through the store-backed
 * policy, the acceptance of ER55 holds (defaults 5/15 min/15 min: five failures
 * at T0 and one at T0+16 min leave the account open), and failures from one
 * address spaced further apart than the address window never lock it.
 *
 * <p>Address keys (JS-SEC-062): {@code StoreBackedLoginAttemptPolicy} counts
 * the failures of a client address on {@link LoginAttemptKey#forAddress}, an
 * ordinary key with a reserved user id, under limits of their own. Its
 * {@code ip} is the address's bucket - the exact IPv4 address or an IPv6
 * prefix such as {@code 2001:db8:1:2::/64}. The policy takes no reservation on
 * it (exit review RF03): it reads {@link LoginAttemptStore#failureCount} and
 * {@link LoginAttemptStore#lastFailureAt} before an attempt and reports a
 * failure with {@link LoginAttemptStore#completeFailure} for a key without an
 * attempt in flight. A store keeps such a key like any other; the tests below
 * check the round trip of a plain and of a prefix bucket, the independence from
 * account keys, the reservation an atomic store still grants when asked, and -
 * through the policy - that logins in flight from one address do not lock it
 * while its failures do, and that the addresses of one /64 share one counter.
 *
 * <p>Precision (since 00.84.00): the tests whose name starts with {@code CWE-778}
 * run at sub-millisecond instants - every other test uses whole seconds. A store
 * may keep instants in milliseconds or whole seconds, as a database column does;
 * the lockout it reports must then start and end within
 * {@link StoreBackedLoginAttemptPolicy#STORE_INSTANT_TOLERANCE} of the failure
 * that caused it, and a {@link StoreBackedLoginAttemptPolicy} over it must
 * publish exactly one {@code BruteForceLimitReached} for that failure.
 *
 * <p>Several nodes (JS-SEC-166, since 00.84.00): the tests whose name starts with
 * {@code JS-SEC-166} run two {@link StoreBackedLoginAttemptPolicy} instances - two
 * "nodes" - on the one store under test, with clocks of their own and, for the
 * reservations, on threads of their own: a lockout earned through one node refuses
 * the account on the other, from any address; the attempts in flight on both nodes
 * together never exceed the threshold; the reservations of a node that fails lapse;
 * and a skew of two seconds between the node clocks moves the end of a lockout by
 * at most those two seconds, neither releasing it early nor keeping it for good.
 * Node B works with {@link #secondNodeStore(LoginAttemptStore)}: by default the
 * same instance as node A, which proves atomicity within one instance only - a
 * store whose atomicity rests on a lock inside the JVM passes then. A store meant
 * for several nodes overrides it with a second client of the same backend, so that
 * the two nodes meet in the backend as they do in a cluster.
 *
 * <p>Operator unlock (SB07, since 00.84.30): {@code StoreBackedLoginAttemptPolicy}
 * implements {@code LoginAttemptAdministration}. Its unlock must lift an account
 * lockout on every store - with the SPI default of
 * {@link LoginAttemptStore#resetAccount}, which clears the account key only, as
 * well as with an override.
 *
 * <p>Capacity (SB89, since 00.85.00): a store keyed on values an attacker chooses is
 * bounded, and at its bound it must not evict a live lockout (JS-SEC-122, CWE-307,
 * CWE-770). Every binding declares its bound through {@link #newBoundedStore(int)}; the
 * capacity tests are in {@link AtomicLoginAttemptStoreContract}, because only an atomic
 * store can refuse a new key when it is full of lockouts.
 *
 * <p>Restart (SL199, since 00.87.00): the SPI promises that a lockout survives the process. The
 * tests whose name starts with {@code sl199} write through {@link #newStore()}, restart the
 * store with {@link #reopen(LoginAttemptStore)} and read from the store it returns: an account
 * and an address lockout are still in force and end on time, and an operator unlock stays in
 * force. A durable store overrides {@code reopen}, a store that lives as long as its process
 * {@link #processScoped()}; a binding that does neither fails them (see {@link StoreRestart}).
 * {@code sl199SecondNodeIsASharedBackend} is aborted, not passed, while
 * {@link #secondNodeStore(LoginAttemptStore)} returns the store itself.</p>
 */
@DisplayName("LoginAttemptStore — contract")
public interface LoginAttemptStoreContract {

  /**
   * @return a fresh, empty {@code LoginAttemptStore}
   */
  LoginAttemptStore newStore();

  /**
   * A fresh, empty store of the kind under test that holds at most {@code maxKeys} keys, for
   * the capacity tests of {@link AtomicLoginAttemptStoreContract} (SB89). A store without a
   * bound on its keys returns {@code Optional.empty()}, which skips them as "store declared
   * unbounded via newBoundedStore(int)" - but a store for production is keyed on attacker-chosen
   * values and should be bounded.
   *
   * <p>The default fails the capacity tests with a message that asks the binding to override
   * this method: a bounded store must not pass the contract without them.</p>
   *
   * @param maxKeys the bound; the contract asks for a small one
   * @return the store; empty for a store whose keys are not bounded
   * @since 00.85.00
   */
  default Optional<LoginAttemptStore> newBoundedStore(int maxKeys) {
    return StoreBound.undeclared();
  }

  /**
   * Builds a key with {@link TenantId#DEFAULT}.
   *
   * @param user username dimension
   * @param ip   client address
   * @return new key
   */
  default LoginAttemptKey key(String user, String ip) {
    return new LoginAttemptKey(TenantId.DEFAULT, user, ip);
  }

  @Test
  @DisplayName("recordFailure increments the counter and stores the timestamp")
  default void recordFailureIncrements() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");

    store.recordFailure(k, t0);
    assertEquals(1, store.failureCount(k));
    assertEquals(Optional.of(t0), store.lastFailureAt(k));

    Instant t1 = t0.plusSeconds(30);
    store.recordFailure(k, t1);
    assertEquals(2, store.failureCount(k));
    assertEquals(Optional.of(t1), store.lastFailureAt(k));
  }

  @Test
  @DisplayName("failureCount / lastFailureAt return 0 / empty for an unknown key")
  default void unknownKeyDefaults() {
    LoginAttemptStore store = newStore();
    assertEquals(0, store.failureCount(key("ghost", "1.1.1.1")));
    assertTrue(store.lastFailureAt(key("ghost", "1.1.1.1")).isEmpty());
  }

  @Test
  @DisplayName("reset drops counter and timestamp")
  default void resetClears() {
    LoginAttemptStore store = newStore();
    LoginAttemptKey k = key("alice", "1.1.1.1");
    store.recordFailure(k, Instant.now());
    store.reset(k);
    assertEquals(0, store.failureCount(k));
    assertTrue(store.lastFailureAt(k).isEmpty());
  }

  @Test
  @DisplayName("reset on an unknown key is a no-op")
  default void resetUnknownIsNoOp() {
    LoginAttemptStore store = newStore();
    store.reset(key("ghost", "1.1.1.1"));
    assertEquals(0, store.failureCount(key("ghost", "1.1.1.1")));
  }

  @Test
  @DisplayName("counters are keyed per (tenant, user, ip)")
  default void countersAreKeyIndependent() {
    LoginAttemptStore store = newStore();
    Instant t = Instant.now();
    store.recordFailure(key("alice", "1.1.1.1"), t);
    store.recordFailure(key("alice", "1.1.1.1"), t);
    store.recordFailure(key("alice", "2.2.2.2"), t);
    store.recordFailure(key("bob", "1.1.1.1"), t);

    assertEquals(2, store.failureCount(key("alice", "1.1.1.1")));
    assertEquals(1, store.failureCount(key("alice", "2.2.2.2")));
    assertEquals(1, store.failureCount(key("bob", "1.1.1.1")));
  }

  @Test
  @DisplayName("tenant is part of the key — same (user,ip) under different tenants are independent")
  default void tenantPartOfKey() {
    LoginAttemptStore store = newStore();
    Instant t = Instant.now();
    LoginAttemptKey defaultScope =
        new LoginAttemptKey(TenantId.DEFAULT, "alice", "1.1.1.1");
    LoginAttemptKey acmeScope =
        new LoginAttemptKey(new TenantId("acme"), "alice", "1.1.1.1");

    store.recordFailure(defaultScope, t);
    store.recordFailure(defaultScope, t);
    store.recordFailure(acmeScope, t);

    assertEquals(2, store.failureCount(defaultScope));
    assertEquals(1, store.failureCount(acmeScope));
  }

  @Test
  @DisplayName("all methods reject null arguments")
  default void rejectNulls() {
    LoginAttemptStore store = newStore();
    Instant t = Instant.now();
    assertThrows(NullPointerException.class, () -> store.recordFailure(null, t));
    assertThrows(NullPointerException.class,
        () -> store.recordFailure(key("alice", "1.1.1.1"), null));
    assertThrows(NullPointerException.class, () -> store.failureCount(null));
    assertThrows(NullPointerException.class, () -> store.lastFailureAt(null));
    assertThrows(NullPointerException.class, () -> store.reset(null));
  }

  // ── attempt operations (since 00.84.00) ────────────────────────────

  /**
   * Limits used by the attempt-operation tests: 3 failures, 10 min window,
   * 5 min lockout, 30 s reservation.
   *
   * @return the limits
   */
  default AttemptLimits limits() {
    return new AttemptLimits(3, Duration.ofMinutes(10), Duration.ofMinutes(5),
        Duration.ofSeconds(30));
  }

  @Test
  @DisplayName("JS-SEC-122: the threshold-th failure locks the key until lastFailure + lockout")
  default void completeFailureLocksAtThreshold() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();

    assertFalse(store.tryBeginAttempt(k, t0, limits).blocked(), "an unknown key is admitted");
    assertFalse(store.completeFailure(k, t0, limits).blocked());
    assertFalse(store.tryBeginAttempt(k, t0, limits).blocked());
    assertFalse(store.completeFailure(k, t0.plusSeconds(1), limits).blocked());
    assertFalse(store.tryBeginAttempt(k, t0.plusSeconds(1), limits).blocked());

    AttemptStatus third = store.completeFailure(k, t0.plusSeconds(2), limits);
    assertTrue(third.blocked(), "the third failure locks");
    assertEquals(3, third.failures());
    assertEquals(Optional.of(t0.plusSeconds(2).plus(Duration.ofMinutes(5))), third.blockedUntil());

    AttemptStatus gate = store.tryBeginAttempt(k, t0.plusSeconds(60), limits);
    assertTrue(gate.blocked());
    assertEquals(Optional.of(t0.plusSeconds(2).plus(Duration.ofMinutes(5))), gate.blockedUntil());
    assertEquals(3, store.failureCount(k), "the counter primitives see the same state");

    assertFalse(store.tryBeginAttempt(k, t0.plusSeconds(2).plus(Duration.ofMinutes(5)), limits)
        .blocked(), "the lockout ends at blockedUntil");
  }

  @Test
  @DisplayName("JS-SEC-123: completeSuccess clears an unlocked key but never lifts a live lockout")
  default void completeSuccessDoesNotLiftLiveLockout() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey unlocked = key("bob", "1.1.1.1");
    LoginAttemptKey locked = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();

    store.tryBeginAttempt(unlocked, t0, limits);
    store.completeFailure(unlocked, t0, limits);
    store.tryBeginAttempt(unlocked, t0, limits);
    AttemptStatus cleared = store.completeSuccess(unlocked, t0, limits);
    assertFalse(cleared.blocked());
    assertEquals(0, store.failureCount(unlocked));

    for (int i = 0; i < 3; i++) {
      store.completeFailure(locked, t0, limits);
    }
    AttemptStatus late = store.completeSuccess(locked, t0.plusSeconds(10), limits);
    assertTrue(late.blocked(), "a success during the lockout must be reported as blocked");
    assertEquals(3, store.failureCount(locked), "... and must leave the counter alone");
    assertTrue(store.tryBeginAttempt(locked, t0.plusSeconds(10), limits).blocked());
  }

  @Test
  @DisplayName("abandonAttempt on an unknown key is a no-op and never counts a failure")
  default void abandonAttemptCountsNothing() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");

    store.abandonAttempt(k, t0);
    store.tryBeginAttempt(k, t0, limits());
    store.abandonAttempt(k, t0);

    assertEquals(0, store.failureCount(k));
    assertTrue(store.lastFailureAt(k).isEmpty());
  }

  @Test
  @DisplayName("attempt operations reject null arguments")
  default void attemptOperationsRejectNulls() {
    LoginAttemptStore store = newStore();
    Instant t = Instant.now();
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();
    assertThrows(NullPointerException.class, () -> store.tryBeginAttempt(null, t, limits));
    assertThrows(NullPointerException.class, () -> store.tryBeginAttempt(k, null, limits));
    assertThrows(NullPointerException.class, () -> store.tryBeginAttempt(k, t, null));
    assertThrows(NullPointerException.class, () -> store.completeFailure(null, t, limits));
    assertThrows(NullPointerException.class, () -> store.completeFailure(k, null, limits));
    assertThrows(NullPointerException.class, () -> store.completeFailure(k, t, null));
    assertThrows(NullPointerException.class, () -> store.completeSuccess(null, t, limits));
    assertThrows(NullPointerException.class, () -> store.completeSuccess(k, null, limits));
    assertThrows(NullPointerException.class, () -> store.completeSuccess(k, t, null));
    assertThrows(NullPointerException.class, () -> store.abandonAttempt(null, t));
    assertThrows(NullPointerException.class, () -> store.abandonAttempt(k, null));
  }

  // ── the window (ER55, since 00.87.00) ──────────────────────────────

  @Test
  @DisplayName("ER55: a counter whose last failure lies a full window back is forgotten - the next failure counts from one")
  default void outdatedCounterIsForgottenByTheNextFailure() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();   // 3 failures, 10 min window, 5 min lockout

    for (int i = 0; i < limits.failureThreshold() - 1; i++) {
      assertFalse(store.completeFailure(k, t0, limits).blocked());
    }
    AttemptStatus fresh = store.completeFailure(k, t0.plus(limits.window()), limits);
    assertFalse(fresh.blocked(), "the failures of the last window no longer count");
    assertEquals(1, fresh.failures());
    assertEquals(1, store.failureCount(k), "the counter primitives see the new count");
    assertEquals(Optional.of(t0.plus(limits.window())), store.lastFailureAt(k));
  }

  @Test
  @DisplayName("ER55: after a lockout and a full window without failures, one failure does not lock the key again")
  default void lockoutAndWindowOverCountRestarts() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();

    for (int i = 0; i < limits.failureThreshold(); i++) {
      store.completeFailure(k, t0, limits);
    }
    assertTrue(store.tryBeginAttempt(k, t0.plusSeconds(1), limits).blocked());

    Instant afterWindow = t0.plus(limits.window());
    assertFalse(store.tryBeginAttempt(k, afterWindow, limits).blocked(), "lockout and window over");
    AttemptStatus status = store.completeFailure(k, afterWindow, limits);
    assertFalse(status.blocked(), "one failure after the window must not lock the key again");
    assertEquals(1, status.failures());
    assertFalse(store.tryBeginAttempt(k, afterWindow, limits).blocked());
  }

  @Test
  @DisplayName("ER55: failures spaced closer than the window add up and lock - the window is anchored at the last failure")
  default void failuresCloserThanTheWindowAddUp() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();
    Duration spacing = limits.window().minusSeconds(1);

    Instant at = t0;
    for (int i = 0; i < limits.failureThreshold() - 1; i++) {
      assertFalse(store.completeFailure(k, at, limits).blocked(), "failure " + (i + 1));
      at = at.plus(spacing);
    }
    AttemptStatus last = store.completeFailure(k, at, limits);
    assertTrue(last.blocked(), "a slow chain still reaches the threshold");
    assertEquals(limits.failureThreshold(), last.failures());
    assertEquals(Optional.of(at.plus(limits.lockout())), last.blockedUntil());
  }

  @Test
  @DisplayName("ER55: a lockout that ends within the window leaves the counter at the threshold - one further failure locks again")
  default void lockoutEndingWithinTheWindowKeepsTheCount() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();   // lockout 5 min < window 10 min

    for (int i = 0; i < limits.failureThreshold(); i++) {
      store.completeFailure(k, t0, limits);
    }
    Instant afterLockout = t0.plus(limits.lockout());
    AttemptStatus relocked = store.completeFailure(k, afterLockout, limits);
    assertTrue(relocked.blocked(), "within the window the count stands");
    assertEquals(Optional.of(afterLockout.plus(limits.lockout())), relocked.blockedUntil());
  }

  @Test
  @DisplayName("ER55: a lockout longer than the window is not cut short when the window has passed")
  default void lockoutLongerThanTheWindowHolds() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = new AttemptLimits(3, Duration.ofMinutes(1), Duration.ofMinutes(10),
        Duration.ofSeconds(30));

    for (int i = 0; i < limits.failureThreshold(); i++) {
      store.completeFailure(k, t0, limits);
    }
    Instant pastWindow = t0.plus(Duration.ofMinutes(2));
    assertTrue(store.tryBeginAttempt(k, pastWindow, limits).blocked(), "the lockout still holds");
    AttemptStatus late = store.completeFailure(k, pastWindow, limits);
    assertTrue(late.blocked(), "a failure reported during the lockout does not reset the counter");
    assertTrue(late.failures() >= limits.failureThreshold());
    assertTrue(store.tryBeginAttempt(k, t0.plus(Duration.ofMinutes(9)), limits).blocked());
  }

  @Test
  @DisplayName("ER55 acceptance: over this store, defaults 5/15 min/15 min - five failures at T0, one at T0+16 min, the next attempt is allowed")
  default void acceptanceDefaultsOverThePolicy() {
    LoginAttemptStore store = newStore();
    SharedTime time = new SharedTime(Instant.parse("2026-01-01T00:00:00Z"));
    LoginAttemptConfiguration defaults = LoginAttemptConfiguration.defaults();
    LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store,
        LoginAttemptLimits.of(defaults), TenantId.DEFAULT, time.node(Duration.ZERO),
        SubjectKeyCanonicalizer.defaults(), NoopJCustosAuditService.INSTANCE);

    for (int i = 0; i < defaults.failureThreshold(); i++) {
      LoginAttemptContext guess = attempt("alice", "10.0.0.1", time);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), "guess " + (i + 1));
      policy.recordFailure(guess);
    }
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(attempt("alice", "10.0.0.1", time)));

    time.set(time.now().plus(Duration.ofMinutes(16)));
    LoginAttemptContext late = attempt("alice", "10.0.0.1", time);
    assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(late));
    policy.recordFailure(late);
    assertEquals(LoginAttemptDecision.allowed(),
        policy.beforeAttempt(attempt("alice", "10.0.0.1", time)),
        "one failure after lockout and window must not lock the account again");
    assertEquals(LoginAttemptDecision.allowed(),
        policy.beforeAttempt(attempt("alice", "10.0.0.2", time)),
        "nor the account key from another address");
  }

  @Test
  @DisplayName("ER55: over this store, failures from one address spaced further apart than the address window never lock it")
  default void sprayFromOneAddressBeyondTheWindowDoesNotLock() {
    LoginAttemptStore store = newStore();
    SharedTime time = new SharedTime(Instant.parse("2026-01-01T00:00:00Z"));
    List<AuditEvent> events = new CopyOnWriteArrayList<>();
    JCustosAuditService audit = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        events.add(event);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.copyOf(events);
      }
    };
    LoginAttemptLimits.AddressLimit addressLimit = new LoginAttemptLimits.AddressLimit(
        5, Duration.ofHours(1), Duration.ofMinutes(30), Duration.ofHours(4));
    LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store,
        nodeLimits().withAddressLimit(addressLimit), TenantId.DEFAULT, time.node(Duration.ZERO),
        SubjectKeyCanonicalizer.defaults(), audit);

    for (int i = 0; i < 3 * addressLimit.failureThreshold(); i++) {
      if (i > 0) {
        time.set(time.now().plus(addressLimit.window()).plusSeconds(60));
      }
      LoginAttemptContext guess = attempt("user-" + i, "10.0.0.9", time);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), "guess " + (i + 1));
      policy.recordFailure(guess);
    }
    assertEquals(List.of(), limitReached(events), "no lockout of the address was reached");
    assertEquals(1, store.failureCount(
        LoginAttemptKey.forAddress(TenantId.DEFAULT, "10.0.0.9")),
        "the address holds only its last failure");
  }

  // ── precision of instants (CWE-778, since 00.84.00) ────────────────

  /**
   * An instant no store that keeps milliseconds or whole seconds can hold exactly.
   */
  private static Instant subMillisecond() {
    return Instant.parse("2026-01-01T00:00:00Z").plusNanos(123_456_789L);
  }

  @Test
  @DisplayName("CWE-778: failures at sub-millisecond instants lock the key; the lockout starts and ends with the locking failure, within the tolerance")
  default void lockoutAtSubMillisecondInstants() {
    LoginAttemptStore store = newStore();
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();
    Duration tolerance = StoreBackedLoginAttemptPolicy.STORE_INSTANT_TOLERANCE;
    Instant at = subMillisecond();

    AttemptStatus last = null;
    for (int i = 0; i < limits.failureThreshold(); i++) {
      at = at.plusNanos(1_000_001L); // a little over a millisecond per failure
      assertFalse(store.tryBeginAttempt(k, at, limits).blocked(), "attempt " + (i + 1));
      last = store.completeFailure(k, at, limits);
    }
    assertTrue(last.blocked(), "the threshold-th failure locks");
    assertEquals(limits.failureThreshold(), last.failures());
    Instant expectedEnd = at.plus(limits.lockout());
    Instant reportedEnd = last.blockedUntil().orElseThrow();
    assertFalse(reportedEnd.isBefore(expectedEnd.minus(tolerance)),
        "the lockout starts with the locking failure: " + reportedEnd + " vs " + expectedEnd);
    assertFalse(reportedEnd.isAfter(expectedEnd.plus(tolerance)),
        "the lockout is no longer than lockout + tolerance: " + reportedEnd);

    assertTrue(store.tryBeginAttempt(k, expectedEnd.minus(tolerance).minusNanos(1), limits)
        .blocked(), "the lockout holds until shortly before its end");
    assertFalse(store.tryBeginAttempt(k, expectedEnd.plus(tolerance), limits).blocked(),
        "the lockout has ended once the tolerance has passed");
  }

  @Test
  @DisplayName("CWE-778: over this store the store-backed policy publishes exactly one BruteForceLimitReached for the failure that locks - at sub-millisecond instants")
  default void lockoutIsAuditedOnceAtSubMillisecondInstants() {
    LoginAttemptStore store = newStore();
    SharedTime time = new SharedTime(subMillisecond());
    List<AuditEvent> events = new CopyOnWriteArrayList<>();
    JCustosAuditService audit = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        events.add(event);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.copyOf(events);
      }
    };
    LoginAttemptLimits limits = nodeLimits().withAddressLimit(new LoginAttemptLimits.AddressLimit(
        5, Duration.ofHours(1), Duration.ofMinutes(30), Duration.ofHours(4)));
    LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store, limits,
        TenantId.DEFAULT, time.node(Duration.ZERO), SubjectKeyCanonicalizer.defaults(), audit);
    int threshold = limits.perAccount().failureThreshold();

    // one account, one address: the tuple and the account key lock with the same failure
    for (int i = 0; i < threshold; i++) {
      time.set(time.now().plusNanos(1_234_567L));
      LoginAttemptContext guess = attempt("alice", "10.0.0.1", time);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), "guess " + (i + 1));
      policy.recordFailure(guess);
    }
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(attempt("alice", "10.0.0.1", time)));
    List<BruteForceLimitReached> account = limitReached(events);
    assertEquals(1, account.size(), "one event for the account lockout: " + account);
    assertEquals("alice", account.get(0).username());

    // a spray from another address: one failure per account until the address locks
    int addressThreshold = limits.perAddress().orElseThrow().failureThreshold();
    for (int i = 0; i < addressThreshold; i++) {
      time.set(time.now().plusNanos(1_234_567L));
      LoginAttemptContext guess = attempt("user-" + i, "10.0.0.2", time);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), "spray " + (i + 1));
      policy.recordFailure(guess);
    }
    List<BruteForceLimitReached> all = limitReached(events);
    assertEquals(2, all.size(), "one more event, for the address lockout: " + all);
    assertEquals("10.0.0.2", all.get(1).clientAddress());
  }

  /** The {@code BruteForceLimitReached} events among {@code events}, in order. */
  private static List<BruteForceLimitReached> limitReached(List<AuditEvent> events) {
    return events.stream()
        .filter(BruteForceLimitReached.class::isInstance)
        .map(BruteForceLimitReached.class::cast)
        .toList();
  }

  // ── address keys (JS-SEC-062, since 00.84.00) ──────────────────────

  /**
   * Limits of the address-key tests: 5 failures, 1 h window, 30 min lockout,
   * 30 s reservation - deliberately different from {@link #limits()}.
   *
   * @return the address limits
   */
  default AttemptLimits addressLimits() {
    return new AttemptLimits(5, Duration.ofHours(1), Duration.ofMinutes(30),
        Duration.ofSeconds(30));
  }

  @Test
  @DisplayName("JS-SEC-062: an address key round-trips and is independent of the account keys on the same address")
  default void addressKeyRoundTrip() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey address = LoginAttemptKey.forAddress(TenantId.DEFAULT, "1.1.1.1");
    LoginAttemptKey account = key("alice", "1.1.1.1");

    assertTrue(address.addressScoped());
    assertFalse(account.addressScoped());
    store.recordFailure(address, t0);
    store.recordFailure(address, t0.plusSeconds(5));
    store.recordFailure(account, t0);

    assertEquals(2, store.failureCount(address));
    assertEquals(Optional.of(t0.plusSeconds(5)), store.lastFailureAt(address));
    assertEquals(1, store.failureCount(account), "the account key on the same address is separate");
    assertEquals(0, store.failureCount(LoginAttemptKey.forAddress(TenantId.DEFAULT, "2.2.2.2")));
    assertEquals(0, store.failureCount(LoginAttemptKey.forAddress(new TenantId("acme"), "1.1.1.1")),
        "the tenant is part of the address key");

    store.reset(address);
    assertEquals(0, store.failureCount(address));
    assertTrue(store.lastFailureAt(address).isEmpty());
    assertEquals(1, store.failureCount(account), "resetting the address leaves the account alone");
  }

  @Test
  @DisplayName("JS-SEC-062: an address key locks at its own threshold while account keys keep theirs")
  default void addressKeyLocksWithItsOwnLimits() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey address = LoginAttemptKey.forAddress(TenantId.DEFAULT, "1.1.1.1");
    AttemptLimits accountLimits = limits();
    AttemptLimits addressLimits = addressLimits();

    // a spray: one failure on each of five accounts, every one also counted on the address
    for (int i = 0; i < addressLimits.failureThreshold(); i++) {
      Instant at = t0.plusSeconds(i);
      LoginAttemptKey account = key("user-" + i, "1.1.1.1");
      assertFalse(store.tryBeginAttempt(account, at, accountLimits).blocked());
      assertFalse(store.tryBeginAttempt(address, at, addressLimits).blocked(), "attempt " + (i + 1));
      assertFalse(store.completeFailure(account, at, accountLimits).blocked(),
          "one failure does not lock an account");
      AttemptStatus status = store.completeFailure(address, at, addressLimits);
      assertEquals(i + 1 == addressLimits.failureThreshold(), status.blocked(), "failure " + (i + 1));
    }

    Instant last = t0.plusSeconds(addressLimits.failureThreshold() - 1L);
    AttemptStatus refused = store.tryBeginAttempt(address, last.plusSeconds(60), addressLimits);
    assertTrue(refused.blocked(), "the address is locked");
    assertEquals(Optional.of(last.plus(addressLimits.lockout())), refused.blockedUntil(),
        "with the address lockout, not with the account lockout");
    assertFalse(store.tryBeginAttempt(key("user-0", "1.1.1.1"), last.plusSeconds(60), accountLimits)
        .blocked(), "the sprayed accounts themselves are not locked");
  }

  @Test
  @DisplayName("JS-SEC-062: a store reserves on an address key as on any other key when asked; abandon gives it back and counts nothing")
  default void addressKeyReservation() {
    assumeTrue(this instanceof AtomicLoginAttemptStoreContract,
        "only an atomic store reserves attempts");
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey address = LoginAttemptKey.forAddress(TenantId.DEFAULT, "1.1.1.1");
    AttemptLimits limits = addressLimits();

    for (int i = 0; i < limits.failureThreshold(); i++) {
      assertFalse(store.tryBeginAttempt(address, t0, limits).blocked(), "attempt " + (i + 1));
    }
    AttemptStatus saturated = store.tryBeginAttempt(address, t0, limits);
    assertTrue(saturated.blocked(), "the threshold is in flight on the address");
    assertEquals(Optional.of(t0.plus(limits.reservationTtl())), saturated.blockedUntil());

    store.abandonAttempt(address, t0.plusSeconds(1));
    assertFalse(store.tryBeginAttempt(address, t0.plusSeconds(1), limits).blocked(),
        "an abandoned attempt frees its slot");
    assertEquals(0, store.failureCount(address), "and counts nothing");
  }

  @Test
  @DisplayName("JS-SEC-062: an address key whose ip is an IPv6 prefix is kept verbatim and apart from the bare address")
  default void addressKeyWithPrefixBucketRoundTrip() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey prefix = LoginAttemptKey.forAddress(TenantId.DEFAULT, "2001:db8:1:2::/64");
    LoginAttemptKey bare = LoginAttemptKey.forAddress(TenantId.DEFAULT, "2001:db8:1:2::");
    LoginAttemptKey wider = LoginAttemptKey.forAddress(TenantId.DEFAULT, "2001:db8:1::/48");
    AttemptLimits limits = addressLimits();

    store.completeFailure(prefix, t0, limits);
    store.completeFailure(prefix, t0.plusSeconds(1), limits);
    store.completeFailure(wider, t0, limits);

    assertEquals(2, store.failureCount(prefix));
    assertEquals(Optional.of(t0.plusSeconds(1)), store.lastFailureAt(prefix));
    assertEquals(0, store.failureCount(bare), "the bucket text is the key, character for character");
    assertEquals(1, store.failureCount(wider), "a /48 and a /64 that start alike are two keys");
  }

  @Test
  @DisplayName("RF03: over this store, logins of different accounts in flight from one address do not lock it; its failures do")
  default void addressCountsFailuresNotLoginsInFlight() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptLimits limits = nodeLimits().withAddressLimit(new LoginAttemptLimits.AddressLimit(
        3, Duration.ofHours(1), Duration.ofMinutes(30), Duration.ofHours(4)));
    LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store, limits, TenantId.DEFAULT,
        Clock.fixed(t0, ZoneOffset.UTC), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);
    int threshold = limits.perAddress().orElseThrow().failureThreshold();

    List<LoginAttemptContext> inFlight = new ArrayList<>();
    for (int i = 0; i <= threshold; i++) {
      LoginAttemptContext attempt = new LoginAttemptContext("user" + i, "10.0.0.1", null, t0);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(attempt),
          "user" + i + ": " + i + " logins of other accounts are in flight from the address");
      inFlight.add(attempt);
    }
    assertEquals(0, store.failureCount(LoginAttemptKey.forAddress(TenantId.DEFAULT, "10.0.0.1")),
        "the address holds no failure and no reservation");

    for (LoginAttemptContext attempt : inFlight) {
      policy.recordFailure(attempt);
    }
    assertEquals(threshold + 1,
        store.failureCount(LoginAttemptKey.forAddress(TenantId.DEFAULT, "10.0.0.1")));
    LoginAttemptDecision.LockedOut locked = assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(new LoginAttemptContext("user-next", "10.0.0.1", null, t0)),
        "the failures lock the address");
    assertTrue(locked.remaining().compareTo(Duration.ofMinutes(30)) <= 0
            && locked.remaining().compareTo(Duration.ofMinutes(30)
            .minus(StoreBackedLoginAttemptPolicy.STORE_INSTANT_TOLERANCE)) >= 0,
        "for the address lockout: " + locked.remaining());
  }

  @Test
  @DisplayName("JS-SEC-062: over this store, the addresses of one IPv6 /64 share the address counter of the store-backed policy")
  default void addressesOfOneSlash64ShareTheCounter() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptLimits limits = nodeLimits().withAddressLimit(new LoginAttemptLimits.AddressLimit(
        3, Duration.ofHours(1), Duration.ofMinutes(30), Duration.ofHours(4)));
    LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store, limits, TenantId.DEFAULT,
        Clock.fixed(t0, ZoneOffset.UTC), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);

    String[] addresses = {"2001:db8:1:2::1", "2001:db8:1:2:aaaa::2", "2001:db8:1:2:ffff::3"};
    for (int i = 0; i < addresses.length; i++) {
      LoginAttemptContext guess = new LoginAttemptContext("user" + i, addresses[i], null, t0);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), addresses[i]);
      policy.recordFailure(guess);
    }

    assertEquals(addresses.length, store.failureCount(
        LoginAttemptKey.forAddress(TenantId.DEFAULT, "2001:db8:1:2::/64")),
        "one address key, the /64 in canonical form");
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, policy.beforeAttempt(
        new LoginAttemptContext("fresh", "2001:db8:1:2::99", null, t0)), "the /64 is locked");
    assertEquals(LoginAttemptDecision.allowed(), policy.peek(
        new LoginAttemptContext("fresh", "2001:db8:1:3::1", null, t0)), "another /64 is not");
  }

  // ── operator unlock (SB07, since 00.84.30) ─────────────────────────

  @Test
  @DisplayName("SB07: an operator's unlock lifts an account lockout earned from many addresses - the rightful user is admitted, another account stays locked")
  default void operatorUnlockLiftsTheAccountLockout() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    Clock clock = Clock.fixed(t0, ZoneOffset.UTC);
    StoreBackedLoginAttemptPolicy policy = (StoreBackedLoginAttemptPolicy) node(store, clock);
    int threshold = nodeLimits().perAccount().failureThreshold();
    for (String user : List.of("Alice", "bob")) {
      for (int i = 0; i < threshold; i++) {
        LoginAttemptContext guess = new LoginAttemptContext(user, "10.0.0." + i, null, t0);
        assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), user + " " + i);
        policy.recordFailure(guess);
      }
    }
    LoginAttemptContext owner = new LoginAttemptContext("alice", "192.0.2.10", null, t0);
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, policy.beforeAttempt(owner),
        "the account is locked from an address the guesses never came from");
    assertTrue(policy.lockoutOf(TenantId.DEFAULT, "alice").isPresent());

    var unlocked = policy.unlock(TenantId.DEFAULT, "alice", "operator");
    assertTrue(unlocked.isSuccess(), String.valueOf(unlocked));
    assertTrue(unlocked.getOrThrow().keysReset() >= 1, "at least the account key held failures");

    assertEquals(0, store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice")),
        "the account key is cleared - the SPI default of resetAccount does that much");
    assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(owner),
        "the rightful user is admitted from their own address");
    assertEquals(LoginAttemptDecision.allowed(), policy.confirmSuccess(owner));
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, policy.beforeAttempt(
        new LoginAttemptContext("bob", "192.0.2.10", null, t0)), "bob's lockout stays");
  }

  // ── several nodes on one store (JS-SEC-166, since 00.84.00) ────────

  /**
   * The thresholds of the two-node tests, the vocabulary of {@link #limits()}: 3 failures within
   * 10 min lock for 5 min.
   */
  private static LoginAttemptLimits nodeLimits() {
    return LoginAttemptLimits.of(new LoginAttemptConfiguration(3, Duration.ofMinutes(10),
        Duration.ofMinutes(5), Duration.ofMinutes(5)));
  }

  /**
   * The store node B of the two-node tests (JS-SEC-166) counts on: a second instance over the
   * same backing data as {@code store}, built the way a second node would build it. The default
   * returns {@code store} itself.
   *
   * @param store the store of node A, as {@link #newStore()} returned it
   * @return the store of node B
   * @since 00.84.00
   */
  default LoginAttemptStore secondNodeStore(LoginAttemptStore store) {
    return store;
  }

  /** One node of a cluster: a store-backed policy on the shared {@code store}. */
  private static LoginAttemptPolicy node(LoginAttemptStore store, Clock clock) {
    return new StoreBackedLoginAttemptPolicy(store, nodeLimits(), TenantId.DEFAULT, clock,
        SubjectKeyCanonicalizer.defaults(), NoopJCustosAuditService.INSTANCE);
  }

  private static LoginAttemptContext attempt(String user, String address, SharedTime time) {
    return new LoginAttemptContext(user, address, null, time.now());
  }

  @Test
  @DisplayName("JS-SEC-166: a lockout earned through node A refuses the account on node B - from the same address and from any other")
  default void lockoutOnOneNodeAppliesOnTheOther() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    SharedTime time = new SharedTime(t0);
    LoginAttemptPolicy nodeA = node(store, time.node(Duration.ZERO));
    LoginAttemptPolicy nodeB = node(secondNodeStore(store), time.node(Duration.ZERO));
    LoginAttemptConfiguration limits = nodeLimits().perAccount();

    // one address, every guess through node A
    for (int i = 0; i < limits.failureThreshold(); i++) {
      LoginAttemptContext guess = attempt("alice", "10.0.0.1", time);
      assertEquals(LoginAttemptDecision.allowed(), nodeA.beforeAttempt(guess), "guess " + (i + 1));
      nodeA.recordFailure(guess);
    }
    LoginAttemptDecision.LockedOut locked = assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        nodeB.beforeAttempt(attempt("alice", "10.0.0.1", time)), "node B sees node A's lockout");
    assertEquals(limits.initialLockout(), locked.remaining());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        nodeB.peek(attempt("alice", "192.0.2.99", time)), "from an address alice never used");

    // address hopping, the guesses spread over both nodes
    for (int i = 0; i < limits.failureThreshold(); i++) {
      LoginAttemptPolicy node = i % 2 == 0 ? nodeA : nodeB;
      LoginAttemptContext guess = attempt("carol", "10.0.1." + i, time);
      assertEquals(LoginAttemptDecision.allowed(), node.beforeAttempt(guess), "guess " + (i + 1));
      node.recordFailure(guess);
    }
    for (LoginAttemptPolicy node : List.of(nodeA, nodeB)) {
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          node.beforeAttempt(attempt("carol", "192.0.2.99", time)),
          "the account is locked on every node, whatever the address");
    }
    assertEquals(LoginAttemptDecision.allowed(), nodeB.peek(attempt("bob", "10.0.1.0", time)),
        "the addresses themselves are not locked");

    time.set(t0.plus(limits.initialLockout()));
    for (LoginAttemptPolicy node : List.of(nodeA, nodeB)) {
      LoginAttemptContext later = attempt("carol", "192.0.2.99", time);
      assertEquals(LoginAttemptDecision.allowed(), node.beforeAttempt(later),
          "the lockout ends on time on every node");
      node.abandonAttempt(later);
    }
  }

  @Test
  @DisplayName("JS-SEC-166: two nodes with 24 threads each, every guess from its own address - exactly threshold-many are evaluated, every round")
  default void reservationsOfBothNodesStayWithinTheThreshold() throws Exception {
    assumeTrue(this instanceof AtomicLoginAttemptStoreContract,
        "only an atomic store reserves attempts");
    LoginAttemptStore store = newStore();
    SharedTime time = new SharedTime(Instant.parse("2026-01-01T00:00:00Z"));
    List<LoginAttemptPolicy> nodes = List.of(node(store, time.node(Duration.ZERO)),
        node(secondNodeStore(store), time.node(Duration.ZERO)));
    int threshold = nodeLimits().perAccount().failureThreshold();
    int perNode = 24;
    int rounds = 8;
    List<ExecutorService> pools = List.of(Executors.newFixedThreadPool(perNode),
        Executors.newFixedThreadPool(perNode));
    try {
      for (int round = 0; round < rounds; round++) {
        String victim = "victim-" + round;
        CountDownLatch ready = new CountDownLatch(2 * perNode);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch decided = new CountDownLatch(2 * perNode);
        List<Future<Boolean>> outcomes = new ArrayList<>();
        for (int i = 0; i < 2 * perNode; i++) {
          LoginAttemptPolicy node = nodes.get(i % 2);
          LoginAttemptContext guess = attempt(victim, "10." + round + ".0." + i, time);
          outcomes.add(pools.get(i % 2).submit(() -> {
            ready.countDown();
            start.await();
            boolean admitted = node.beforeAttempt(guess) instanceof LoginAttemptDecision.Allowed;
            decided.countDown();
            if (admitted) {
              // every guess is decided before the first failure is reported
              if (!decided.await(30, TimeUnit.SECONDS)) {
                throw new IllegalStateException("not every guess was decided in time");
              }
              node.recordFailure(guess);
            }
            return admitted;
          }));
        }
        assertTrue(ready.await(10, TimeUnit.SECONDS), "the threads did not start");
        start.countDown();
        int admitted = 0;
        for (Future<Boolean> outcome : outcomes) {
          if (outcome.get(60, TimeUnit.SECONDS)) {
            admitted++;
          }
        }
        assertEquals(threshold, admitted, "round " + round + ": " + (2 * perNode)
            + " parallel guesses on two nodes against threshold " + threshold);
        assertEquals(threshold,
            store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, victim)),
            "round " + round + ": the account key holds exactly the evaluated guesses");
        for (LoginAttemptPolicy node : nodes) {
          assertInstanceOf(LoginAttemptDecision.LockedOut.class,
              node.beforeAttempt(attempt(victim, "192.0.2.1", time)), "round " + round);
        }
      }
    } finally {
      pools.forEach(ExecutorService::shutdownNow);
    }
  }

  @Test
  @DisplayName("JS-SEC-166: the attempts in flight of a node that fails lapse - the other node gets the account back")
  default void reservationsOfAFailedNodeLapse() {
    assumeTrue(this instanceof AtomicLoginAttemptStoreContract,
        "only an atomic store reserves attempts");
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    SharedTime time = new SharedTime(t0);
    LoginAttemptPolicy nodeA = node(store, time.node(Duration.ZERO));
    LoginAttemptPolicy nodeB = node(secondNodeStore(store), time.node(Duration.ZERO));
    int threshold = nodeLimits().perAccount().failureThreshold();

    for (int i = 0; i < threshold; i++) {
      // node A admits and then fails before it can report anything
      assertEquals(LoginAttemptDecision.allowed(),
          nodeA.beforeAttempt(attempt("alice", "10.0.0." + i, time)));
    }
    LoginAttemptDecision.LockedOut refused = assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        nodeB.beforeAttempt(attempt("alice", "192.0.2.1", time)),
        "the threshold is in flight on node A");
    assertTrue(refused.remaining().compareTo(InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL) <= 0,
        "until a reservation lapses: " + refused.remaining());

    time.set(t0.plus(InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL).minusMillis(1));
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        nodeB.beforeAttempt(attempt("alice", "192.0.2.1", time)));
    time.set(t0.plus(InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL));
    LoginAttemptContext owner = attempt("alice", "192.0.2.1", time);
    assertEquals(LoginAttemptDecision.allowed(), nodeB.beforeAttempt(owner),
        "the reservations of the failed node have lapsed");
    assertEquals(LoginAttemptDecision.allowed(), nodeB.confirmSuccess(owner));
    assertEquals(0, store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice")),
        "a lapsed reservation counts no failure");
  }

  @Test
  @DisplayName("JS-SEC-166: a clock skew of ±2 s between the nodes moves the end of a lockout by at most 2 s - no early release, no lockout for good")
  default void clockSkewMovesTheLockoutByTheSkewAtMost() {
    Duration skew = Duration.ofSeconds(2);
    LoginAttemptConfiguration limits = nodeLimits().perAccount();
    int threshold = limits.failureThreshold();
    // one store for all four scenarios, each a day after the one before and on its own account
    LoginAttemptStore store = newStore();
    int scenarioIndex = 0;
    for (Duration skewOfB : List.of(skew, skew.negated())) {
      for (int lockingNode = 0; lockingNode < 2; lockingNode++) {
        String scenario = "node B " + skewOfB + ", the locking failure on node "
            + (lockingNode == 0 ? "A" : "B");
        Instant t0 = Instant.parse("2026-01-01T00:00:00Z").plus(Duration.ofDays(scenarioIndex));
        String user = "alice-" + scenarioIndex++;
        SharedTime time = new SharedTime(t0);
        List<LoginAttemptPolicy> nodes = List.of(node(store, time.node(Duration.ZERO)),
            node(secondNodeStore(store), time.node(skewOfB)));

        // one guess a second, alternating between the nodes, every one from its own address
        for (int i = 0; i < threshold; i++) {
          time.set(t0.plusSeconds(i));
          LoginAttemptPolicy node = nodes.get((threshold - 1 - i + lockingNode) % 2);
          LoginAttemptContext guess = attempt(user, "10.0.0." + i, time);
          assertEquals(LoginAttemptDecision.allowed(), node.beforeAttempt(guess),
              scenario + ", guess " + (i + 1));
          node.recordFailure(guess);
        }
        Instant lockingFailure = t0.plusSeconds(threshold - 1L);
        Instant lockoutEnds = lockingFailure.plus(limits.initialLockout());

        time.set(lockoutEnds.minus(skew).minusMillis(1));
        for (int n = 0; n < 2; n++) {
          assertInstanceOf(LoginAttemptDecision.LockedOut.class,
              nodes.get(n).beforeAttempt(attempt(user, "192.0.2.1", time)),
              scenario + ": node " + (n == 0 ? "A" : "B") + " released the lockout more than "
                  + skew + " early");
        }

        time.set(lockoutEnds.plus(skew));
        for (int n = 0; n < 2; n++) {
          LoginAttemptContext probe = attempt(user, "192.0.2.1", time);
          assertEquals(LoginAttemptDecision.allowed(), nodes.get(n).beforeAttempt(probe),
              scenario + ": node " + (n == 0 ? "A" : "B") + " still locks " + skew
                  + " after the lockout ended");
          nodes.get(n).abandonAttempt(probe);
        }
        LoginAttemptContext owner = attempt(user, "192.0.2.1", time);
        assertEquals(LoginAttemptDecision.allowed(), nodes.get(1).beforeAttempt(owner), scenario);
        assertEquals(LoginAttemptDecision.allowed(), nodes.get(1).confirmSuccess(owner),
            scenario + ": the owner's login is accepted");
        assertEquals(0, store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, user)),
            scenario + ": and clears the account");
      }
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
  default LoginAttemptStore reopen(LoginAttemptStore store) {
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

  /** Fails {@code limits.failureThreshold()} attempts on {@code key} from {@code t0} on; returns the last. */
  private static Instant lockOut(LoginAttemptStore store, LoginAttemptKey key, AttemptLimits limits,
      Instant t0) {
    Instant at = t0;
    for (int i = 0; i < limits.failureThreshold(); i++) {
      at = t0.plusSeconds(i);
      assertFalse(store.tryBeginAttempt(key, at, limits).blocked(), "attempt " + (i + 1));
      store.completeFailure(key, at, limits);
    }
    return at;
  }

  @Test
  @DisplayName("SL199: an account lockout and an address lockout survive a restart and end on time")
  default void sl199LockoutsSurviveARestart() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey account = LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice");
    LoginAttemptKey address = LoginAttemptKey.forAddress(TenantId.DEFAULT, "203.0.113.7");
    Instant accountEnd = lockOut(store, account, limits(), t0).plus(limits().lockout());
    Instant addressEnd = lockOut(store, address, addressLimits(), t0)
        .plus(addressLimits().lockout());

    LoginAttemptStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    Instant during = t0.plusSeconds(60);
    AttemptStatus accountStatus = restarted.tryBeginAttempt(account, during, limits());
    assertTrue(accountStatus.blocked(), "the account lockout was lost in the restart");
    assertEquals(Optional.of(accountEnd), accountStatus.blockedUntil());
    AttemptStatus addressStatus = restarted.tryBeginAttempt(address, during, addressLimits());
    assertTrue(addressStatus.blocked(), "the address lockout was lost in the restart");
    assertEquals(Optional.of(addressEnd), addressStatus.blockedUntil());
    assertFalse(restarted.tryBeginAttempt(account, accountEnd.plusSeconds(1), limits()).blocked(),
        "the account lockout ends at its time after a restart");
    assertFalse(restarted.tryBeginAttempt(address, addressEnd.plusSeconds(1), addressLimits())
        .blocked(), "the address lockout ends at its time after a restart");
  }

  @Test
  @DisplayName("SL199: an operator unlock survives a restart")
  default void sl199UnlockSurvivesARestart() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey alice = LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice");
    LoginAttemptKey bob = LoginAttemptKey.forAccount(TenantId.DEFAULT, "bob");
    lockOut(store, alice, limits(), t0);
    lockOut(store, bob, limits(), t0);
    Instant unlockedAt = t0.plusSeconds(30);
    assertTrue(store.resetAccount(TenantId.DEFAULT, "alice", unlockedAt) >= 1);

    LoginAttemptStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    Instant later = unlockedAt.plusSeconds(1);
    assertEquals(0, restarted.failureCount(alice), "the unlock was lost in the restart");
    assertFalse(restarted.tryBeginAttempt(alice, later, limits()).blocked(),
        "the unlocked account is locked again after a restart");
    assertTrue(restarted.tryBeginAttempt(bob, later, limits()).blocked(),
        "the lockout the operator did not lift is still in force");
  }

  @Test
  @DisplayName("SL199: node B of the two-node tests is a second client of a shared backend")
  default void sl199SecondNodeIsASharedBackend() {
    LoginAttemptStore store = newStore();
    LoginAttemptStore second = secondNodeStore(store);
    if (second == store) {
      Assumptions.abort(StoreRestart.NOT_SHARED_BACKEND);
    }
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey alice = LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice");
    Instant last = lockOut(store, alice, limits(), t0);
    AttemptStatus seen = second.tryBeginAttempt(alice, last.plusSeconds(1), limits());
    assertTrue(seen.blocked(), "node B does not see the lockout node A recorded");
  }
}
