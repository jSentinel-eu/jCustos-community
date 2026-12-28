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

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptStatus;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.LockedKey;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What a {@link LoginAttemptStore} must satisfy when it implements the
 * attempt operations <em>atomically</em> (JS-SEC-122, JS-SEC-123) instead
 * of extending {@code LegacyLoginAttemptStore} (the SPI defaults up to
 * 00.87.00, SL014): an admitted attempt is a reservation,
 * parallel requests cannot exceed the threshold, a counter is
 * forgotten once no failure has been recorded for a full window, and a
 * failure reported for a key without an attempt in flight - the address key
 * of {@code StoreBackedLoginAttemptPolicy} (exit review RF03) - releases
 * nothing. Since 00.84.30 (SB07) it also overrides
 * {@link LoginAttemptStore#resetAccount} and {@link LoginAttemptStore#lockedKeys}:
 * an operator's unlock clears every key of the account and keeps the attempts
 * in flight, and the locked keys can be listed.
 *
 * <p>Capacity (SB89, since 00.85.00): the tests whose name starts with {@code SB89}
 * build a small store through {@link #newBoundedStore(int)} and check what the SPI asks
 * of a bounded store (JS-SEC-122, CWE-307, CWE-770): a live lockout - of the
 * (account, address) key, the account key and the address key - survives a spray of
 * new keys at the bound, every sprayed login is still admitted because unlocked counters
 * make room, a store full of live lockouts refuses a new key and stores nothing for it, and
 * every lockout still ends on time. A store that evicts the key it has tracked longest,
 * locked or not - a table with a size limit that drops its oldest row, a cache with LRU
 * eviction - fails them; until 00.84.x it passed every test of this contract. So does a
 * store that, once full, refuses every new key although it holds unlocked counters it could
 * evict: one failed login per fresh user name would lock every new user out for a window.
 * Since 00.87.00 (SL012) a counter one failure short of its threshold must survive such a
 * spray as well: a store that evicts by age alone would let a flood of throwaway names reset
 * the counter of the account under attack, round after round.
 *
 * <p>A store that passes this contract gives
 * {@code StoreBackedLoginAttemptPolicy} its full guarantees. A store that
 * only passes {@link LoginAttemptStoreContract} keeps the behaviour of
 * before 00.84.00.
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
@DisplayName("LoginAttemptStore — atomic attempt contract")
public interface AtomicLoginAttemptStoreContract extends LoginAttemptStoreContract {

  @Test
  @DisplayName("JS-SEC-123: an admitted attempt is in flight - threshold-many are admitted, the next is refused")
  default void admittedAttemptsAreReservations() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();

    for (int i = 0; i < limits.failureThreshold(); i++) {
      assertFalse(store.tryBeginAttempt(k, t0, limits).blocked(), "attempt " + (i + 1));
    }
    AttemptStatus saturated = store.tryBeginAttempt(k, t0.plusSeconds(1), limits);
    assertTrue(saturated.blocked(), "no failure is counted yet, but the threshold is in flight");
    assertEquals(0, saturated.failures());
    assertEquals(Optional.of(t0.plus(limits.reservationTtl())), saturated.blockedUntil(),
        "the refusal ends when the oldest reservation lapses");
    assertEquals(0, store.failureCount(k), "a reservation is not a failure");
  }

  @Test
  @DisplayName("JS-SEC-123: failure, success and abandon each release one reservation")
  default void reportsReleaseReservations() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();

    // abandon: any number of rounds, never saturated
    for (int round = 0; round < 10; round++) {
      assertFalse(store.tryBeginAttempt(k, t0, limits).blocked(), "round " + round);
      store.abandonAttempt(k, t0);
    }
    // failure: one failure held, so two more attempts fit, the third does not
    store.tryBeginAttempt(k, t0, limits);
    store.completeFailure(k, t0, limits);
    assertFalse(store.tryBeginAttempt(k, t0, limits).blocked());
    assertFalse(store.tryBeginAttempt(k, t0, limits).blocked());
    assertTrue(store.tryBeginAttempt(k, t0, limits).blocked(), "1 failure + 2 in flight = threshold");
    // success: clears the counter and frees its own slot, the other attempt stays in flight
    assertFalse(store.completeSuccess(k, t0, limits).blocked());
    assertEquals(0, store.failureCount(k));
    assertFalse(store.tryBeginAttempt(k, t0, limits).blocked());
    assertFalse(store.tryBeginAttempt(k, t0, limits).blocked());
    assertTrue(store.tryBeginAttempt(k, t0, limits).blocked(), "0 failures + 3 in flight = threshold");
  }

  @Test
  @DisplayName("RF03: a failure reported for a key without an attempt in flight is counted and frees no slot it never took")
  default void failureWithoutReservationReleasesNothing() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = LoginAttemptKey.forAddress(TenantId.DEFAULT, "1.1.1.1");
    AttemptLimits limits = limits();

    // the address key of the store-backed policy: failures arrive without tryBeginAttempt
    assertFalse(store.completeFailure(k, t0, limits).blocked());
    assertFalse(store.completeFailure(k, t0, limits).blocked());
    assertEquals(2, store.failureCount(k));

    assertFalse(store.tryBeginAttempt(k, t0, limits).blocked(), "2 failures + 0 in flight");
    assertTrue(store.tryBeginAttempt(k, t0, limits).blocked(),
        "2 failures + 1 in flight reach the threshold - no slot went below zero");
    AttemptStatus third = store.completeFailure(k, t0, limits);
    assertTrue(third.blocked(), "the third failure locks");
    assertEquals(3, third.failures());
  }

  @Test
  @DisplayName("JS-SEC-123: a reservation that is never reported lapses after reservationTtl")
  default void forgottenReservationsLapse() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();

    for (int i = 0; i < limits.failureThreshold(); i++) {
      store.tryBeginAttempt(k, t0, limits);
    }
    assertTrue(store.tryBeginAttempt(k, t0.plus(limits.reservationTtl()).minusMillis(1), limits)
        .blocked());
    assertFalse(store.tryBeginAttempt(k, t0.plus(limits.reservationTtl()), limits).blocked());
  }

  @Test
  @DisplayName("JS-SEC-123: 50 parallel attempts - exactly threshold-many are admitted")
  default void parallelAttemptsCannotExceedThreshold() throws InterruptedException {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("victim", "1.1.1.1");
    AttemptLimits limits = limits();
    int threads = 50;
    CountDownLatch ready = new CountDownLatch(threads);
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch gatePassed = new CountDownLatch(threads);
    CountDownLatch done = new CountDownLatch(threads);
    AtomicInteger admitted = new AtomicInteger();
    AtomicBoolean gateTimedOut = new AtomicBoolean();

    for (int i = 0; i < threads; i++) {
      Thread thread = new Thread(() -> {
        ready.countDown();
        try {
          go.await();
          boolean blocked = store.tryBeginAttempt(k, t0, limits).blocked();
          gatePassed.countDown();
          if (!blocked) {
            admitted.incrementAndGet();
            if (!gatePassed.await(10, TimeUnit.SECONDS)) {
              gateTimedOut.set(true);
            }
            store.completeFailure(k, t0, limits);
          }
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
        } finally {
          done.countDown();
        }
      });
      thread.setDaemon(true);
      thread.start();
    }
    assertTrue(ready.await(10, TimeUnit.SECONDS));
    go.countDown();
    assertTrue(done.await(60, TimeUnit.SECONDS), "all attempts must finish");
    assertFalse(gateTimedOut.get(), "every attempt must pass the gate before the failures land");

    assertEquals(limits.failureThreshold(), admitted.get());
    assertEquals(limits.failureThreshold(), store.failureCount(k));
    assertTrue(store.tryBeginAttempt(k, t0, limits).blocked());
  }

  @Test
  @DisplayName("JS-SEC-122: a counter is forgotten once no failure was recorded for a full window")
  default void counterIsForgottenAfterTheWindow() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    LoginAttemptKey other = key("bob", "1.1.1.1");
    AttemptLimits limits = limits();

    store.tryBeginAttempt(k, t0, limits);
    store.completeFailure(k, t0, limits);
    store.tryBeginAttempt(k, t0, limits);
    store.completeFailure(k, t0.plusSeconds(1), limits);
    assertEquals(2, store.failureCount(k));

    // an operation on ANOTHER key after the window sweeps the outdated counter away
    Instant afterWindow = t0.plusSeconds(1).plus(limits.window());
    store.tryBeginAttempt(other, afterWindow, limits);
    store.abandonAttempt(other, afterWindow);
    assertEquals(0, store.failureCount(k), "expired state must not wait for a successful login");
    assertTrue(store.lastFailureAt(k).isEmpty());

    // and the key starts from zero: one failure does not lock it
    store.tryBeginAttempt(k, afterWindow, limits);
    assertFalse(store.completeFailure(k, afterWindow, limits).blocked());
    assertEquals(1, store.failureCount(k));
  }

  @Test
  @DisplayName("SB07: resetAccount clears the account key and every tuple key of the account, nothing else; lockedKeys lists the lockouts")
  default void resetAccountClearsTheAccountAndItsTupleKeys() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    AttemptLimits limits = limits();
    TenantId other = new TenantId("other");
    LoginAttemptKey aliceAccount = LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice");
    LoginAttemptKey bobAccount = LoginAttemptKey.forAccount(TenantId.DEFAULT, "bob");
    LoginAttemptKey aliceElsewhere = LoginAttemptKey.forAccount(other, "alice");
    LoginAttemptKey address = LoginAttemptKey.forAddress(TenantId.DEFAULT, "10.0.0.1");
    LoginAttemptKey bobTuple = key("bob", "10.0.0.1");
    List<LoginAttemptKey> aliceTuples = new ArrayList<>();
    for (int i = 0; i < limits.failureThreshold(); i++) {
      LoginAttemptKey tuple = key(LoginAttemptKey.accountUserId("alice"), "10.0.0." + i);
      aliceTuples.add(tuple);
      store.completeFailure(tuple, t0, limits);
      store.completeFailure(aliceAccount, t0, limits);
      store.completeFailure(bobAccount, t0, limits);
      store.completeFailure(aliceElsewhere, t0, limits);
    }
    store.completeFailure(address, t0, limits);
    store.completeFailure(bobTuple, t0, limits);

    List<LockedKey> locked = store.lockedKeys(t0, 10, limits, limits);
    assertTrue(locked.contains(new LockedKey(aliceAccount, limits.failureThreshold(),
        t0.plus(limits.lockout()))), "alice's account lockout is listed: " + locked);
    assertTrue(locked.stream().anyMatch(entry -> entry.key().equals(bobAccount)), locked.toString());
    assertEquals(1, store.lockedKeys(t0, 1, limits, limits).size(), "the limit bounds the listing");

    int cleared = store.resetAccount(TenantId.DEFAULT, "alice", t0);

    assertEquals(1 + aliceTuples.size(), cleared, "the account key and the tuple keys");
    assertEquals(0, store.failureCount(aliceAccount));
    for (LoginAttemptKey tuple : aliceTuples) {
      assertEquals(0, store.failureCount(tuple), tuple.toString());
    }
    assertEquals(limits.failureThreshold(), store.failureCount(bobAccount), "another account stays");
    assertEquals(1, store.failureCount(bobTuple), "another account's tuple key stays");
    assertEquals(1, store.failureCount(address), "the address key stays");
    assertEquals(limits.failureThreshold(), store.failureCount(aliceElsewhere),
        "the same name in another tenant stays");
    assertFalse(store.tryBeginAttempt(aliceAccount, t0, limits).blocked(), "alice is admitted");
    assertTrue(store.lockedKeys(t0, 10, limits, limits).stream().noneMatch(entry -> entry.key().equals(aliceAccount)),
        "alice is no longer listed");
  }

  @Test
  @DisplayName("SB07: resetAccount keeps the attempts in flight - the threshold still bounds parallel attempts")
  default void resetAccountKeepsReservations() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    AttemptLimits limits = limits();
    LoginAttemptKey account = LoginAttemptKey.forAccount(TenantId.DEFAULT, "alice");
    for (int i = 0; i < limits.failureThreshold() - 1; i++) {
      assertFalse(store.tryBeginAttempt(account, t0, limits).blocked());
      store.completeFailure(account, t0, limits);
    }
    assertFalse(store.tryBeginAttempt(account, t0, limits).blocked(), "one attempt in flight");
    assertTrue(store.tryBeginAttempt(account, t0, limits).blocked(), "failures + in flight = threshold");

    store.resetAccount(TenantId.DEFAULT, "alice", t0);

    int admitted = 0;
    for (int i = 0; i < 2 * limits.failureThreshold(); i++) {
      if (!store.tryBeginAttempt(account, t0, limits).blocked()) {
        admitted++;
      }
    }
    assertEquals(limits.failureThreshold() - 1, admitted,
        "the attempt in flight before the reset still holds its slot");
  }

  @Test
  @DisplayName("JS-SEC-122: after a lockout, within the window, one attempt at a time and one failure locks again")
  default void lapsedLockoutWithinTheWindow() {
    LoginAttemptStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    LoginAttemptKey k = key("alice", "1.1.1.1");
    AttemptLimits limits = limits();   // lockout 5 min < window 10 min
    for (int i = 0; i < limits.failureThreshold(); i++) {
      store.completeFailure(k, t0, limits);
    }
    Instant afterLockout = t0.plus(limits.lockout());

    assertFalse(store.tryBeginAttempt(k, afterLockout, limits).blocked(), "one probe is admitted");
    assertTrue(store.tryBeginAttempt(k, afterLockout, limits).blocked(), "but not two at once");
    AttemptStatus relocked = store.completeFailure(k, afterLockout, limits);
    assertTrue(relocked.blocked());
    assertEquals(Optional.of(afterLockout.plus(limits.lockout())), relocked.blockedUntil());
  }

  // ── capacity (SB89, since 00.85.00) ────────────────────────────────

  @Test
  @DisplayName("SB89 (JS-SEC-122): at the bound a live lockout - tuple, account and address key - survives a spray of three times as many new keys, and ends on time")
  default void liveLockoutSurvivesAKeySpray() {
    int maxKeys = 12;
    LoginAttemptStore store = StoreBound.requireBounded(newBoundedStore(maxKeys));
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    SharedTime time = new SharedTime(t0);
    Duration accountLockout = Duration.ofMinutes(5);
    Duration addressLockout = Duration.ofMinutes(30);
    LoginAttemptLimits limits = LoginAttemptLimits.of(new LoginAttemptConfiguration(3,
            Duration.ofMinutes(10), accountLockout, accountLockout))
        .withAddressLimit(new LoginAttemptLimits.AddressLimit(3, Duration.ofHours(1),
            addressLockout, Duration.ofHours(4)));
    LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store, limits, TenantId.DEFAULT,
        time.node(Duration.ZERO), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);

    // three guesses lock the (victim, address) key, the account key and the address key
    for (int i = 0; i < limits.perAccount().failureThreshold(); i++) {
      LoginAttemptContext guess = new LoginAttemptContext("victim", "10.0.0.1", null, time.now());
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), "guess " + (i + 1));
      policy.recordFailure(guess);
    }
    assertLockedOut(policy, time, "victim", "10.0.0.1", "before the spray: the (account, address) key");
    assertLockedOut(policy, time, "victim", "10.0.0.9", "before the spray: the account key");
    assertLockedOut(policy, time, "bystander", "10.0.0.1", "before the spray: the address key");

    // the attacker stops guessing and mints fresh user names from fresh addresses:
    // three new keys per failed login, the victim's keys see no activity and are the oldest.
    // Every sprayed login is admitted: its keys hold one failure each, below the threshold,
    // so a full store has to make room by evicting an unlocked counter. A store that refuses
    // every new key once it is full would let one failed login per fresh name lock every new
    // user out for a whole window (CWE-770).
    // The victim's keys are read only every maxKeys sprayed logins - three times as many new
    // keys as the store holds - so that the reads do not keep them the most recently used
    // entries of a store with LRU eviction that renews an entry on a read.
    for (int i = 0; i < 3 * maxKeys; i++) {
      time.set(time.now().plusMillis(10));
      LoginAttemptContext junk = new LoginAttemptContext("junk-" + i,
          "10.9." + (i / 250) + "." + (i % 250), null, time.now());
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(junk),
          "sprayed login " + (i + 1) + ": " + StoreBound.UNLOCKED_KEYS_MAKE_ROOM);
      policy.recordFailure(junk);
      if ((i + 1) % maxKeys == 0) {
        String after = " - pushed out after " + (i + 1) + " sprayed logins";
        assertLockedOut(policy, time, "victim", "10.0.0.1", "the (account, address) key" + after);
        assertLockedOut(policy, time, "victim", "10.0.0.9", "the account key" + after);
        assertLockedOut(policy, time, "bystander", "10.0.0.1", "the address key" + after);
      }
    }
    assertEquals(limits.perAccount().failureThreshold(),
        store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, "victim")),
        "the account key keeps its failures");

    // the protection is no lockout for good: each lockout ends on time
    Duration margin = Duration.ofSeconds(2);
    time.set(t0.plus(accountLockout).minus(margin));
    assertLockedOut(policy, time, "victim", "10.0.0.9", "the account lockout before its end");
    time.set(t0.plus(accountLockout).plus(margin));
    assertEquals(LoginAttemptDecision.allowed(),
        policy.peek(new LoginAttemptContext("victim", "10.0.0.9", null, time.now())),
        "the account lockout has ended");
    time.set(t0.plus(addressLockout).minus(margin));
    assertLockedOut(policy, time, "bystander", "10.0.0.1", "the address lockout before its end");
    time.set(t0.plus(addressLockout).plus(margin));
    assertEquals(LoginAttemptDecision.allowed(),
        policy.peek(new LoginAttemptContext("bystander", "10.0.0.1", null, time.now())),
        "the address lockout has ended");
  }

  @Test
  @DisplayName("SB89 (JS-SEC-122): with only live lockouts left, a new key is refused until the first of them ends and nothing is stored for it")
  default void storeFullOfLockoutsRefusesANewKey() {
    LoginAttemptStore store = StoreBound.requireBounded(newBoundedStore(2));
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    AttemptLimits limits = limits();
    LoginAttemptKey first = key("first", "1.1.1.1");
    LoginAttemptKey second = key("second", "1.1.1.1");
    LoginAttemptKey newcomer = key("newcomer", "1.1.1.1");
    for (int i = 0; i < limits.failureThreshold(); i++) {
      assertFalse(store.tryBeginAttempt(first, t0, limits).blocked());
      store.completeFailure(first, t0, limits);
      assertFalse(store.tryBeginAttempt(second, t0.plusSeconds(1), limits).blocked());
      store.completeFailure(second, t0.plusSeconds(1), limits);
    }

    Instant during = t0.plusSeconds(2);
    AttemptStatus refused = store.tryBeginAttempt(newcomer, during, limits);
    assertTrue(refused.blocked(), "a store full of live lockouts must refuse a new key, not evict one");
    assertEquals(Optional.of(t0.plus(limits.lockout())), refused.blockedUntil(),
        "the refusal ends when the first lockout ends");
    store.completeFailure(newcomer, during, limits);
    assertEquals(0, store.failureCount(newcomer), "nothing is stored for the refused key");
    assertTrue(store.lastFailureAt(newcomer).isEmpty(), "nothing is stored for the refused key");
    assertTrue(store.tryBeginAttempt(first, during, limits).blocked(), "the first lockout stays");
    assertTrue(store.tryBeginAttempt(second, during, limits).blocked(), "the second lockout stays");
    assertEquals(limits.failureThreshold(), store.failureCount(first));
    assertEquals(limits.failureThreshold(), store.failureCount(second));

    // no lockout for good: the first key is admitted once its lockout has ended, and the
    // newcomer once the counters are forgotten
    Instant afterLockout = t0.plus(limits.lockout());
    assertFalse(store.tryBeginAttempt(first, afterLockout, limits).blocked(),
        "the lockout ends on time although the store is full");
    store.abandonAttempt(first, afterLockout);
    Instant afterWindow = t0.plusSeconds(1).plus(limits.window());
    assertFalse(store.tryBeginAttempt(newcomer, afterWindow, limits).blocked(),
        "once the lockouts and their window are over there is room again");
  }

  @Test
  @DisplayName("SL012 (CWE-307): at the bound a counter one failure short of its threshold survives a spray of three times as many throwaway names, and the next failure locks it")
  default void sl012CounterBelowThresholdSurvivesAKeySpray() {
    int maxKeys = 12;
    LoginAttemptStore store = StoreBound.requireBounded(newBoundedStore(maxKeys));
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    SharedTime time = new SharedTime(t0);
    LoginAttemptConfiguration config = new LoginAttemptConfiguration(3, Duration.ofMinutes(10),
        Duration.ofMinutes(5), Duration.ofMinutes(5));
    LoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store, config, TenantId.DEFAULT,
        time.node(Duration.ZERO), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);

    // two guesses: the victim's tuple and account counters stand one failure short of a lockout
    for (int i = 0; i < config.failureThreshold() - 1; i++) {
      LoginAttemptContext guess = new LoginAttemptContext("victim", "10.0.0.1", null, time.now());
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess), "guess " + (i + 1));
      policy.recordFailure(guess);
    }
    // fresh names from fresh addresses, one failure each: two new keys per login, the victim's
    // keys are the oldest. Until 00.87.00 the bound evicted them first and the victim's counter
    // started afresh after every round of maxKeys / 2 throwaway logins.
    for (int i = 0; i < 3 * maxKeys; i++) {
      time.set(time.now().plusMillis(10));
      LoginAttemptContext junk = new LoginAttemptContext("junk-" + i,
          "10.9." + (i / 250) + "." + (i % 250), null, time.now());
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(junk),
          "sprayed login " + (i + 1) + ": " + StoreBound.UNLOCKED_KEYS_MAKE_ROOM);
      policy.recordFailure(junk);
    }
    assertEquals(config.failureThreshold() - 1,
        store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, "victim")),
        "the account key keeps the failures it held before the spray");

    LoginAttemptContext last = new LoginAttemptContext("victim", "10.0.0.1", null, time.now());
    assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(last), "the last guess");
    policy.recordFailure(last);
    assertLockedOut(policy, time, "victim", "10.0.0.1", "the guess that reaches the threshold");
    assertLockedOut(policy, time, "victim", "10.0.0.9", "the account key from another address");
  }

  /** Fails unless {@code policy} refuses {@code user} from {@code address} right now. */
  private static void assertLockedOut(LoginAttemptPolicy policy, SharedTime time, String user,
                                      String address, String message) {
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.peek(new LoginAttemptContext(user, address, null, time.now())), message);
  }
}
