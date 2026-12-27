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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitPolicy;
import eu.jsentinel.jcustos.ratelimiting.RateLimitDecision;
import eu.jsentinel.jcustos.ratelimiting.RateLimitEscalation;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import eu.jsentinel.jcustos.ratelimiting.RateLimitWindowSharing;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract every {@link RateLimitStore} implementation must satisfy.
 *
 * <p>The tests whose name starts with {@code JS-SEC-118} cover what a limit
 * rests on: events with the same instant are separate events, and
 * {@link RateLimitStore#tryAdmit} admits exactly {@code limit} of N parallel
 * callers. The concurrency test runs real threads against the store. A store
 * that cannot make the admission atomic — its backing service offers no such
 * operation — overrides {@link #admitsAtomically()} to return {@code false},
 * which skips that one test and documents the gap in its own test class; such
 * a store lets parallel requests exceed every limit built on it.</p>
 *
 * <p>Since 00.84.00 the contract also covers what a retry-after and an
 * escalation rest on: {@link RateLimitStore.Admission#oldestInWindow()} names
 * the oldest event in the window, and {@link RateLimitStore#block} /
 * {@link RateLimitStore#blockedUntil} keep a block per key that only ever
 * grows - also under real concurrency - that {@code reset} lifts and that
 * {@code purgeOlderThan} drops once it has ended. A store that does not report
 * the oldest event overrides {@link #reportsOldestInWindow()}; a store that
 * keeps no blocks overrides {@link #keepsBlocks()}, and the contract then checks
 * that it refuses blocks instead of dropping them. A store with a bound on its
 * keys builds a small one through {@link #newBoundedStore(int)}: a key whose block
 * lasts must survive a flood of new keys at the bound - unblocked keys make room.
 * Since 00.85.00 (SB89) every binding declares the bound: the default of the hook
 * fails the capacity test with a message that asks for it, and a store without a
 * bound returns {@code Optional.empty()}, which skips that test as "store declared
 * unbounded via newBoundedStore(int)". Until 00.84.x the default skipped it, so a
 * bounded store that left the hook alone came out green untested.</p>
 *
 * <p>Several nodes (JS-SEC-166, since 00.84.00): the tests whose name starts with
 * {@code JS-SEC-166} run two {@link InMemoryRateLimitPolicy} instances - two
 * "nodes" - on the one store under test: the requests both nodes admit together,
 * on threads of their own, never exceed the limit; a block that one node sets
 * refuses the key on the other, and the throttles of both nodes count towards it;
 * a skew of two seconds between the node clocks moves the end of a window or a
 * block by at most those two seconds. Node B works with
 * {@link #secondNodeStore(RateLimitStore)}: by default the same instance as node A,
 * which proves atomicity within one instance only - a store whose atomicity rests
 * on a lock inside the JVM, such as the SPI default of {@link RateLimitStore#tryAdmit},
 * passes then. A store meant for several nodes overrides it with a second client of
 * the same backend, so that the two nodes meet in the backend as they do in a
 * cluster.</p>
 *
 * <p>Policies with different windows on one store (SB10, since 00.84.30): the tests
 * whose name starts with {@code SB10} run a burst limit (20 a minute) and a long-term
 * limit (100 an hour) on the store under test - the long-term one through
 * {@link #secondNodeStore(RateLimitStore)} - with the same key. The long-term limit
 * holds, the burst limit is not halved, and {@code reset} and blocks of one policy
 * leave the other alone. {@link RateLimitStore#purgeOlderThan(String, Instant)} purges
 * the keys of its prefix only; a store that inherits the SPI default overrides
 * {@link #purgesByScopePrefix()}, and the contract then checks the documented fallback
 * to every key. A store with the safety net of the shipped stores - the warning
 * {@link RateLimitWindowSharing#LOG_CODE} when a narrower window meets a bucket a wider
 * one used - opts in with {@link #reportsWindowSharing()}.</p>
 *
 * <p>Bounded entries (SL017, since 00.87.00): the tests whose name starts with {@code sl017}
 * pass keys built from scopes of a million characters; the key bounds them
 * ({@link RateLimitKey#MAX_SCOPE_LENGTH}), and the store has to find the bucket of such a key
 * again, keep two long scopes with one beginning apart and keep a scope at the bound
 * literally - so it persists the bounded scope of the key and nothing it derives from the
 * caller's text.</p>
 *
 * <p>Restart (SL199, since 00.87.00): the SPI promises that a persisted block is not lifted by a
 * restart. {@code sl199BlockAndFullWindowSurviveARestart} restarts the store with
 * {@link #reopen(RateLimitStore)}: a full window still refuses, and a block (for a store that
 * {@link #keepsBlocks()}) still holds until its time. A durable store overrides {@code reopen},
 * a store that lives as long as its process {@link #processScoped()}; a binding that does
 * neither fails it (see {@link StoreRestart}). {@code sl199SecondNodeIsASharedBackend} is
 * aborted, not passed, while {@link #secondNodeStore(RateLimitStore)} returns the store
 * itself.</p>
 */
@DisplayName("RateLimitStore — contract")
public interface RateLimitStoreContract {

  /**
   * @return a fresh, empty {@code RateLimitStore}
   */
  RateLimitStore newStore();

  /**
   * @return {@code true} (the default) when {@link RateLimitStore#tryAdmit}
   *     of the store under test checks and records as one step; {@code false}
   *     skips the concurrency test
   */
  default boolean admitsAtomically() {
    return true;
  }

  /**
   * @return {@code true} (the default) when {@link RateLimitStore#tryAdmit} of
   *     the store under test reports the oldest event in the window;
   *     {@code false} for a store that inherits the SPI default, whose admissions
   *     report none - a policy over it answers every throttle with the whole window
   * @since 00.84.00
   */
  default boolean reportsOldestInWindow() {
    return true;
  }

  /**
   * @return {@code true} (the default) when the store under test keeps blocks
   *     ({@link RateLimitStore#block}, {@link RateLimitStore#blockedUntil});
   *     {@code false} for a store that inherits the SPI defaults - the contract
   *     then checks that both refuse with {@link UnsupportedOperationException}
   * @since 00.84.00
   */
  default boolean keepsBlocks() {
    return true;
  }

  /**
   * A fresh, empty store of the kind under test that tracks at most {@code maxKeys} keys, for
   * the capacity test. A store without a bound on its keys returns {@code Optional.empty()},
   * which skips that test.
   *
   * <p>Since 00.85.00 (SB89) the default fails the capacity test and asks the binding to
   * override this method: a bounded store that kept the former default, an empty
   * {@code Optional}, skipped the test silently.</p>
   *
   * @param maxKeys the bound; the contract asks for a small one
   * @return the store; empty for a store whose keys are not bounded
   * @since 00.84.00
   */
  default Optional<RateLimitStore> newBoundedStore(int maxKeys) {
    return StoreBound.undeclared();
  }

  /**
   * @return {@code true} (the default) when the store under test overrides
   *     {@link RateLimitStore#purgeOlderThan(String, Instant)}; {@code false} for a store that
   *     inherits the SPI default, which purges every key
   * @since 00.84.30
   */
  default boolean purgesByScopePrefix() {
    return true;
  }

  /**
   * @return {@code true} when the store under test logs {@link RateLimitWindowSharing#LOG_CODE}
   *     through {@link RateLimitWindowSharing#reportNarrowerWindow} once per bucket, as both
   *     shipped stores do; {@code false} (the default) skips those tests. The tests read the
   *     warning from {@code System.err}, where slf4j-simple writes it, so a store that opts in
   *     runs its contract test with slf4j-simple as the logging back end
   * @since 00.84.30
   */
  default boolean reportsWindowSharing() {
    return false;
  }

  Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

  /**
   * Builds a key in the default tenant.
   *
   * @param scope scope string
   * @return new key
   */
  default RateLimitKey key(String scope) {
    return new RateLimitKey(TenantId.DEFAULT, scope);
  }

  @Test
  @DisplayName("countSince on an unknown key returns 0")
  default void unknownKeyZero() {
    RateLimitStore store = newStore();
    assertEquals(0, store.countSince(key("ip:1.2.3.4"), T0));
  }

  @Test
  @DisplayName("recordEvent + countSince — counts at-or-after the cutoff")
  default void countAtOrAfter() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    store.recordEvent(k, T0);
    store.recordEvent(k, T0.plusSeconds(10));
    store.recordEvent(k, T0.plusSeconds(20));
    store.recordEvent(k, T0.plusSeconds(30));

    assertEquals(2, store.countSince(k, T0.plusSeconds(15)));
    assertEquals(2, store.countSince(k, T0.plusSeconds(20)));
    assertEquals(0, store.countSince(k, T0.plusSeconds(40)));
  }

  @Test
  @DisplayName("keys are isolated")
  default void keysAreIsolated() {
    RateLimitStore store = newStore();
    RateLimitKey a = key("ip:1.2.3.4");
    RateLimitKey b = key("ip:5.6.7.8");
    store.recordEvent(a, T0);
    store.recordEvent(a, T0.plusSeconds(10));
    store.recordEvent(b, T0);

    assertEquals(2, store.countSince(a, T0));
    assertEquals(1, store.countSince(b, T0));
  }

  @Test
  @DisplayName("SL017: an over-long scope is kept in bounded form; two long scopes with one beginning stay apart")
  default void sl017OverlongScopesStayBoundedAndApart() {
    RateLimitStore store = newStore();
    String common = "subject:" + "a".repeat(1_000_000);
    RateLimitKey first = key(common + "-1");
    RateLimitKey second = key(common + "-2");
    assertTrue(first.scope().length() <= RateLimitKey.MAX_SCOPE_LENGTH, "bounded by the key");

    store.recordEvent(first, T0);
    store.recordEvent(first, T0.plusSeconds(1));
    store.recordEvent(second, T0);

    assertEquals(2, store.countSince(first, T0));
    assertEquals(1, store.countSince(second, T0), "the bound must not let long scopes collapse");
    assertEquals(2, store.countSince(key(common + "-1"), T0),
        "the same long scope finds its bucket again");
  }

  @Test
  @DisplayName("SL017: a scope of exactly MAX_SCOPE_LENGTH is kept literally, one more character is bounded")
  default void sl017BoundIsExact() {
    RateLimitStore store = newStore();
    String atBound = "ip:" + "b".repeat(RateLimitKey.MAX_SCOPE_LENGTH - 3);
    RateLimitKey literal = key(atBound);
    RateLimitKey bounded = key(atBound + "b");
    assertEquals(atBound, literal.scope());
    assertFalse(bounded.scope().equals(atBound + "b"));

    store.recordEvent(literal, T0);
    store.recordEvent(bounded, T0);
    store.recordEvent(bounded, T0.plusSeconds(1));

    assertEquals(1, store.countSince(literal, T0));
    assertEquals(2, store.countSince(bounded, T0));
  }

  @Test
  @DisplayName("tenant is part of the key")
  default void tenantScoped() {
    RateLimitStore store = newStore();
    RateLimitKey defaultScope = new RateLimitKey(TenantId.DEFAULT, "ip:1.2.3.4");
    RateLimitKey acmeScope = new RateLimitKey(new TenantId("acme"), "ip:1.2.3.4");
    store.recordEvent(defaultScope, T0);
    store.recordEvent(acmeScope, T0);
    store.recordEvent(acmeScope, T0.plusSeconds(10));

    assertEquals(1, store.countSince(defaultScope, T0));
    assertEquals(2, store.countSince(acmeScope, T0));
  }

  @Test
  @DisplayName("reset drops every event under the key")
  default void resetClears() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    store.recordEvent(k, T0);
    store.recordEvent(k, T0.plusSeconds(10));
    store.reset(k);
    assertEquals(0, store.countSince(k, T0));
  }

  @Test
  @DisplayName("reset on unknown is a no-op")
  default void resetUnknown() {
    RateLimitStore store = newStore();
    store.reset(key("ghost"));
    assertEquals(0, store.countSince(key("ghost"), T0));
  }

  @Test
  @DisplayName("purgeOlderThan drops events strictly before the cutoff; at-cutoff survives")
  default void purgeStrictlyBefore() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    store.recordEvent(k, T0);                       // before
    store.recordEvent(k, T0.plusSeconds(10));       // at cutoff
    store.recordEvent(k, T0.plusSeconds(20));       // after

    assertEquals(1, store.purgeOlderThan(T0.plusSeconds(10)));
    assertEquals(2, store.countSince(k, T0.plusSeconds(10)));
  }

  @Test
  @DisplayName("purgeOlderThan on an empty store returns 0")
  default void purgeEmpty() {
    RateLimitStore store = newStore();
    assertEquals(0, store.purgeOlderThan(T0.plusSeconds(10)));
  }

  @Test
  @DisplayName("all methods reject null arguments")
  default void rejectNulls() {
    RateLimitStore store = newStore();
    assertThrows(NullPointerException.class, () -> store.recordEvent(null, T0));
    assertThrows(NullPointerException.class,
        () -> store.recordEvent(key("ip:1.2.3.4"), null));
    assertThrows(NullPointerException.class, () -> store.countSince(null, T0));
    assertThrows(NullPointerException.class,
        () -> store.countSince(key("ip:1.2.3.4"), null));
    assertThrows(NullPointerException.class, () -> store.reset(null));
    assertThrows(NullPointerException.class, () -> store.purgeOlderThan(null));
  }

  // ── JS-SEC-118: what a limit rests on ──────────────────────────────

  @Test
  @DisplayName("JS-SEC-118: events with the same instant are separate events")
  default void equalInstantsAreCountedSeparately() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    store.recordEvent(k, T0);
    store.recordEvent(k, T0);
    store.recordEvent(k, T0);
    assertEquals(3, store.countSince(k, T0),
        "a clock that ticks coarsely must not make events disappear");
    assertEquals(3, store.purgeOlderThan(T0.plusSeconds(1)));
  }

  @Test
  @DisplayName("JS-SEC-118: events recorded out of order are all counted")
  default void eventsOutOfOrderAreCounted() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    // two requests read the clock and reach the store in the other order
    store.recordEvent(k, T0.plusSeconds(20));
    store.recordEvent(k, T0);
    store.recordEvent(k, T0.plusSeconds(10));
    assertEquals(3, store.countSince(k, T0));
    assertEquals(2, store.countSince(k, T0.plusSeconds(10)));
    assertEquals(1, store.countSince(k, T0.plusSeconds(15)));
    assertEquals(1, store.purgeOlderThan(T0.plusSeconds(5)));
    assertEquals(2, store.countSince(k, T0));
  }

  @Test
  @DisplayName("JS-SEC-118: tryAdmit admits exactly `limit` calls with one and the same instant")
  default void tryAdmitWithIdenticalInstants() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    Instant since = T0.minusSeconds(60);
    for (int i = 1; i <= 3; i++) {
      RateLimitStore.Admission admission = store.tryAdmit(k, T0, since, 3);
      assertTrue(admission.admitted(), "call " + i + " is within the limit");
      assertEquals(i, admission.eventsInWindow());
    }
    for (int i = 0; i < 20; i++) {
      RateLimitStore.Admission refused = store.tryAdmit(k, T0, since, 3);
      assertFalse(refused.admitted(), "the limit is reached although the clock has not moved");
      assertEquals(3, refused.eventsInWindow());
    }
    assertEquals(3, store.countSince(k, since), "a refused call records nothing");
  }

  @Test
  @DisplayName("JS-SEC-118: tryAdmit counts the window only and keeps other keys apart")
  default void tryAdmitCountsTheWindowOnly() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    RateLimitKey other = key("ip:5.6.7.8");
    for (int i = 0; i < 3; i++) {
      assertTrue(store.tryAdmit(k, T0.plusSeconds(i), T0.minusSeconds(60), 3).admitted());
    }
    assertFalse(store.tryAdmit(k, T0.plusSeconds(3), T0.minusSeconds(57), 3).admitted());
    assertTrue(store.tryAdmit(other, T0.plusSeconds(3), T0.minusSeconds(57), 3).admitted(),
        "another key has its own count");

    // the window has moved on: the three events lie before it
    RateLimitStore.Admission later = store.tryAdmit(k, T0.plusSeconds(100), T0.plusSeconds(40), 3);
    assertTrue(later.admitted());
    assertEquals(1, later.eventsInWindow());
    assertEquals(1, store.countSince(k, T0.plusSeconds(40)));
  }

  @Test
  @DisplayName("JS-SEC-118: of 48 parallel callers exactly `limit` are admitted - real threads, every round")
  default void tryAdmitIsAtomicUnderConcurrency() throws Exception {
    assumeTrue(admitsAtomically(),
        "this store declares that it cannot check and record as one step");
    RateLimitStore store = newStore();
    int threads = 48;
    int limit = 10;
    int rounds = 12;
    Instant since = T0.minusSeconds(60);
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      for (int round = 0; round < rounds; round++) {
        RateLimitKey k = key("login:round-" + round);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> outcomes = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
          // even callers share one instant, odd callers differ: both shapes of real traffic
          Instant at = i % 2 == 0 ? T0 : T0.plusNanos(i);
          Callable<Boolean> caller = () -> {
            ready.countDown();
            start.await();
            return store.tryAdmit(k, at, since, limit).admitted();
          };
          outcomes.add(pool.submit(caller));
        }
        assertTrue(ready.await(10, TimeUnit.SECONDS), "callers did not start");
        start.countDown();
        int admitted = 0;
        for (Future<Boolean> outcome : outcomes) {
          if (outcome.get(30, TimeUnit.SECONDS)) {
            admitted++;
          }
        }
        assertEquals(limit, admitted,
            "round " + round + ": " + threads + " parallel callers against limit " + limit);
        assertEquals(limit, store.countSince(k, since),
            "round " + round + ": the store holds exactly the admitted events");
      }
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @DisplayName("JS-SEC-118: tryAdmit rejects null arguments")
  default void tryAdmitRejectsNulls() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    assertThrows(NullPointerException.class, () -> store.tryAdmit(null, T0, T0, 1));
    assertThrows(NullPointerException.class, () -> store.tryAdmit(k, null, T0, 1));
    assertThrows(NullPointerException.class, () -> store.tryAdmit(k, T0, null, 1));
  }

  // ── 00.84.00: the oldest event in the window ───────────────────────

  @Test
  @DisplayName("tryAdmit names the oldest event left in the window - refused and admitted")
  default void tryAdmitReportsTheOldestEventInTheWindow() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    Instant since = T0.minusSeconds(60);
    RateLimitStore.Admission first = store.tryAdmit(k, T0.plusSeconds(10), since, 3);
    store.tryAdmit(k, T0.plusSeconds(20), since, 3);
    store.tryAdmit(k, T0.plusSeconds(30), since, 3);
    RateLimitStore.Admission refused = store.tryAdmit(k, T0.plusSeconds(40), since, 3);
    assertFalse(refused.admitted());
    assertEquals(3, refused.eventsInWindow());
    // the window has moved past the first event: the second one is now the oldest
    RateLimitStore.Admission moved =
        store.tryAdmit(k, T0.plusSeconds(75), T0.plusSeconds(15), 3);
    assertTrue(moved.admitted(), "the event at T0+10 has left the window");
    RateLimitStore.Admission refusedLater =
        store.tryAdmit(k, T0.plusSeconds(76), T0.plusSeconds(16), 3);
    assertFalse(refusedLater.admitted());

    if (reportsOldestInWindow()) {
      assertEquals(Optional.of(T0.plusSeconds(10)), first.oldestInWindow(),
          "the admitted event is the only one, so it is the oldest");
      assertEquals(Optional.of(T0.plusSeconds(10)), refused.oldestInWindow());
      assertEquals(Optional.of(T0.plusSeconds(20)), moved.oldestInWindow());
      assertEquals(Optional.of(T0.plusSeconds(20)), refusedLater.oldestInWindow());
    } else {
      // a store that cannot say must not guess
      for (RateLimitStore.Admission admission : List.of(first, refused, moved, refusedLater)) {
        assertEquals(Optional.empty(), admission.oldestInWindow());
      }
    }
  }

  @Test
  @DisplayName("the oldest event in the window: two events at one instant, and other keys kept apart")
  default void oldestInWindowWithEqualInstantsAndOtherKeys() {
    assumeTrue(reportsOldestInWindow(), "this store does not report the oldest event");
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    RateLimitKey other = key("ip:5.6.7.8");
    Instant since = T0.minusSeconds(60);
    store.tryAdmit(other, T0.minusSeconds(30), since, 5);
    store.tryAdmit(k, T0.plusSeconds(5), since, 2);
    store.tryAdmit(k, T0.plusSeconds(5), since, 2);
    RateLimitStore.Admission refused = store.tryAdmit(k, T0.plusSeconds(6), since, 2);
    assertFalse(refused.admitted());
    assertEquals(Optional.of(T0.plusSeconds(5)), refused.oldestInWindow(),
        "another key's earlier event is not this key's oldest");
  }

  // ── 00.84.00: blocks ────────────────────────────────────────────────

  @Test
  @DisplayName("block records the end of the block; an unknown key has none; a store without blocks refuses")
  default void blockIsRecorded() {
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    if (!keepsBlocks()) {
      // a store that keeps no blocks must refuse them, not drop them without a word
      assertThrows(UnsupportedOperationException.class, () -> store.blockedUntil(k));
      assertThrows(UnsupportedOperationException.class,
          () -> store.block(k, T0.plusSeconds(60)));
      return;
    }
    assertEquals(Optional.empty(), store.blockedUntil(k));
    assertEquals(T0.plusSeconds(600), store.block(k, T0.plusSeconds(600)));
    assertEquals(Optional.of(T0.plusSeconds(600)), store.blockedUntil(k));
    assertEquals(Optional.empty(), store.blockedUntil(key("ip:5.6.7.8")), "keys are isolated");
    assertEquals(Optional.empty(),
        store.blockedUntil(new RateLimitKey(new TenantId("acme"), "ip:1.2.3.4")),
        "the tenant is part of the key");
  }

  @Test
  @DisplayName("a block only ever grows: a shorter block does not shorten a longer one")
  default void blockOnlyGrows() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    store.block(k, T0.plusSeconds(600));
    assertEquals(T0.plusSeconds(600), store.block(k, T0.plusSeconds(300)),
        "the later end is kept and returned");
    assertEquals(Optional.of(T0.plusSeconds(600)), store.blockedUntil(k));
    assertEquals(T0.plusSeconds(900), store.block(k, T0.plusSeconds(900)));
    assertEquals(Optional.of(T0.plusSeconds(900)), store.blockedUntil(k));
  }

  @Test
  @DisplayName("a block is no event: it is not counted and does not change an admission")
  default void blockIsNoEvent() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    store.block(k, T0.plusSeconds(600));
    assertEquals(0, store.countSince(k, T0.minusSeconds(3_600)));
    RateLimitStore.Admission admission = store.tryAdmit(k, T0, T0.minusSeconds(60), 1);
    assertTrue(admission.admitted(), "tryAdmit does not look at blocks - the policy does");
    assertEquals(1, admission.eventsInWindow());
    assertEquals(Optional.of(T0.plusSeconds(600)), store.blockedUntil(k),
        "an admission does not lift the block");
  }

  @Test
  @DisplayName("reset lifts the block together with the events")
  default void resetLiftsTheBlock() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitStore store = newStore();
    RateLimitKey k = key("ip:1.2.3.4");
    store.recordEvent(k, T0);
    store.block(k, T0.plusSeconds(600));
    store.reset(k);
    assertEquals(Optional.empty(), store.blockedUntil(k));
    assertEquals(0, store.countSince(k, T0));
  }

  @Test
  @DisplayName("purgeOlderThan drops a block that ended before the cutoff and keeps a lasting one")
  default void purgeDropsEndedBlocksOnly() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitStore store = newStore();
    RateLimitKey ended = key("ip:1.2.3.4");
    RateLimitKey atCutoff = key("ip:5.6.7.8");
    RateLimitKey lasting = key("ip:9.9.9.9");
    store.block(ended, T0.plusSeconds(10));
    store.block(atCutoff, T0.plusSeconds(20));
    store.block(lasting, T0.plusSeconds(600));
    store.recordEvent(lasting, T0); // purged, while the key's block stays

    assertEquals(1, store.purgeOlderThan(T0.plusSeconds(20)), "a block is no purged event");
    assertEquals(Optional.empty(), store.blockedUntil(ended));
    assertEquals(Optional.of(T0.plusSeconds(20)), store.blockedUntil(atCutoff),
        "strictly before, as for events");
    assertEquals(Optional.of(T0.plusSeconds(600)), store.blockedUntil(lasting),
        "a key without events keeps its block while it lasts");
    assertEquals(0, store.countSince(lasting, T0));
  }

  @Test
  @DisplayName("block of 48 parallel callers: the latest end wins, every round, whatever the order")
  default void blockIsAtomicUnderConcurrency() throws Exception {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitStore store = newStore();
    int threads = 48;
    int rounds = 12;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      for (int round = 0; round < rounds; round++) {
        RateLimitKey k = key("login:block-round-" + round);
        if (round % 2 != 0) {
          store.recordEvent(k, T0); // a key with events and a key without
        }
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Instant>> outcomes = new ArrayList<>();
        Instant latest = T0;
        for (int i = 0; i < threads; i++) {
          // ends in a shuffled order, so that the latest one is not the last to arrive
          Instant until = T0.plusSeconds(60L + (i * 7L) % threads);
          latest = until.isAfter(latest) ? until : latest;
          Callable<Instant> caller = () -> {
            ready.countDown();
            start.await();
            Instant effective = store.block(k, until);
            assertFalse(effective.isBefore(until), "a block must not come back shorter");
            Optional<Instant> seen = store.blockedUntil(k);
            assertTrue(seen.isPresent() && !seen.get().isBefore(until),
                "a reader saw the block shrink below " + until + ": " + seen);
            return effective;
          };
          outcomes.add(pool.submit(caller));
        }
        assertTrue(ready.await(10, TimeUnit.SECONDS), "callers did not start");
        start.countDown();
        for (Future<Instant> outcome : outcomes) {
          assertFalse(outcome.get(30, TimeUnit.SECONDS).isAfter(latest));
        }
        assertEquals(Optional.of(latest), store.blockedUntil(k),
            "round " + round + ": the latest of " + threads + " parallel ends is kept");
      }
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  @DisplayName("a lasting block survives capacity pressure: a flood of new keys makes room with unblocked keys, the blocked key stays refused")
  default void lastingBlockSurvivesCapacityPressure() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    int maxKeys = 4;
    RateLimitStore store = StoreBound.requireBounded(newBoundedStore(maxKeys));
    Duration blockDuration = Duration.ofHours(1);
    InMemoryRateLimitPolicy policy = node(store, Clock.fixed(T0, ZoneOffset.UTC), 1,
        Duration.ofMinutes(1), new RateLimitEscalation(1, Duration.ofHours(1), blockDuration));
    RateLimitKey victim = key("login:user:victim");
    assertInstanceOf(RateLimitDecision.Allowed.class, policy.tryAcquire(victim));
    assertInstanceOf(RateLimitDecision.Blocked.class, policy.tryAcquire(victim),
        "the first throttle blocks");

    // the blocked client stops asking for its key and mints fresh ones: four times the bound
    for (int i = 0; i < 4 * maxKeys; i++) {
      assertInstanceOf(RateLimitDecision.Allowed.class,
          policy.tryAcquire(key("login:user:junk-" + i)), "fresh key " + i);
    }

    assertEquals(Optional.of(T0.plus(blockDuration)), store.blockedUntil(policy.storeKey(victim)),
        "the block survived the flood");
    assertInstanceOf(RateLimitDecision.Blocked.class, policy.tryAcquire(victim),
        "the key is still refused");
    assertEquals(0, store.countSince(policy.storeKey(key("login:user:junk-0")),
        T0.minusSeconds(60)), "an unblocked key made room");
  }

  @Test
  @DisplayName("block and blockedUntil reject null arguments")
  default void blockRejectsNulls() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitStore store = newStore();
    assertThrows(NullPointerException.class, () -> store.blockedUntil(null));
    assertThrows(NullPointerException.class, () -> store.block(null, T0));
    assertThrows(NullPointerException.class, () -> store.block(key("ip:1.2.3.4"), null));
  }

  // ── several nodes on one store (JS-SEC-166, since 00.84.00) ────────

  /**
   * The store node B of the two-node tests (JS-SEC-166) works with: a second instance over the
   * same backing data as {@code store}, built the way a second node would build it. The default
   * returns {@code store} itself.
   *
   * @param store the store of node A, as {@link #newStore()} returned it
   * @return the store of node B
   * @since 00.84.00
   */
  default RateLimitStore secondNodeStore(RateLimitStore store) {
    return store;
  }

  /** One node of a cluster: a rate-limit policy on the shared {@code store}. */
  private static InMemoryRateLimitPolicy node(RateLimitStore store, Clock clock, int limit,
                                              Duration window) {
    return new InMemoryRateLimitPolicy(store, NoopJCustosAuditService.INSTANCE, limit, window,
        clock);
  }

  /** One node of a cluster whose policy escalates to a block. */
  private static InMemoryRateLimitPolicy node(RateLimitStore store, Clock clock, int limit,
                                              Duration window, RateLimitEscalation escalation) {
    return new InMemoryRateLimitPolicy(store, NoopJCustosAuditService.INSTANCE, limit, window,
        clock, escalation);
  }

  @Test
  @DisplayName("JS-SEC-166: two nodes with 24 threads each admit exactly `limit` requests together, every round")
  default void twoNodesAdmitTheLimitTogether() throws Exception {
    assumeTrue(admitsAtomically(),
        "this store declares that it cannot check and record as one step");
    RateLimitStore store = newStore();
    SharedTime time = new SharedTime(T0);
    int limit = 10;
    Duration window = Duration.ofMinutes(1);
    List<InMemoryRateLimitPolicy> nodes = List.of(
        node(store, time.node(Duration.ZERO), limit, window),
        node(secondNodeStore(store), time.node(Duration.ZERO), limit, window));
    int perNode = 24;
    int rounds = 8;
    List<ExecutorService> pools = List.of(Executors.newFixedThreadPool(perNode),
        Executors.newFixedThreadPool(perNode));
    try {
      for (int round = 0; round < rounds; round++) {
        RateLimitKey k = key("login:nodes-round-" + round);
        CountDownLatch ready = new CountDownLatch(2 * perNode);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> outcomes = new ArrayList<>();
        for (int i = 0; i < 2 * perNode; i++) {
          InMemoryRateLimitPolicy node = nodes.get(i % 2);
          Callable<Boolean> caller = () -> {
            ready.countDown();
            start.await();
            return node.tryAcquire(k) instanceof RateLimitDecision.Allowed;
          };
          outcomes.add(pools.get(i % 2).submit(caller));
        }
        assertTrue(ready.await(10, TimeUnit.SECONDS), "callers did not start");
        start.countDown();
        int admitted = 0;
        for (Future<Boolean> outcome : outcomes) {
          if (outcome.get(30, TimeUnit.SECONDS)) {
            admitted++;
          }
        }
        assertEquals(limit, admitted, "round " + round + ": " + (2 * perNode)
            + " parallel callers on two nodes against limit " + limit);
        assertEquals(limit, store.countSince(nodes.get(0).storeKey(k), T0.minus(window)),
            "round " + round + ": the store holds exactly the admitted events");
        for (InMemoryRateLimitPolicy node : nodes) {
          assertInstanceOf(RateLimitDecision.Throttled.class, node.tryAcquire(k),
              "round " + round + ": both nodes see the full window");
        }
      }
    } finally {
      pools.forEach(ExecutorService::shutdownNow);
    }
  }

  @Test
  @DisplayName("JS-SEC-166: the throttles of both nodes count towards one block, and the block refuses on both")
  default void aBlockOnOneNodeRefusesOnTheOther() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitStore store = newStore();
    SharedTime time = new SharedTime(T0);
    Duration window = Duration.ofMinutes(1);
    Duration blockDuration = Duration.ofMinutes(10);
    RateLimitEscalation escalation = new RateLimitEscalation(2, Duration.ofMinutes(10),
        blockDuration);
    InMemoryRateLimitPolicy nodeA = node(store, time.node(Duration.ZERO), 1, window, escalation);
    InMemoryRateLimitPolicy nodeB = node(secondNodeStore(store), time.node(Duration.ZERO), 1, window,
        escalation);
    RateLimitKey k = key("login:ip:203.0.113.7");

    assertInstanceOf(RateLimitDecision.Allowed.class, nodeA.tryAcquire(k));
    assertInstanceOf(RateLimitDecision.Throttled.class, nodeA.tryAcquire(k), "first throttle, node A");
    RateLimitDecision.Blocked blocked = assertInstanceOf(RateLimitDecision.Blocked.class,
        nodeB.tryAcquire(k), "second throttle, node B: the threshold is reached across the nodes");
    assertEquals(blockDuration, blocked.retryAfter());
    assertInstanceOf(RateLimitDecision.Blocked.class, nodeA.tryAcquire(k),
        "node A honours the block node B set");
    assertEquals(Optional.of(T0.plus(blockDuration)), store.blockedUntil(nodeA.storeKey(k)));
    assertEquals(1, store.countSince(nodeA.storeKey(k), T0.minus(window)),
        "a refused request records nothing");

    time.set(T0.plus(blockDuration));
    assertInstanceOf(RateLimitDecision.Allowed.class, nodeB.tryAcquire(k),
        "the block ends on time on every node");
  }

  @Test
  @DisplayName("JS-SEC-166: a clock skew of ±2 s between the nodes moves the end of a window by at most 2 s")
  default void clockSkewMovesTheWindowByTheSkewAtMost() {
    Duration skew = Duration.ofSeconds(2);
    Duration window = Duration.ofMinutes(1);
    int limit = 3;
    // one store for all four scenarios, each an hour after the one before and on its own key
    RateLimitStore store = newStore();
    int scenarioIndex = 0;
    for (Duration skewOfB : List.of(skew, skew.negated())) {
      for (int filling = 0; filling < 2; filling++) {
        String scenario = "node B " + skewOfB + ", the window filled on node "
            + (filling == 0 ? "A" : "B");
        Instant start = T0.plus(Duration.ofHours(scenarioIndex));
        RateLimitKey k = key("login:ip:203.0.113.8:" + scenarioIndex++);
        SharedTime time = new SharedTime(start);
        List<InMemoryRateLimitPolicy> nodes = List.of(
            node(store, time.node(Duration.ZERO), limit, window),
            node(secondNodeStore(store), time.node(skewOfB), limit, window));
        for (int i = 0; i < limit; i++) {
          assertInstanceOf(RateLimitDecision.Allowed.class, nodes.get(filling).tryAcquire(k),
              scenario);
        }

        Instant windowEnds = start.plus(window);
        time.set(windowEnds.minus(skew).minusMillis(1));
        for (int n = 0; n < 2; n++) {
          RateLimitDecision.Throttled throttled = assertInstanceOf(
              RateLimitDecision.Throttled.class, nodes.get(n).tryAcquire(k),
              scenario + ": node " + (n == 0 ? "A" : "B") + " freed a slot more than " + skew
                  + " early");
          Instant retryAt = time.now().plus(throttled.retryAfter());
          if (reportsOldestInWindow()) {
            assertFalse(retryAt.isBefore(windowEnds.minus(skew)), scenario + ": " + retryAt);
            assertFalse(retryAt.isAfter(windowEnds.plus(skew).plusNanos(1)),
                scenario + ": " + retryAt);
          } else {
            assertEquals(window, throttled.retryAfter(), scenario);
          }
        }

        time.set(windowEnds.plus(skew).plusMillis(1));
        for (int n = 0; n < 2; n++) {
          assertInstanceOf(RateLimitDecision.Allowed.class, nodes.get(n).tryAcquire(k),
              scenario + ": node " + (n == 0 ? "A" : "B") + " still counts the old events "
                  + skew + " after they left the window");
        }
      }
    }
  }

  @Test
  @DisplayName("JS-SEC-166: a clock skew of ±2 s between the nodes moves the end of a block by at most 2 s - no early release, no block for good")
  default void clockSkewMovesTheBlockByTheSkewAtMost() {
    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    Duration skew = Duration.ofSeconds(2);
    Duration window = Duration.ofMinutes(1);
    Duration blockDuration = Duration.ofMinutes(10);
    RateLimitEscalation escalation = new RateLimitEscalation(1, Duration.ofMinutes(10),
        blockDuration);
    // one store for all four scenarios, each a day after the one before and on its own key
    RateLimitStore store = newStore();
    int scenarioIndex = 0;
    for (Duration skewOfB : List.of(skew, skew.negated())) {
      for (int blocking = 0; blocking < 2; blocking++) {
        String scenario = "node B " + skewOfB + ", the block set on node "
            + (blocking == 0 ? "A" : "B");
        Instant start = T0.plus(Duration.ofDays(scenarioIndex));
        RateLimitKey k = key("login:ip:203.0.113.9:" + scenarioIndex++);
        SharedTime time = new SharedTime(start);
        List<InMemoryRateLimitPolicy> nodes = List.of(
            node(store, time.node(Duration.ZERO), 2, window, escalation),
            node(secondNodeStore(store), time.node(skewOfB), 2, window, escalation));
        assertInstanceOf(RateLimitDecision.Allowed.class, nodes.get(blocking).tryAcquire(k));
        assertInstanceOf(RateLimitDecision.Allowed.class, nodes.get(blocking).tryAcquire(k));
        assertInstanceOf(RateLimitDecision.Blocked.class, nodes.get(blocking).tryAcquire(k),
            scenario + ": the first throttle blocks");

        Instant blockEnds = start.plus(blockDuration);
        time.set(blockEnds.minus(skew).minusMillis(1));
        for (int n = 0; n < 2; n++) {
          assertInstanceOf(RateLimitDecision.Blocked.class, nodes.get(n).tryAcquire(k),
              scenario + ": node " + (n == 0 ? "A" : "B") + " lifted the block more than " + skew
                  + " early");
        }

        time.set(blockEnds.plus(skew));
        for (int n = 0; n < 2; n++) {
          assertInstanceOf(RateLimitDecision.Allowed.class, nodes.get(n).tryAcquire(k),
              scenario + ": node " + (n == 0 ? "A" : "B") + " still blocks " + skew
                  + " after the block ended");
        }
      }
    }
  }

  // ── policies with different windows on one store (SB10, since 00.84.30) ──────

  /** One request every seven seconds for an hour; admitted when both policies allow it. */
  private int sb10AdmittedInOneHour(boolean minuteFirst) {
    RateLimitStore store = newStore();
    SharedTime time = new SharedTime(T0);
    InMemoryRateLimitPolicy minute = node(store, time.node(Duration.ZERO), 20,
        Duration.ofMinutes(1));
    InMemoryRateLimitPolicy hour = node(secondNodeStore(store), time.node(Duration.ZERO), 100,
        Duration.ofHours(1));
    // a key per order: a persistent store may hand both runs of one test the same data
    RateLimitKey k = new RateLimitKey(new TenantId("acme"),
        "ip:203.0.113." + (minuteFirst ? "7" : "17"));
    int admitted = 0;
    for (Instant at = T0; at.isBefore(T0.plus(Duration.ofHours(1))); at = at.plusSeconds(7)) {
      time.set(at);
      RateLimitDecision first = (minuteFirst ? minute : hour).tryAcquire(k);
      RateLimitDecision second = (minuteFirst ? hour : minute).tryAcquire(k);
      if (first instanceof RateLimitDecision.Allowed
          && second instanceof RateLimitDecision.Allowed) {
        admitted++;
      }
    }
    return admitted;
  }

  @Test
  @DisplayName("SB10: 20/min and 100/h on one store and one key - one request every 7 s for an hour admits 100, whatever the order")
  default void sb10LongTermLimitHoldsBesideABurstLimit() {
    assertEquals(100, sb10AdmittedInOneHour(true), "burst limit asked first");
    assertEquals(100, sb10AdmittedInOneHour(false), "long-term limit asked first");
  }

  @Test
  @DisplayName("SB10: a burst of 30 at one instant through both policies - the minute policy admits 20, not 10")
  default void sb10BurstLimitIsNotHalved() {
    RateLimitStore store = newStore();
    Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
    InMemoryRateLimitPolicy minute = node(store, clock, 20, Duration.ofMinutes(1));
    InMemoryRateLimitPolicy hour = node(secondNodeStore(store), clock, 100, Duration.ofHours(1));
    RateLimitKey k = key("ip:203.0.113.7");
    int admittedByMinute = 0;
    for (int i = 0; i < 30; i++) {
      if (minute.tryAcquire(k) instanceof RateLimitDecision.Allowed) {
        admittedByMinute++;
      }
      hour.tryAcquire(k);
    }
    assertEquals(20, admittedByMinute);
  }

  @Test
  @DisplayName("SB10: reset of one policy leaves the count of the other; a block of one does not refuse the other")
  default void sb10ResetAndBlockActOnTheirOwnPolicy() {
    RateLimitStore store = newStore();
    Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
    RateLimitKey k = key("ip:203.0.113.7");
    InMemoryRateLimitPolicy minute = node(store, clock, 20, Duration.ofMinutes(1));
    InMemoryRateLimitPolicy hour = node(secondNodeStore(store), clock, 100, Duration.ofHours(1));
    for (int i = 0; i < 5; i++) {
      minute.tryAcquire(k);
      hour.tryAcquire(k);
    }
    minute.reset(k);
    assertEquals(1, minute.tryAcquire(k).eventsInWindow(), "the minute policy starts afresh");
    assertEquals(6, hour.tryAcquire(k).eventsInWindow(), "the hour policy kept its count");

    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitKey blocked = key("ip:203.0.113.8");
    InMemoryRateLimitPolicy strict = node(store, clock, 1, Duration.ofMinutes(1),
        new RateLimitEscalation(1, Duration.ofMinutes(5), Duration.ofMinutes(10)));
    InMemoryRateLimitPolicy lenient = node(secondNodeStore(store), clock, 100,
        Duration.ofHours(1), new RateLimitEscalation(3, Duration.ofHours(1), Duration.ofHours(1)));
    assertInstanceOf(RateLimitDecision.Allowed.class, strict.tryAcquire(blocked));
    assertInstanceOf(RateLimitDecision.Blocked.class, strict.tryAcquire(blocked));
    assertInstanceOf(RateLimitDecision.Allowed.class, lenient.tryAcquire(blocked),
        "the block of the strict policy does not refuse the lenient one");
    lenient.reset(blocked);
    assertInstanceOf(RateLimitDecision.Blocked.class, strict.tryAcquire(blocked),
        "a reset of the lenient policy does not lift the block of the strict one");
  }

  @Test
  @DisplayName("SB10: purgeOlderThan with a scope prefix purges the keys of that prefix only, in every tenant")
  default void sb10PurgeByScopePrefix() {
    RateLimitStore store = newStore();
    RateLimitKey mine = key("#p:1|ip:1.2.3.4");
    RateLimitKey mineAcme = new RateLimitKey(new TenantId("acme"), "#p:1|ip:1.2.3.4");
    RateLimitKey other = key("#p:2|ip:1.2.3.4");
    for (RateLimitKey k : List.of(mine, mineAcme, other)) {
      store.recordEvent(k, T0);
      store.recordEvent(k, T0.plusSeconds(20));
    }

    int purged = store.purgeOlderThan("#p:1|", T0.plusSeconds(10));

    assertEquals(1, store.countSince(mine, T0));
    assertEquals(1, store.countSince(mineAcme, T0));
    if (purgesByScopePrefix()) {
      assertEquals(2, purged);
      assertEquals(2, store.countSince(other, T0), "a key outside the prefix keeps its events");
    } else {
      assertEquals(3, purged, "the SPI default purges every key");
      assertEquals(1, store.countSince(other, T0));
    }
    assertThrows(NullPointerException.class, () -> store.purgeOlderThan(null, T0));
    assertThrows(NullPointerException.class, () -> store.purgeOlderThan("#p:", null));
  }

  // ── the safety net for a bucket shared by windows (SB10, since 00.84.30) ──────

  /** An admission of {@code k} at {@code at} with the given window and a limit never reached. */
  private static void sb10Admit(RateLimitStore store, RateLimitKey k, Instant at,
                                Duration window) {
    store.tryAdmit(k, at, at.minus(window), 1_000);
  }

  /**
   * Runs {@code action} with {@code System.err} captured; slf4j-simple writes there.
   *
   * @return the lines of {@link RateLimitWindowSharing#LOG_CODE} that name the fingerprint of
   *     {@code k}
   */
  private static List<String> sb10Warnings(RateLimitKey k, Runnable action) {
    String fingerprint = RateLimitWindowSharing.scopeFingerprint(k);
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8).lines()
        .filter(line -> line.contains(RateLimitWindowSharing.LOG_CODE))
        .filter(line -> line.contains(fingerprint))
        .toList();
  }

  @Test
  @DisplayName("SB10: a narrower window after a wider one logs ratelimit/bucket-shared-by-windows once per bucket - tenant and fingerprint, never the scope")
  default void sb10NarrowerWindowIsReportedOncePerBucket() {
    assumeTrue(reportsWindowSharing(), "this store has no warning for a shared bucket");
    RateLimitStore store = newStore();
    RateLimitStore secondNode = secondNodeStore(store);
    RateLimitKey alice = new RateLimitKey(new TenantId("acme"),
        "login:user:sb10-alice@example.org");
    RateLimitKey bob = new RateLimitKey(new TenantId("acme"), "login:user:sb10-bob@example.org");

    List<String> forAlice = sb10Warnings(alice, () -> {
      sb10Admit(store, alice, T0, Duration.ofHours(1));
      sb10Admit(secondNode, alice, T0.plusSeconds(1), Duration.ofMinutes(1));
      sb10Admit(secondNode, alice, T0.plusSeconds(2), Duration.ofMinutes(1));
      sb10Admit(store, alice, T0.plusSeconds(3), Duration.ofSeconds(30));
    });
    List<String> forBob = sb10Warnings(bob, () -> {
      sb10Admit(store, bob, T0, Duration.ofHours(1));
      sb10Admit(store, bob, T0.plusSeconds(1), Duration.ofMinutes(1));
    });

    assertEquals(1, forAlice.size(), "three narrower admissions, one warning: " + forAlice);
    String line = forAlice.get(0);
    assertTrue(line.contains("WARN"), line);
    assertTrue(line.contains(RateLimitWindowSharing.LOG_CODE + ": tenant acme, scope fingerprint "
        + RateLimitWindowSharing.scopeFingerprint(alice)), line);
    assertFalse(line.contains("alice"), "the scope carries a user name: " + line);
    assertEquals(1, forBob.size(), "every bucket is reported once of its own: " + forBob);
  }

  @Test
  @DisplayName("SB10: no warning for one window, for a wider window, for a bucket recordEvent or block created first")
  default void sb10NoWarningWithoutANarrowerWindow() {
    assumeTrue(reportsWindowSharing(), "this store has no warning for a shared bucket");
    RateLimitStore store = newStore();
    Duration minute = Duration.ofMinutes(1);

    RateLimitKey same = key("ip:198.51.100.1");
    assertEquals(List.of(), sb10Warnings(same, () -> {
      for (int i = 0; i < 5; i++) {
        sb10Admit(store, same, T0.plusSeconds(10L * i), minute);
      }
      for (int i = 0; i < 3; i++) {
        store.tryAdmit(same, T0.plusSeconds(50), T0.plusSeconds(50).minus(minute), 1); // refused
      }
    }), "one window throughout");

    RateLimitKey widened = key("ip:198.51.100.2");
    assertEquals(List.of(), sb10Warnings(widened, () -> {
      sb10Admit(store, widened, T0, minute);
      sb10Admit(store, widened, T0.plusSeconds(1), Duration.ofHours(1));
    }), "a wider window after a narrower one prunes nothing the narrower one counts");
    assertEquals(1, sb10Warnings(widened,
            () -> sb10Admit(store, widened, T0.plusSeconds(2), minute)).size(),
        "the widest window counts: the narrower one after it is reported");

    RateLimitKey recorded = key("ip:198.51.100.3");
    assertEquals(List.of(), sb10Warnings(recorded, () -> {
      store.recordEvent(recorded, T0);
      sb10Admit(store, recorded, T0.plusSeconds(1), minute);
      sb10Admit(store, recorded, T0.plusSeconds(2), minute);
    }), "recordEvent applies no window");

    assumeTrue(keepsBlocks(), "this store keeps no blocks");
    RateLimitKey blocked = key("ip:198.51.100.4");
    assertEquals(List.of(), sb10Warnings(blocked, () -> {
      store.block(blocked, T0.plus(Duration.ofHours(1)));
      sb10Admit(store, blocked, T0.plusSeconds(1), minute);
      sb10Admit(store, blocked, T0.plusSeconds(2), minute);
    }), "a block applies no window");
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
  default RateLimitStore reopen(RateLimitStore store) {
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
  @DisplayName("SL199: a full window and a block survive a restart")
  default void sl199BlockAndFullWindowSurviveARestart() {
    RateLimitStore store = newStore();
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    Duration window = Duration.ofMinutes(10);
    int limit = 3;
    RateLimitKey full = key("ip:198.51.100.1");
    RateLimitKey blocked = key("ip:198.51.100.2");
    for (int i = 0; i < limit; i++) {
      Instant at = t0.plusSeconds(i);
      assertTrue(store.tryAdmit(full, at, at.minus(window), limit).admitted(), "event " + (i + 1));
    }
    Instant until = t0.plus(Duration.ofHours(1));
    if (keepsBlocks()) {
      store.block(blocked, until);
    }

    RateLimitStore restarted = StoreRestart.requireRestarted(store, reopen(store), processScoped());

    Instant now = t0.plusSeconds(60);
    assertEquals(limit, restarted.countSince(full, now.minus(window)),
        "the events of the window were lost in the restart");
    assertFalse(restarted.tryAdmit(full, now, now.minus(window), limit).admitted(),
        "a full window admits again after a restart");
    if (keepsBlocks()) {
      assertEquals(Optional.of(until), restarted.blockedUntil(blocked),
          "the block was lost in the restart");
    }
  }

  @Test
  @DisplayName("SL199: node B of the two-node tests is a second client of a shared backend")
  default void sl199SecondNodeIsASharedBackend() {
    RateLimitStore store = newStore();
    RateLimitStore second = secondNodeStore(store);
    if (second == store) {
      Assumptions.abort(StoreRestart.NOT_SHARED_BACKEND);
    }
    Instant t0 = Instant.parse("2026-01-01T00:00:00Z");
    RateLimitKey shared = key("ip:198.51.100.3");
    store.recordEvent(shared, t0);
    assertEquals(1, second.countSince(shared, t0.minusSeconds(1)),
        "node B does not see the event node A recorded");
  }
}
