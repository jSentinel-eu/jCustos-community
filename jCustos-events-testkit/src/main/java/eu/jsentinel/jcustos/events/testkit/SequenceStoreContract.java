package eu.jsentinel.jcustos.events.testkit;

/*-
 * #%L
 * jCustos Events — Contract testkit
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.sequence.JCustosEventSequenceStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reusable contract for {@link JCustosEventSequenceStore} implementations.
 *
 * <p><strong>Mandatory for every implementation.</strong> A store must pass this
 * contract before it is used with {@code PublishPipeline} or
 * {@code ConsumePipeline}: implement this interface in a test class and return a
 * fresh, empty store from {@link #newSequenceStore()}, for example
 *
 * <pre>{@code
 * class MySequenceStoreContractTest implements SequenceStoreContract {
 *   public JCustosEventSequenceStore newSequenceStore() { return new MySequenceStore(); }
 * }
 * }</pre>
 *
 * <p>Since 00.87.00 the atomic operations {@code reserveNext},
 * {@code compareAndAdvance} and {@code releaseReservation} are abstract (ER60), so
 * a store can no longer inherit a non-atomic read-then-write. Whether the store's
 * own implementation is really atomic only this contract shows: it reserves and
 * advances under contention and fails on a lost update.</p>
 *
 * <p>Since 00.87.00 the contract also holds {@code compareAndAdvance} to its
 * monotone rule (SC104): a value below the expected last one is refused with an
 * {@link IllegalArgumentException}, and the undo of a commit goes through
 * {@code compareAndSetBack} instead.</p>
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
@DisplayName("JCustosEventSequenceStore — contract")
public interface SequenceStoreContract {

  JCustosEventSequenceStore newSequenceStore();

  /**
   * Whether the store under test overrides
   * {@link JCustosEventSequenceStore#compareAndClear} (SC028). The shipped
   * stores do; a store that keeps the {@code default} overrides this with
   * {@code false}, and the contract then checks that {@code compareAndClear}
   * changes nothing.
   *
   * @return {@code true} when {@code compareAndClear} empties a scope
   * @since 00.87.00
   */
  default boolean supportsCompareAndClear() {
    return true;
  }

  /**
   * Whether the store under test overrides
   * {@link JCustosEventSequenceStore#compareAndSetBack} (SC104, SC028). The
   * shipped stores do; a store that keeps the {@code default} overrides this
   * with {@code false}, and the contract then checks that
   * {@code compareAndSetBack} changes nothing.
   *
   * @return {@code true} when {@code compareAndSetBack} sets a scope back
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default boolean supportsCompareAndSetBack() {
    return true;
  }

  EventProducerId PRODUCER_A = EventProducerId.of("producer-a");
  EventProducerId PRODUCER_B = EventProducerId.of("producer-b");

  @Test
  @DisplayName("a fresh scope has no last sequence")
  default void freshScopeEmpty() {
    assertTrue(newSequenceStore().lastSequence(TenantId.DEFAULT, PRODUCER_A).isEmpty());
  }

  @Test
  @DisplayName("updateSequence then lastSequence round-trips")
  default void updateThenRead() {
    JCustosEventSequenceStore store = newSequenceStore();
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(42));
    assertEquals(42, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
  }

  @Test
  @DisplayName("sequences are isolated per tenant + producer")
  default void scopedPerTenantAndProducer() {
    JCustosEventSequenceStore store = newSequenceStore();
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(10));
    store.updateSequence(TenantId.DEFAULT, PRODUCER_B, EventSequence.of(20));
    store.updateSequence(TenantId.of("other"), PRODUCER_A, EventSequence.of(30));
    assertEquals(10, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
    assertEquals(20, store.lastSequence(TenantId.DEFAULT, PRODUCER_B).orElseThrow().value());
    assertEquals(30, store.lastSequence(TenantId.of("other"), PRODUCER_A).orElseThrow().value());
  }

  @Test
  @DisplayName("reserveNext starts at FIRST and advances monotonically")
  default void reserveNextAdvances() {
    JCustosEventSequenceStore store = newSequenceStore();
    assertEquals(EventSequence.FIRST, store.reserveNext(TenantId.DEFAULT, PRODUCER_A));
    assertEquals(2, store.reserveNext(TenantId.DEFAULT, PRODUCER_A).value());
    assertEquals(2, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
    // a different scope is independent
    assertEquals(EventSequence.FIRST, store.reserveNext(TenantId.DEFAULT, PRODUCER_B));
  }

  @Test
  @DisplayName("reserveNext is atomic — N concurrent reservations yield N distinct, gap-free sequences (R011)")
  default void reserveNextIsAtomicUnderContention() throws InterruptedException {
    JCustosEventSequenceStore store = newSequenceStore();
    int threads = 64;
    ConcurrentHashMap.KeySetView<Long, Boolean> seen = ConcurrentHashMap.newKeySet();
    AtomicInteger duplicates = new AtomicInteger();
    CountDownLatch start = new CountDownLatch(1);
    Thread[] pool = new Thread[threads];
    for (int i = 0; i < threads; i++) {
      pool[i] = new Thread(() -> {
        try {
          start.await();
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          return;
        }
        EventSequence reserved = store.reserveNext(TenantId.DEFAULT, PRODUCER_A);
        if (!seen.add(reserved.value())) {
          duplicates.incrementAndGet();
        }
      });
    }
    for (Thread t : pool) {
      t.start();
    }
    start.countDown();
    for (Thread t : pool) {
      t.join();
    }
    assertEquals(0, duplicates.get(), "no two reservations may share a sequence");
    assertEquals(threads, seen.size(), "every reservation is distinct");
    assertEquals(threads, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value(),
        "the last reserved sequence equals the reservation count (gap-free)");
    long sum = seen.stream().mapToLong(Long::longValue).sum();
    assertEquals((long) threads * (threads + 1) / 2, sum,
        "the reserved sequences are exactly 1..N with no gaps");
  }

  // ── R016 (V00.76.10): consume-side compareAndAdvance ───────────

  @Test
  @DisplayName("compareAndAdvance from a fresh scope succeeds once, then the stale 'empty' expectation fails")
  default void compareAndAdvanceFromFresh() {
    JCustosEventSequenceStore store = newSequenceStore();
    assertTrue(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.empty(), EventSequence.FIRST), "fresh-scope advance must apply");
    assertEquals(EventSequence.FIRST,
        store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow());
    // the scope is no longer fresh — a second 'empty' expectation must fail
    assertFalse(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.empty(), EventSequence.of(99)), "stale 'empty' expectation must not apply");
    assertEquals(EventSequence.FIRST,
        store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow());
  }

  @Test
  @DisplayName("compareAndAdvance applies when the expected last matches, and is rejected when it is stale")
  default void compareAndAdvanceMatchesOrRejects() {
    JCustosEventSequenceStore store = newSequenceStore();
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(5));
    // matching expectation advances
    assertTrue(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.of(EventSequence.of(5)), EventSequence.of(6)));
    assertEquals(6, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
    // stale expectation (still expecting 5) is rejected, last unchanged
    assertFalse(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.of(EventSequence.of(5)), EventSequence.of(7)));
    assertEquals(6, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
  }

  @Test
  @DisplayName("compareAndAdvance is atomic — N envelopes claiming the same next sequence: exactly one wins (R016)")
  default void compareAndAdvanceAtomicUnderContention() throws InterruptedException {
    JCustosEventSequenceStore store = newSequenceStore();
    int threads = 64;
    AtomicInteger winners = new AtomicInteger();
    CountDownLatch start = new CountDownLatch(1);
    Thread[] pool = new Thread[threads];
    for (int i = 0; i < threads; i++) {
      pool[i] = new Thread(() -> {
        try {
          start.await();
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          return;
        }
        // every thread observed an empty scope and validated sequence FIRST —
        // the consume-side race the bus faces when distinct envelopes claim the
        // same next sequence concurrently.
        if (store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
            Optional.empty(), EventSequence.FIRST)) {
          winners.incrementAndGet();
        }
      });
    }
    for (Thread t : pool) {
      t.start();
    }
    start.countDown();
    for (Thread t : pool) {
      t.join();
    }
    assertEquals(1, winners.get(),
        "exactly one of N envelopes claiming the same next sequence may be accepted");
    assertEquals(EventSequence.FIRST,
        store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow());
  }

  @Test
  @DisplayName("JS-SEC-108: releaseReservation hands back the last reservation, so the next reuses it")
  default void releaseReservationHandsTheSequenceBack() {
    JCustosEventSequenceStore store = newSequenceStore();
    store.reserveNext(TenantId.DEFAULT, PRODUCER_A);
    EventSequence second = store.reserveNext(TenantId.DEFAULT, PRODUCER_A);

    assertTrue(store.releaseReservation(TenantId.DEFAULT, PRODUCER_A, second));

    assertEquals(second, store.reserveNext(TenantId.DEFAULT, PRODUCER_A),
        "the released sequence is the next one reserved — no hole");
  }

  @Test
  @DisplayName("JS-SEC-108: releasing the very first reservation leaves a scope that starts at FIRST")
  default void releaseOfFirstReservationRestartsAtFirst() {
    JCustosEventSequenceStore store = newSequenceStore();
    EventSequence first = store.reserveNext(TenantId.DEFAULT, PRODUCER_A);

    assertTrue(store.releaseReservation(TenantId.DEFAULT, PRODUCER_A, first));

    assertEquals(EventSequence.FIRST, store.reserveNext(TenantId.DEFAULT, PRODUCER_A));
  }

  @Test
  @DisplayName("JS-SEC-108: releaseReservation leaves a scope alone once a later sequence was reserved")
  default void releaseReservationRefusesAnOvertakenSequence() {
    JCustosEventSequenceStore store = newSequenceStore();
    EventSequence first = store.reserveNext(TenantId.DEFAULT, PRODUCER_A);
    EventSequence second = store.reserveNext(TenantId.DEFAULT, PRODUCER_A);

    assertFalse(store.releaseReservation(TenantId.DEFAULT, PRODUCER_A, first),
        "a later reservation may already be on its way — the hole stays");
    assertFalse(store.releaseReservation(TenantId.DEFAULT, PRODUCER_B, first),
        "nothing to release in a scope that never reserved");

    assertEquals(second, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow());
    assertTrue(store.lastSequence(TenantId.DEFAULT, PRODUCER_B).isEmpty());
  }

  @Test
  @DisplayName("JS-SEC-105: resetSequence makes FIRST the next expected sequence of that scope only")
  default void resetSequenceRestartsOneScope() {
    JCustosEventSequenceStore store = newSequenceStore();
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(Long.MAX_VALUE));
    store.updateSequence(TenantId.DEFAULT, PRODUCER_B, EventSequence.of(7));

    store.resetSequence(TenantId.DEFAULT, PRODUCER_A);

    assertEquals(EventSequence.FIRST, store.reserveNext(TenantId.DEFAULT, PRODUCER_A),
        "after the reset the scope starts over");
    assertEquals(7, store.lastSequence(TenantId.DEFAULT, PRODUCER_B).orElseThrow().value(),
        "other scopes are untouched");
  }

  // ── SC028: the undo of a consume commit ───────────────────────

  @Test
  @DisplayName("SC028: compareAndClear returns a scope to its fresh state while it holds the expected value")
  default void compareAndClearEmptiesTheScope() {
    JCustosEventSequenceStore store = newSequenceStore();
    assertTrue(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.empty(), EventSequence.of(50)));
    store.updateSequence(TenantId.DEFAULT, PRODUCER_B, EventSequence.of(7));
    if (!supportsCompareAndClear()) {
      assertFalse(store.compareAndClear(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(50)),
          "a store without compareAndClear must answer false");
      assertEquals(50, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value(),
          "and change nothing");
      return;
    }

    assertTrue(store.compareAndClear(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(50)));

    assertTrue(store.lastSequence(TenantId.DEFAULT, PRODUCER_A).isEmpty(),
        "fresh, not 0: a validator treats a stored 0 differently from no value");
    assertTrue(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.empty(), EventSequence.of(50)), "the fresh-scope commit can be repeated");
    assertEquals(7, store.lastSequence(TenantId.DEFAULT, PRODUCER_B).orElseThrow().value(),
        "other scopes are untouched");
  }

  @Test
  @DisplayName("SC028: compareAndClear changes nothing once the scope moved on, or when it is fresh")
  default void compareAndClearRefusesAStaleExpectation() {
    JCustosEventSequenceStore store = newSequenceStore();
    assertFalse(store.compareAndClear(TenantId.DEFAULT, PRODUCER_A, EventSequence.FIRST),
        "nothing to clear in a fresh scope");
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(3));

    assertFalse(store.compareAndClear(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(2)));

    assertEquals(3, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
  }

  // ── SC104: compareAndAdvance never lowers ─────────────────────

  @Test
  @DisplayName("SC104: compareAndAdvance refuses a lower value, commits the same value, still loses to a stale expectation")
  default void compareAndAdvanceNeverLowers() {
    JCustosEventSequenceStore store = newSequenceStore();
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(5));

    assertThrows(IllegalArgumentException.class, () -> store.compareAndAdvance(
        TenantId.DEFAULT, PRODUCER_A, Optional.of(EventSequence.of(5)), EventSequence.of(3)),
        "a lower value is a programming error of the caller");
    assertEquals(5, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value(),
        "and the refusal leaves the high-water mark where it is");
    assertThrows(IllegalArgumentException.class, () -> store.compareAndAdvance(
        TenantId.DEFAULT, PRODUCER_A, Optional.of(EventSequence.of(9)), EventSequence.of(3)),
        "refused before the compare, whatever the scope holds");
    assertEquals(5, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());

    assertTrue(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.of(EventSequence.of(5)), EventSequence.of(5)),
        "the same value is a compare-and-set without a change");
    assertEquals(5, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
    assertFalse(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.of(EventSequence.of(4)), EventSequence.of(5)),
        "a stale expectation still fails");
    assertEquals(5, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
  }

  @Test
  @DisplayName("SC104/SC028: compareAndSetBack undoes a commit on an established scope")
  default void compareAndSetBackUndoesACommit() {
    JCustosEventSequenceStore store = newSequenceStore();
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(5));
    assertTrue(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
        Optional.of(EventSequence.of(5)), EventSequence.of(8)));
    if (!supportsCompareAndSetBack()) {
      assertFalse(store.compareAndSetBack(TenantId.DEFAULT, PRODUCER_A,
          EventSequence.of(8), EventSequence.of(5)),
          "a store without compareAndSetBack must answer false");
      assertEquals(8, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value(),
          "and change nothing");
      return;
    }

    assertTrue(store.compareAndSetBack(TenantId.DEFAULT, PRODUCER_A,
        EventSequence.of(8), EventSequence.of(5)));

    assertEquals(5, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
  }

  @Test
  @DisplayName("SC104/SC028: compareAndSetBack changes nothing once the scope moved on, in a fresh scope, or upwards")
  default void compareAndSetBackRefusesAStaleExpectation() {
    if (!supportsCompareAndSetBack()) {
      return;
    }
    JCustosEventSequenceStore store = newSequenceStore();
    assertFalse(store.compareAndSetBack(TenantId.DEFAULT, PRODUCER_A,
        EventSequence.of(2), EventSequence.FIRST), "nothing to set back in a fresh scope");
    assertTrue(store.lastSequence(TenantId.DEFAULT, PRODUCER_A).isEmpty());
    store.updateSequence(TenantId.DEFAULT, PRODUCER_A, EventSequence.of(9));

    assertFalse(store.compareAndSetBack(TenantId.DEFAULT, PRODUCER_A,
        EventSequence.of(8), EventSequence.of(5)));
    assertThrows(IllegalArgumentException.class, () -> store.compareAndSetBack(
        TenantId.DEFAULT, PRODUCER_A, EventSequence.of(9), EventSequence.of(12)),
        "setting back never raises");

    assertEquals(9, store.lastSequence(TenantId.DEFAULT, PRODUCER_A).orElseThrow().value());
  }

  @Test
  @DisplayName("SC028: compareAndClear is atomic — of N concurrent clears and advances, the state stays consistent")
  default void compareAndClearIsAtomicUnderContention() throws InterruptedException {
    if (!supportsCompareAndClear()) {
      return;
    }
    JCustosEventSequenceStore store = newSequenceStore();
    int rounds = 200;
    for (int round = 0; round < rounds; round++) {
      store.resetSequence(TenantId.DEFAULT, PRODUCER_A);
      assertTrue(store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
          Optional.empty(), EventSequence.FIRST));
      AtomicInteger cleared = new AtomicInteger();
      AtomicInteger advanced = new AtomicInteger();
      CountDownLatch start = new CountDownLatch(1);
      Thread clear = new Thread(() -> {
        awaitQuietly(start);
        if (store.compareAndClear(TenantId.DEFAULT, PRODUCER_A, EventSequence.FIRST)) {
          cleared.incrementAndGet();
        }
      });
      Thread advance = new Thread(() -> {
        awaitQuietly(start);
        if (store.compareAndAdvance(TenantId.DEFAULT, PRODUCER_A,
            Optional.of(EventSequence.FIRST), EventSequence.of(2))) {
          advanced.incrementAndGet();
        }
      });
      clear.start();
      advance.start();
      start.countDown();
      clear.join();
      advance.join();
      Optional<EventSequence> last = store.lastSequence(TenantId.DEFAULT, PRODUCER_A);
      assertEquals(1, cleared.get() + advanced.get(), "exactly one of the two may win");
      assertEquals(cleared.get() == 1 ? Optional.empty() : Optional.of(EventSequence.of(2)), last,
          "the state is the one the winner wrote");
    }
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
