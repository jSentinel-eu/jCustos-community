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
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetter;
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetterStore;
import eu.jsentinel.jcustos.events.store.RejectionReason;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reusable contract for {@link JCustosEventDeadLetterStore} implementations.
 *
 * <p>A binding has to say whether its store is bounded (SL157, CWE-770, since
 * 00.87.00). The SPI requires a bound on the number and, since 00.87.00, on
 * the volume of open records, because a sender needs no key to have an
 * envelope dead-lettered. Until 00.86.x the capacity hook returned
 * {@code null} by default and the capacity test was skipped, so an unbounded
 * third-party store that knew nothing of the hook came out green. The hook is
 * now {@link #newBoundedStore(int, long)}, and its default fails the bound
 * tests with a message that names it; a binding whose store has no bound
 * declares that with {@code Optional.empty()}, and the bound tests are then
 * skipped with a named reason. The former hook {@code newDeadLetterStore(int)}
 * is gone, so a binding that still declares it fails to compile with
 * {@code @Override} — or fails the bound tests without it — instead of
 * keeping a test that no longer runs.</p>
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
@DisplayName("JCustosEventDeadLetterStore — contract")
public interface DeadLetterStoreContract {

  /**
   * Threads that {@link #storeOrMergeIsAtomicUnderContention()} lets submit
   * the same rejection at once.
   *
   * @since 00.87.00
   */
  int CONTENTION_THREADS = 8;

  JCustosEventDeadLetterStore newDeadLetterStore();

  /**
   * Creates a store of the kind under test that retains at most
   * {@code maxOpenRecords} open records of together at most
   * {@code maxRetainedBytes}, counted with
   * {@link JCustosEventDeadLetter#retainedBytes()} — the hook of
   * {@link #capacityBoundsOpenRecords()} and
   * {@link #byteBudgetBoundsRetainedVolume()} (JS-SEC-109, SL158).
   *
   * <p>The default fails both tests with a message that names this hook
   * (SL157): every binding has to answer. Return
   * {@code Optional.empty()} to declare a store without a bound; the tests
   * are then skipped with that reason, and the store does not meet the SPI.
   * The capacity test asks for a byte budget of {@link Long#MAX_VALUE}, the
   * byte-budget test for a count far above what it stores.</p>
   *
   * @param maxOpenRecords the maximum number of open records
   * @param maxRetainedBytes the maximum volume of open records
   * @return a store bounded to both, or {@code Optional.empty()} for a store
   *     without a bound
   * @since 00.87.00
   */
  default Optional<JCustosEventDeadLetterStore> newBoundedStore(int maxOpenRecords,
      long maxRetainedBytes) {
    return DeadLetterStoreBound.undeclared();
  }

  @Test
  @DisplayName("stored dead letters appear in findOpen, oldest first")
  default void storeAndFindOpen() {
    JCustosEventDeadLetterStore store = newDeadLetterStore();
    store.store(JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("a"), RejectionReason.INVALID_SIGNATURE, TestkitEnvelopes.AT));
    store.store(JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("b"), RejectionReason.REPLAY_DETECTED, TestkitEnvelopes.AT));
    List<JCustosEventDeadLetter> open = store.findOpen(10);
    assertEquals(2, open.size());
    assertEquals(RejectionReason.INVALID_SIGNATURE, open.get(0).reason());
    assertEquals(RejectionReason.REPLAY_DETECTED, open.get(1).reason());
  }

  @Test
  @DisplayName("markResolved removes a record from findOpen")
  default void markResolved() {
    JCustosEventDeadLetterStore store = newDeadLetterStore();
    JCustosEventDeadLetter dl = JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("a"), RejectionReason.SEQUENCE_VIOLATION, TestkitEnvelopes.AT);
    store.store(dl);
    store.markResolved(dl.id());
    assertTrue(store.findOpen(10).isEmpty());
  }

  @Test
  @DisplayName("findOpen honours the limit")
  default void limit() {
    JCustosEventDeadLetterStore store = newDeadLetterStore();
    for (int i = 0; i < 5; i++) {
      store.store(JCustosEventDeadLetter.of(
          TestkitEnvelopes.envelope("e" + i), RejectionReason.EXPIRED, TestkitEnvelopes.AT));
    }
    assertEquals(3, store.findOpen(3).size());
  }

  @Test
  @DisplayName("JS-SEC-109: storeOrMerge folds an identical open rejection into one record")
  default void storeOrMergeFoldsIdenticalRejection() {
    JCustosEventDeadLetterStore store = newDeadLetterStore();
    JCustosEventDeadLetter first = JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("replayed"), RejectionReason.EXPIRED, TestkitEnvelopes.AT);

    assertEquals(first.id(), store.storeOrMerge(first).id(),
        "the first record is stored and returned as itself");
    for (int i = 1; i <= 25; i++) {
      JCustosEventDeadLetter repeat = JCustosEventDeadLetter.of(
          TestkitEnvelopes.envelope("replayed"), RejectionReason.EXPIRED,
          TestkitEnvelopes.AT.plusSeconds(i));
      assertEquals(first.id(), store.storeOrMerge(repeat).id(),
          "a repeat returns the open record it duplicates");
    }

    List<JCustosEventDeadLetter> open = store.findOpen(100);
    assertEquals(1, open.size(), "one replayed envelope retains one record");
    assertEquals(first.id(), open.get(0).id());
  }

  @Test
  @DisplayName("JS-SEC-109: storeOrMerge keeps a different reason or different content apart")
  default void storeOrMergeKeepsDifferentRejectionsApart() {
    JCustosEventDeadLetterStore store = newDeadLetterStore();
    store.storeOrMerge(JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("same-id"), RejectionReason.EXPIRED, TestkitEnvelopes.AT));
    store.storeOrMerge(JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("same-id"), RejectionReason.SEQUENCE_VIOLATION,
        TestkitEnvelopes.AT));
    // Same envelope id, other content: a forged envelope must not be able to
    // hide behind — or displace — the record of a genuine one.
    store.storeOrMerge(JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("same-id", new byte[]{'f', 'o', 'r', 'g', 'e', 'd'}),
        RejectionReason.EXPIRED, TestkitEnvelopes.AT));

    assertEquals(3, store.findOpen(100).size());
  }

  @Test
  @DisplayName("JS-SEC-109: a rejection that recurs after it was resolved is stored again")
  default void storeOrMergeStoresAgainAfterResolve() {
    JCustosEventDeadLetterStore store = newDeadLetterStore();
    JCustosEventDeadLetter first = JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("recurring"), RejectionReason.EXPIRED, TestkitEnvelopes.AT);
    store.storeOrMerge(first);
    store.markResolved(first.id());

    JCustosEventDeadLetter again = JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("recurring"), RejectionReason.EXPIRED, TestkitEnvelopes.AT);
    assertEquals(again.id(), store.storeOrMerge(again).id());

    List<JCustosEventDeadLetter> open = store.findOpen(100);
    assertEquals(1, open.size());
    assertEquals(again.id(), open.get(0).id());
  }

  @Test
  @DisplayName("JS-SEC-109: open records are bounded; beyond the capacity the oldest is evicted")
  default void capacityBoundsOpenRecords() {
    JCustosEventDeadLetterStore store =
        DeadLetterStoreBound.requireBounded(newBoundedStore(3, Long.MAX_VALUE));
    for (int i = 0; i < 50; i++) {
      store.storeOrMerge(JCustosEventDeadLetter.of(
          TestkitEnvelopes.envelope("flood-" + i), RejectionReason.EXPIRED,
          TestkitEnvelopes.AT));
    }

    List<JCustosEventDeadLetter> open = store.findOpen(100);
    assertEquals(3, open.size(), "the store never holds more than its capacity");
    assertEquals("flood-47", open.get(0).envelope().envelopeId().value());
    assertEquals("flood-49", open.get(2).envelope().envelopeId().value());
  }

  @Test
  @DisplayName("SL158: the volume of open records is bounded; the oldest go first, and a record larger than the whole budget is not kept")
  default void byteBudgetBoundsRetainedVolume() {
    byte[] payload = new byte[4_096];
    Arrays.fill(payload, (byte) 'x');
    long size = JCustosEventDeadLetter.of(TestkitEnvelopes.envelope("big-0", payload),
        RejectionReason.EXPIRED, TestkitEnvelopes.AT).retainedBytes();
    long budget = 5 * size + size / 2;
    JCustosEventDeadLetterStore store =
        DeadLetterStoreBound.requireBounded(newBoundedStore(1_000, budget));

    for (int i = 0; i < 50; i++) {
      store.storeOrMerge(JCustosEventDeadLetter.of(
          TestkitEnvelopes.envelope("big-" + i, payload), RejectionReason.EXPIRED,
          TestkitEnvelopes.AT));
      assertTrue(retainedBytes(store) <= budget,
          "the open records hold more than the byte budget of " + budget + " after " + (i + 1)
              + " stores: " + retainedBytes(store));
    }
    List<JCustosEventDeadLetter> open = store.findOpen(Integer.MAX_VALUE);
    assertEquals(5, open.size(), "five records of " + size + " bytes fit a budget of " + budget);
    assertEquals("big-49", open.get(open.size() - 1).envelope().envelopeId().value(),
        "the newest record is kept");

    byte[] oversized = new byte[(int) budget + 1];
    Arrays.fill(oversized, (byte) 'y');
    store.storeOrMerge(JCustosEventDeadLetter.of(
        TestkitEnvelopes.envelope("oversized", oversized), RejectionReason.EXPIRED,
        TestkitEnvelopes.AT));
    assertTrue(retainedBytes(store) <= budget,
        "a record larger than the whole budget must not be kept: " + retainedBytes(store));
    assertFalse(store.findOpen(Integer.MAX_VALUE).stream()
            .anyMatch(r -> r.envelope().envelopeId().value().equals("oversized")),
        "the oversized record is not among the open records");
  }

  @Test
  @DisplayName("SL157: storeOrMerge is atomic - the same rejection submitted by several threads at once leaves one open record")
  default void storeOrMergeIsAtomicUnderContention() throws Exception {
    JCustosEventDeadLetterStore store = newDeadLetterStore();
    ExecutorService pool = Executors.newFixedThreadPool(CONTENTION_THREADS);
    try {
      for (int round = 0; round < 20; round++) {
        String envelopeId = "contended-" + round;
        CyclicBarrier start = new CyclicBarrier(CONTENTION_THREADS);
        List<Future<JCustosEventDeadLetter>> calls = new ArrayList<>();
        for (int t = 0; t < CONTENTION_THREADS; t++) {
          calls.add(pool.submit(() -> {
            JCustosEventDeadLetter candidate = JCustosEventDeadLetter.of(
                TestkitEnvelopes.envelope(envelopeId), RejectionReason.EXPIRED,
                TestkitEnvelopes.AT);
            start.await(10, TimeUnit.SECONDS);
            return store.storeOrMerge(candidate);
          }));
        }
        List<JCustosEventDeadLetter> returned = new ArrayList<>();
        for (Future<JCustosEventDeadLetter> call : calls) {
          returned.add(call.get(30, TimeUnit.SECONDS));
        }
        List<JCustosEventDeadLetter> open = store.findOpen(Integer.MAX_VALUE).stream()
            .filter(r -> r.envelope().envelopeId().value().equals(envelopeId))
            .toList();
        assertEquals(1, open.size(), "round " + round + ": " + CONTENTION_THREADS
            + " concurrent submissions of one rejection left " + open.size()
            + " open records - storeOrMerge must look up and store in one atomic step");
        for (JCustosEventDeadLetter result : returned) {
          assertEquals(open.get(0).id(), result.id(),
              "round " + round + ": every call returns the record that stands for the rejection");
        }
      }
    } finally {
      pool.shutdownNow();
    }
  }

  private static long retainedBytes(JCustosEventDeadLetterStore store) {
    long total = 0;
    for (JCustosEventDeadLetter record : store.findOpen(Integer.MAX_VALUE)) {
      total += record.retainedBytes();
    }
    return total;
  }
}
