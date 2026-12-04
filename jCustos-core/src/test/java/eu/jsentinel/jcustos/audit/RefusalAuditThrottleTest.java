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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.audit.RefusalAuditThrottle.Publication;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exit review RF11 (CWE-779): the audit throttle of refusals - at most one event per key and
 * second, the count carried by the next event, a hard bound on the keys it tracks, and nothing
 * lost at the bound. Generic in its key since 00.84.20 (3b182100); the keys here are strings.
 */
@DisplayName("RF11 - RefusalAuditThrottle: one event per key and second, bounded, nothing lost")
class RefusalAuditThrottleTest {

  private static final Instant T0 = Instant.parse("2026-11-19T10:00:00Z");
  private static final Duration SECOND = RefusalAuditThrottle.INTERVAL;
  private static final String A = key("ip:192.0.2.1");
  private static final String B = key("ip:192.0.2.2");
  private static final String C = key("ip:192.0.2.3");

  private static String key(String name) {
    return name;
  }

  private static Publication<String> ofKey(String key, int refusals) {
    return new Publication.OfKey<>(key, refusals);
  }

  private static Publication<String> aggregate(int refusals) {
    return new Publication.Aggregate<>(refusals);
  }

  private static RefusalAuditThrottle<String> bounded(int maxKeys) {
    return new RefusalAuditThrottle<>(SECOND, maxKeys);
  }

  private static int refuse(RefusalAuditThrottle<String> throttle, String key, Instant at, int times,
                            List<Publication<String>> sink) {
    for (int i = 0; i < times; i++) {
      sink.addAll(throttle.refused(key, at));
    }
    return times;
  }

  @Test
  @DisplayName("defaults: one second, 10 000 keys")
  void defaults() {
    assertEquals(Duration.ofSeconds(1), RefusalAuditThrottle.INTERVAL);
    assertEquals(10_000, RefusalAuditThrottle.MAX_TRACKED_KEYS);
    assertEquals(256, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP);
  }

  @Test
  @DisplayName("RF12 of 00.84.20: 10 000 keys with held-back refusals - a bounded flush publishes at most 256, the oldest first, the next ones the rest")
  void boundedFlushPublishesTheOldestKeysFirstAndLeavesTheRest() {
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    int keys = RefusalAuditThrottle.MAX_TRACKED_KEYS;
    int max = RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP;
    List<Publication<String>> published = new ArrayList<>();
    long refused = 0;
    for (int i = 0; i < keys; i++) {
      refused += refuse(throttle, "k" + i, T0.plusNanos(i), 2, published); // one held back each
    }
    assertEquals(keys, published.size());
    assertEquals(keys, throttle.pendingRefusals());

    Instant due = T0.plus(SECOND).plusNanos(keys);
    List<Publication<String>> first = throttle.flushDue(due, max);
    assertEquals(max, first.size(), "at most 256 events in one flush");
    for (int i = 0; i < max; i++) {
      assertEquals(ofKey("k" + i, 1), first.get(i), "the keys with the oldest event first");
    }
    assertEquals(keys - max, throttle.pendingRefusals(), "the rest stays counted");
    assertEquals(keys, throttle.trackedKeyCount(), "no key is dropped");
    published.addAll(first);

    int flushes = 1;
    List<Publication<String>> next;
    while (!(next = throttle.flushDue(due, max)).isEmpty()) {
      assertTrue(next.size() <= max, "every flush is bounded: " + next.size());
      assertEquals(ofKey("k" + (flushes * max), 1), next.getFirst(),
          "the next flush continues where the previous one stopped");
      published.addAll(next);
      flushes++;
    }
    assertEquals((keys + max - 1) / max, flushes);
    assertEquals(0, throttle.pendingRefusals());
    assertEquals(refused, published.stream().mapToLong(Publication::refusals).sum(),
        "every refusal is published once, none lost, none doubled");
  }

  @Test
  @DisplayName("RF12 of 00.84.20: the aggregate keeps its place within the bound of a flush, behind the keys")
  void boundedFlushKeepsThePlaceOfTheAggregate() {
    RefusalAuditThrottle<String> throttle = bounded(2);
    List<Publication<String>> published = new ArrayList<>();
    refuse(throttle, A, T0, 2, published);
    refuse(throttle, B, T0.plusMillis(1), 2, published);
    refuse(throttle, C, T0.plusMillis(2), 2, published); // beyond the bound: the aggregate
    assertEquals(List.of(ofKey(A, 1), ofKey(B, 1), aggregate(1)), published);

    Instant due = T0.plusMillis(2).plus(SECOND);
    assertEquals(List.of(ofKey(A, 1), aggregate(1)), throttle.flushDue(due, 2),
        "one key and the aggregate");
    assertEquals(List.of(ofKey(B, 1)), throttle.flushDue(due, 2), "the next flush: the rest");
    assertEquals(List.of(), throttle.flushDue(due, 2));
    assertEquals(0, throttle.pendingRefusals());
  }

  @Test
  @DisplayName("a flood within one second: one publication; the next one carries the held-back refusals and itself")
  void floodPublishesOnceAndTheNextCarriesTheCount() {
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    List<Publication<String>> published = new ArrayList<>();
    refuse(throttle, A, T0, 600, published);
    refuse(throttle, A, T0.plus(SECOND).minusNanos(1), 400, published);
    assertEquals(List.of(ofKey(A, 1)), published);
    assertEquals(999, throttle.pendingRefusals());

    refuse(throttle, A, T0.plus(SECOND), 1, published);
    assertEquals(ofKey(A, 1_000), published.get(1));
    assertEquals(0, throttle.pendingRefusals());
  }

  @Test
  @DisplayName("distinct keys are throttled independently")
  void keysAreIndependent() {
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    List<Publication<String>> published = new ArrayList<>();
    refuse(throttle, A, T0, 10, published);
    refuse(throttle, B, T0.plusMillis(1), 5, published);
    refuse(throttle, A, T0.plusMillis(2), 1, published);
    assertEquals(List.of(ofKey(A, 1), ofKey(B, 1)), published);
    refuse(throttle, B, T0.plusMillis(1).plus(SECOND), 1, published);
    assertEquals(ofKey(B, 5), published.get(2), "B's interval runs from B's event");
    refuse(throttle, A, T0.plus(SECOND), 1, published);
    assertEquals(ofKey(A, 11), published.get(3));
  }

  @Test
  @DisplayName("a clock that went back behind the last event publishes at once")
  void clockGoingBackPublishes() {
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    List<Publication<String>> published = new ArrayList<>();
    refuse(throttle, A, T0, 3, published);
    refuse(throttle, A, T0.minusNanos(1), 1, published);
    assertEquals(List.of(ofKey(A, 1), ofKey(A, 3)), published);
  }

  @Test
  @DisplayName("flushDue publishes what is counted and due, keeps what is not due, forgets idle keys")
  void flushDuePublishesDueCountsAndForgetsIdleKeys() {
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    List<Publication<String>> published = new ArrayList<>();
    refuse(throttle, A, T0, 4, published);          // A: 3 held back
    refuse(throttle, B, T0, 1, published);          // B: nothing held back
    refuse(throttle, C, T0.plusMillis(500), 2, published); // C: 1 held back, due at T0 + 1.5 s
    published.clear();

    assertEquals(List.of(), throttle.flushDue(T0.plusMillis(999)), "nothing is due yet");
    assertEquals(3, throttle.trackedKeyCount());

    Instant flush = T0.plus(SECOND);
    assertEquals(List.of(ofKey(A, 3)), throttle.flushDue(flush));
    assertEquals(2, throttle.trackedKeyCount(), "B had nothing counted and is forgotten; A and C stay");
    assertEquals(1, throttle.pendingRefusals(), "C's refusal waits for C's second");

    refuse(throttle, A, flush.plusMillis(10), 1, published);
    assertEquals(List.of(), published, "the flush started A's next interval");

    assertEquals(List.of(ofKey(C, 1)), throttle.flushDue(T0.plusMillis(1_500)));
  }

  @Test
  @DisplayName("RF10: flushAll publishes every count at once, due or not, the aggregate included - nothing is left for a shutdown to lose")
  void flushAllPublishesEveryCountWhetherDueOrNot() {
    RefusalAuditThrottle<String> throttle = bounded(1);
    List<Publication<String>> published = new ArrayList<>();
    int refused = refuse(throttle, A, T0, 4, published);    // A: 3 held back
    refused += refuse(throttle, B, T0.plusMillis(1), 2, published); // B beyond the bound: aggregate
    assertEquals(List.of(ofKey(A, 1), aggregate(1)), published);
    assertEquals(4, throttle.pendingRefusals());

    Instant shutdown = T0.plusMillis(100);
    assertEquals(List.of(), throttle.flushDue(shutdown), "within the second nothing is due");
    List<Publication<String>> flushed = throttle.flushAll(shutdown);
    assertEquals(List.of(ofKey(A, 3), aggregate(1)), flushed);
    published.addAll(flushed);
    assertEquals(0, throttle.pendingRefusals());
    assertEquals(refused, published.stream().mapToInt(Publication::refusals).sum(),
        "every refusal in exactly one event");
    assertEquals(Optional.of(shutdown), throttle.lastEventAt(A), "the flush is A's last event");
    assertEquals(List.of(), throttle.flushAll(shutdown), "nothing counted: nothing published");
    assertEquals(List.of(), throttle.refused(A, shutdown.plusMillis(1)),
        "the flush started A's next interval");
  }

  @Test
  @DisplayName("at the bound: a fresh key while all keys published within the second is counted under the aggregate scope")
  void freshKeysBeyondTheBoundAreAggregated() {
    RefusalAuditThrottle<String> throttle = bounded(2);
    List<Publication<String>> published = new ArrayList<>();
    refuse(throttle, A, T0, 1, published);
    refuse(throttle, B, T0, 1, published);
    refuse(throttle, C, T0, 1, published);
    refuse(throttle, key("ip:192.0.2.4"), T0, 1, published);
    refuse(throttle, key("ip:192.0.2.5"), T0.plusMillis(1), 3, published);
    assertEquals(List.of(ofKey(A, 1), ofKey(B, 1),
        aggregate(1)), published, "one aggregate event, at once");
    assertEquals(2, throttle.trackedKeyCount());
    assertEquals(4, throttle.pendingRefusals(), "the other four untracked refusals are counted");

    // a second later the oldest key is evicted to make room; the aggregate is due as well
    published.clear();
    refuse(throttle, key("ip:192.0.2.6"), T0.plus(SECOND), 1, published);
    assertEquals(List.of(ofKey(key("ip:192.0.2.6"), 1)), published,
        "A had nothing counted, so its eviction publishes nothing");
    assertEquals(List.of(aggregate(4)), throttle.flushDue(T0.plus(SECOND)));
  }

  @Test
  @DisplayName("at the bound: an evicted key's held-back refusals move to the aggregate scope")
  void evictionMovesTheHeldBackCountToTheAggregate() {
    RefusalAuditThrottle<String> throttle = bounded(2);
    List<Publication<String>> published = new ArrayList<>();
    refuse(throttle, A, T0, 7, published);         // A: 6 held back
    refuse(throttle, B, T0.plusMillis(1), 1, published);
    published.clear();

    refuse(throttle, C, T0.plus(SECOND), 1, published);
    assertEquals(List.of(aggregate(6), ofKey(C, 1)), published,
        "A's six held-back refusals are published under the aggregate scope, C under its own");
    assertEquals(2, throttle.trackedKeyCount());
    assertEquals(0, throttle.pendingRefusals());

    // A refuses again: a fresh key whose last event lies a second back
    published.clear();
    refuse(throttle, A, T0.plus(SECOND).plusMillis(1), 1, published);
    assertEquals(List.of(ofKey(A, 1)), published, "B was evicted for A");
  }

  @Test
  @DisplayName("a flood of 100 000 fresh keys: the bound holds, every refusal is counted, events stay bounded")
  void keyFloodIsBoundedAndLosesNothing() {
    int bound = 1_000;
    RefusalAuditThrottle<String> throttle = bounded(bound);
    List<Publication<String>> published = new ArrayList<>();
    long refusals = 0;
    for (int i = 0; i < 100_000; i++) {
      // ten keys per millisecond: ten seconds of fresh keys
      refusals += refuse(throttle, key("user:" + i), T0.plusNanos(100_000L * i), 1, published);
      assertTrue(throttle.trackedKeyCount() <= bound);
    }
    published.addAll(throttle.flushDue(T0.plusSeconds(200)));
    long sum = published.stream().mapToLong(Publication::refusals).sum();
    assertEquals(refusals, sum + throttle.pendingRefusals(), "no refusal lost");
    assertEquals(0, throttle.pendingRefusals());
    long aggregateEvents = published.stream().filter(Publication.Aggregate.class::isInstance).count();
    assertTrue(aggregateEvents <= 11,
        "at most one aggregate event a second, plus the final flush: " + aggregateEvents);
    assertTrue(published.size() < refusals,
        "fewer events than refusals once the bound is reached: " + published.size());
  }

  @Test
  @DisplayName("32 threads refuse one key 100 times each within one second: one publication, every refusal counted once")
  void concurrentRefusalsOfOneKey() throws Exception {
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    List<Publication<String>> published = new CopyOnWriteArrayList<>();
    int threads = 32;
    int perThread = 100;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      CountDownLatch ready = new CountDownLatch(threads);
      CountDownLatch start = new CountDownLatch(1);
      List<Future<?>> outcomes = new ArrayList<>();
      for (int t = 0; t < threads; t++) {
        outcomes.add(pool.submit(() -> {
          ready.countDown();
          start.await();
          for (int i = 0; i < perThread; i++) {
            published.addAll(throttle.refused(A, T0));
          }
          return null;
        }));
      }
      assertTrue(ready.await(10, TimeUnit.SECONDS));
      start.countDown();
      for (Future<?> outcome : outcomes) {
        outcome.get(30, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }
    int total = threads * perThread;
    assertEquals(List.of(ofKey(A, 1)), published);
    assertEquals(total - 1, throttle.pendingRefusals());
    assertEquals(List.of(ofKey(A, total)), throttle.refused(A, T0.plus(SECOND)));
  }

  @Test
  @DisplayName("RF09: an immediate refusal publishes within the interval, with the refusals counted before it")
  void immediateRefusalPublishesAtOnce() {
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    assertEquals(Optional.empty(), throttle.lastEventAt(A), "nothing published yet");
    assertEquals(List.of(ofKey(A, 1)), throttle.refused(A, T0));
    assertEquals(Optional.of(T0), throttle.lastEventAt(A));
    Instant within = T0.plusMillis(300);
    assertEquals(List.of(), throttle.refused(A, within), "held back within the interval");
    Instant later = T0.plusMillis(400);
    assertEquals(List.of(ofKey(A, 2)), throttle.refused(A, later, true),
        "the held-back refusal and the immediate one");
    assertEquals(Optional.of(later), throttle.lastEventAt(A), "the immediate event starts the interval");
    assertEquals(List.of(), throttle.refused(A, later.plusMillis(1)), "held back again");
    assertEquals(List.of(ofKey(A, 2)), throttle.refused(A, later.plus(SECOND)),
        "a second after the immediate event");
    assertEquals(0, throttle.pendingRefusals());
  }

  @Test
  @DisplayName("RF09 (CWE-779): an immediate refusal of an untracked key with every slot taken is counted in the aggregate like any other")
  void immediateRefusalBeyondTheBoundIsCountedInTheAggregate() {
    RefusalAuditThrottle<String> throttle = bounded(1);
    assertEquals(List.of(ofKey(A, 1)), throttle.refused(A, T0));
    assertEquals(List.of(aggregate(1)), throttle.refused(B, T0), "the first aggregate refusal");
    assertEquals(List.of(), throttle.refused(B, T0.plusMillis(1)), "held back in the aggregate");
    for (int i = 0; i < 1_000; i++) {
      assertEquals(List.of(), throttle.refused(C, T0.plusMillis(2), true),
          "the flag does not publish the aggregate within its interval");
    }
    assertEquals(Optional.empty(), throttle.lastEventAt(C), "C is not tracked");
    assertEquals(1_001, throttle.pendingRefusals(), "every refusal is counted");
    assertEquals(List.of(aggregate(1_001)), throttle.flushDue(T0.plus(SECOND)),
        "the aggregate publishes once its interval is over");
    assertEquals(0, throttle.pendingRefusals());
  }

  @Test
  @DisplayName("the constructor refuses a non-positive interval or bound")
  void validates() {
    assertThrows(IllegalArgumentException.class,
        () -> new RefusalAuditThrottle<String>(Duration.ZERO, 1));
    assertThrows(IllegalArgumentException.class,
        () -> new RefusalAuditThrottle<String>(SECOND, 0));
    assertThrows(NullPointerException.class, () -> new RefusalAuditThrottle<String>(null, 1));
    assertThrows(IllegalArgumentException.class, () -> new Publication.OfKey<>(A, 0));
    assertThrows(NullPointerException.class, () -> new Publication.OfKey<String>(null, 1));
    assertThrows(IllegalArgumentException.class, () -> new Publication.Aggregate<String>(0));
    RefusalAuditThrottle<String> throttle = new RefusalAuditThrottle<>();
    assertThrows(NullPointerException.class, () -> throttle.refused(null, T0));
    assertThrows(NullPointerException.class, () -> throttle.refused(A, null));
    assertThrows(NullPointerException.class, () -> throttle.flushDue(null));
    assertThrows(NullPointerException.class, () -> throttle.flushDue(null, 1));
    assertThrows(IllegalArgumentException.class, () -> throttle.flushDue(T0, 0));
    assertThrows(NullPointerException.class, () -> throttle.flushAll(null));
    assertThrows(NullPointerException.class, () -> throttle.refused(null, T0, true));
    assertThrows(NullPointerException.class, () -> throttle.lastEventAt(null));
  }
}
