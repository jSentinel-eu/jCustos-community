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
package eu.jsentinel.jcustos.replay.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.jsentinel.jcustos.util.CapacityBound;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * ER37 (CWE-407): the real {@link InMemoryJtiStore} on a controllable clock. On a full store
 * {@code record} must not scan every entry under the lock; the soonest-expiry eviction (R012,
 * JS-SEC-008) and the replay detection stay as they were.
 *
 * <p>The default run bounds 100 000 further records on a full store of
 * {@link CapacityBound#DEFAULT_MAX_ENTRIES} entries with a wide margin (the linear scan before
 * 00.87.00 needed minutes); the acceptance bound of one second runs opt-in with
 * {@code -Djcustos.timing=true}, because wall-clock limits depend on the host.
 */
@DisplayName("InMemoryJtiStore — logarithmic eviction on a full store (ER37)")
class InMemoryJtiStoreCapacityTest {

  private static final int FURTHER_RECORDS = 100_000;
  private static final Duration DEFAULT_RUN_BOUND = Duration.ofSeconds(5);
  private static final Duration ACCEPTANCE_BOUND = Duration.ofSeconds(1);

  private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-25T12:00:00Z"));

  /** Fills a default-sized store with live entries whose expiries all differ. */
  private InMemoryJtiStore fullDefaultStore() {
    InMemoryJtiStore store = new InMemoryJtiStore(CapacityBound.DEFAULT_MAX_ENTRIES, now::get);
    Instant base = now.get().plusSeconds(60);
    for (int i = 0; i < CapacityBound.DEFAULT_MAX_ENTRIES; i++) {
      store.record("fill-" + i, base.plusMillis(i)).toOptional().orElseThrow();
    }
    return store;
  }

  /** Records {@link #FURTHER_RECORDS} fresh, live jtis; each one evicts the soonest-to-expire entry. */
  private void recordFurther(InMemoryJtiStore store, String prefix) {
    Instant base = now.get().plusSeconds(600);
    for (int i = 0; i < FURTHER_RECORDS; i++) {
      store.record(prefix + i, base.plusMillis(i)).toOptional().orElseThrow();
    }
  }

  @Test
  @DisplayName("100 000 further records on a full default-sized store stay far below the old linear cost")
  void furtherRecordsOnFullStoreAreCheap() {
    InMemoryJtiStore store = fullDefaultStore();

    assertTimeoutPreemptively(DEFAULT_RUN_BOUND, () -> recordFurther(store, "flood-"),
        "a full store must not scan all entries on every record (ER37)");

    assertEquals(CapacityBound.DEFAULT_MAX_ENTRIES, store.trackedKeys().size(), "the bound holds");
    assertEquals(store.trackedKeys().size(), store.indexSize(), "index and map stay in step");
    // every fill entry expired sooner than the flood, so the flood evicted exactly those
    assertTrue(store.record("fill-0", now.get().plusSeconds(60)).isSuccess(),
        "the soonest-to-expire entry was evicted first");
    assertTrue(store.record("flood-" + (FURTHER_RECORDS - 1), now.get().plusSeconds(600)).isFailure(),
        "the latest flood entry is still remembered: replay detected after evictions");
  }

  @Test
  @Tag("timing")
  @EnabledIfSystemProperty(named = "jcustos.timing", matches = "true")
  @DisplayName("acceptance: 100 000 further records on a full store take less than one second")
  void furtherRecordsOnFullStoreWithinOneSecond() {
    InMemoryJtiStore warmUp = fullDefaultStore();
    recordFurther(warmUp, "warm-up-");

    InMemoryJtiStore store = fullDefaultStore();
    long start = System.nanoTime();
    recordFurther(store, "flood-");
    Duration elapsed = Duration.ofNanos(System.nanoTime() - start);

    assertTrue(elapsed.compareTo(ACCEPTANCE_BOUND) < 0,
        "100 000 further records took " + elapsed.toMillis() + " ms");
  }

  @Test
  @DisplayName("expired entries are purged before any live entry is evicted")
  void expiredEntriesGoFirst() {
    InMemoryJtiStore store = new InMemoryJtiStore(3, now::get);
    store.record("short-a", now.get().plusSeconds(10)).toOptional().orElseThrow();
    store.record("short-b", now.get().plusSeconds(20)).toOptional().orElseThrow();
    store.record("live", now.get().plusSeconds(3600)).toOptional().orElseThrow();

    now.set(now.get().plusSeconds(30)); // short-a and short-b are past their window
    store.record("fresh", now.get().plusSeconds(60)).toOptional().orElseThrow();

    assertEquals(2, store.trackedKeys().size(), "both expired entries were purged");
    assertEquals(2, store.indexSize(), "and left the index as well");
    assertTrue(store.record("live", now.get().plusSeconds(3600)).isFailure(),
        "the live entry survives the purge");
    assertTrue(store.record("fresh", now.get().plusSeconds(60)).isFailure(),
        "the new entry is remembered");
  }

  @Test
  @DisplayName("re-recording an expired jti leaves no stale index entry behind")
  void reRecordingExpiredJtiKeepsIndexInStep() {
    InMemoryJtiStore store = new InMemoryJtiStore(4, now::get);
    store.record("steady", now.get().plusSeconds(1_000_000)).toOptional().orElseThrow();
    for (int cycle = 0; cycle < 1_000; cycle++) {
      store.record("cycling", now.get().plusSeconds(10)).toOptional().orElseThrow();
      now.set(now.get().plusSeconds(11)); // past the window: the same jti may be recorded again
    }

    assertEquals(2, store.trackedKeys().size());
    assertEquals(store.trackedKeys().size(), store.indexSize(),
        "every re-record replaced the old index entry instead of adding one");

    // a stale, expired index entry of an earlier cycle must not purge the live current record
    store.record("cycling", now.get().plusSeconds(5_000)).toOptional().orElseThrow();
    store.record("other-1", now.get().plusSeconds(500)).toOptional().orElseThrow();
    store.record("other-2", now.get().plusSeconds(500)).toOptional().orElseThrow();
    store.record("other-3", now.get().plusSeconds(500)).toOptional().orElseThrow(); // full: evicts

    assertEquals(4, store.trackedKeys().size());
    assertEquals(store.trackedKeys().size(), store.indexSize());
    assertTrue(store.record("cycling", now.get().plusSeconds(5_000)).isFailure(),
        "the current record of the re-recorded jti is still a replay");
    assertTrue(store.record("steady", now.get().plusSeconds(1_000_000)).isFailure(),
        "the long-lived entry survives");
    assertTrue(store.record("other-3", now.get().plusSeconds(500)).isFailure(),
        "the entry just recorded is remembered");
  }

  @Test
  @DisplayName("a capacity below one is refused with the CapacityBound message")
  void nonPositiveCapacityRefused() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> new InMemoryJtiStore(0, now::get));
    assertEquals("capacity must be >= 1, was 0", refused.getMessage());
  }
}
