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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.RateLimitBucket;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitStore;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;

import static eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosRoot.RateLimitBucket.EVENTS_PER_CHUNK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB85: the events of a rate-limit key are stored in chunks of
 * {@value EclipseStoreJCustosRoot.RateLimitBucket#EVENTS_PER_CHUNK}, so that an admission
 * writes one chunk instead of all events of its key. The sliding window must not notice: exact
 * counts, equal instants counted separately, events out of order in their place - across the
 * borders of the chunks, and after a restart. The reference is {@link InMemoryRateLimitStore},
 * whose events are one list and which fulfils the same contract.
 */
@DisplayName("EclipseStoreRateLimitStore - events in chunks behave like one ascending list (SB85)")
class EclipseStoreRateLimitChunkTest {

  private static final Instant T0 = Instant.parse("2026-06-24T10:00:00Z");
  private static final RateLimitKey KEY = new RateLimitKey(TenantId.DEFAULT, "api-client:importer");
  private static final Duration HOUR = Duration.ofHours(1);

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("an event out of order lands in a middle chunk; the chunk splits when it overflows")
  void outOfOrderEventsGoToTheirChunk() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      for (int i = 0; i < 4 * EVENTS_PER_CHUNK; i++) {
        store.recordEvent(KEY, T0.plusSeconds(2L * i)); // even seconds
      }
      assertEquals(List.of(64, 64, 64, 64), chunkSizes(storage));

      // an odd second inside the full second chunk: it splits instead of growing
      Instant middle = T0.plusSeconds(2L * 100 + 1);
      store.recordEvent(KEY, middle);
      assertEquals(List.of(64, 32, 33, 64, 64), chunkSizes(storage));
      assertEquals(4 * EVENTS_PER_CHUNK + 1, store.countSince(KEY, T0));
      assertEquals(4 * EVENTS_PER_CHUNK - 100, store.countSince(KEY, middle),
          "the event itself and the 155 later ones");

      // 64 more odd seconds into the range of the former second chunk, one at the same instant
      for (int i = 64; i < 128; i++) {
        store.recordEvent(KEY, T0.plusSeconds(2L * i + 1));
      }
      assertInvariants(storage);
      assertEquals(4 * EVENTS_PER_CHUNK + 1 + 64, store.countSince(KEY, T0));
      assertEquals(2, store.countSince(KEY, middle) - store.countSince(KEY, middle.plusMillis(1)),
          "two events at the same instant");
      assertEquals(2 * EVENTS_PER_CHUNK, store.countSince(KEY, T0.plusSeconds(2L * 128)),
          "only the even seconds from 256 on");
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      assertInvariants(reopened);
      assertEquals(4 * EVENTS_PER_CHUNK + 1 + 64, reopened.rateLimitStore().countSince(KEY, T0));
    }
  }

  @Test
  @DisplayName("equal instants across the border of two chunks count separately and leave the window together")
  void equalInstantsAcrossAChunkBorder() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      for (int i = 0; i < EVENTS_PER_CHUNK - 1; i++) {
        assertTrue(store.tryAdmit(KEY, T0.plusMillis(i), T0.minus(HOUR), 1_000).admitted());
      }
      Instant tick = T0.plusSeconds(1);
      for (int i = 0; i < 3; i++) { // positions 63, 64 and 65: the border lies between them
        assertTrue(store.tryAdmit(KEY, tick, tick.minus(HOUR), 1_000).admitted());
      }
      assertEquals(List.of(EVENTS_PER_CHUNK, 2), chunkSizes(storage));
      assertEquals(3, store.countSince(KEY, tick));

      // the window starts at the tick: the 63 events before it leave, the three at it stay
      RateLimitStore.Admission admission = store.tryAdmit(KEY, tick.plus(HOUR), tick, 1_000);
      assertTrue(admission.admitted());
      assertEquals(4, admission.eventsInWindow());
      assertEquals(Optional.of(tick), admission.oldestInWindow());
      assertEquals(EVENTS_PER_CHUNK - 1, bucket(storage).headSkip,
          "within the first chunk only the skip moves");
      assertInvariants(storage);

      // one nanosecond later all three leave at once, together with the first chunk
      admission = store.tryAdmit(KEY, tick.plus(HOUR).plusNanos(1), tick.plusNanos(1), 1_000);
      assertEquals(2, admission.eventsInWindow());
      assertEquals(Optional.of(tick.plus(HOUR)), admission.oldestInWindow());
      assertInvariants(storage);
    }
  }

  @Test
  @DisplayName("a window that starts exactly at the first event of a chunk drops the chunks before it as a whole")
  void pruningExactlyAtAChunkBorder() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      for (int i = 0; i < 3 * EVENTS_PER_CHUNK; i++) {
        store.tryAdmit(KEY, T0.plusSeconds(i), T0.minus(HOUR), 1_000);
      }
      Instant border = T0.plusSeconds(2L * EVENTS_PER_CHUNK);
      RateLimitStore.Admission admission =
          store.tryAdmit(KEY, border.plus(HOUR), border, 1_000);

      assertTrue(admission.admitted());
      assertEquals(EVENTS_PER_CHUNK + 1, admission.eventsInWindow());
      assertEquals(Optional.of(border), admission.oldestInWindow());
      assertEquals(0, bucket(storage).headSkip, "two whole chunks left, nothing is skipped");
      assertEquals(List.of(EVENTS_PER_CHUNK, 1), chunkSizes(storage));
      assertEquals(EVENTS_PER_CHUNK + 1, store.countSince(KEY, T0));
    }
  }

  @Test
  @DisplayName("countSince and oldestInWindow across several chunks with a skipped head")
  void countAndOldestAcrossSeveralChunks() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      int total = 5 * EVENTS_PER_CHUNK + 17;
      for (int i = 0; i < total; i++) {
        store.tryAdmit(KEY, T0.plusSeconds(i), T0.minus(HOUR), 10_000);
      }
      // the window now starts at second 10 - ten events of the first chunk are skipped
      Instant since = T0.plusSeconds(10);
      RateLimitStore.Admission refused = store.tryAdmit(KEY, T0.plusSeconds(total), since,
          total - 10);
      assertFalse(refused.admitted());
      assertEquals(total - 10, refused.eventsInWindow());
      assertEquals(Optional.of(since), refused.oldestInWindow());
      assertEquals(10, bucket(storage).headSkip);
      for (int second = 0; second <= total; second += 7) {
        assertEquals(Math.min(total - 10, total - second), store.countSince(KEY, T0.plusSeconds(second)),
            "events at or after second " + second);
      }
      assertInvariants(storage);
    }
  }

  @Test
  @DisplayName("the bound per key drops the oldest event across the borders of the chunks")
  void boundPerKeyAcrossChunks() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = new EclipseStoreRateLimitStore(storage, 100);
      for (int i = 0; i < 3 * EVENTS_PER_CHUNK; i++) {
        store.recordEvent(KEY, T0.plusSeconds(i));
      }
      assertEquals(100, store.countSince(KEY, T0));
      assertEquals(100, store.countSince(KEY, T0.plusSeconds(3L * EVENTS_PER_CHUNK - 100)));
      assertEquals(99, store.countSince(KEY, T0.plusSeconds(3L * EVENTS_PER_CHUNK - 99)));
      assertInvariants(storage);
    }
  }

  /**
   * Random operations on two keys - events mostly in order, some out of order and some at the
   * same instant, admissions with a sliding window, purges, a small bound per key - against
   * the in-memory store, then once more after a restart.
   */
  @Test
  @DisplayName("10 000 random operations give the results of the in-memory store, before and after a restart")
  void randomOperationsMatchTheInMemoryStore() {
    int maxEventsPerKey = 300;
    RateLimitKey other = new RateLimitKey(TenantId.DEFAULT, "ip:198.51.100.7");
    List<RateLimitKey> keys = List.of(KEY, other);
    InMemoryRateLimitStore reference = new InMemoryRateLimitStore(1_000, maxEventsPerKey);
    Random random = new Random(85L);
    Instant now = T0;
    List<Instant> probes = new ArrayList<>();
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = new EclipseStoreRateLimitStore(storage, maxEventsPerKey);
      for (int step = 0; step < 10_000; step++) {
        RateLimitKey key = keys.get(random.nextInt(keys.size()));
        now = now.plusMillis(random.nextInt(4) == 0 ? 0 : random.nextInt(400));
        int operation = random.nextInt(100);
        if (operation < 45) {
          Instant since = now.minusSeconds(60);
          int limit = 50 + random.nextInt(250);
          assertEquals(reference.tryAdmit(key, now, since, limit),
              store.tryAdmit(key, now, since, limit), "tryAdmit at step " + step);
        } else if (operation < 80) {
          // a fifth of the recorded events arrive late, up to a minute out of order
          Instant at = random.nextInt(5) == 0 ? now.minusMillis(random.nextInt(60_000)) : now;
          reference.recordEvent(key, at);
          store.recordEvent(key, at);
        } else if (operation < 98) {
          Instant since = now.minusMillis(random.nextInt(120_000));
          probes.add(since);
          assertEquals(reference.countSince(key, since), store.countSince(key, since),
              "countSince at step " + step);
        } else {
          Instant cutoff = now.minusMillis(random.nextInt(90_000));
          assertEquals(reference.purgeOlderThan(cutoff), store.purgeOlderThan(cutoff),
              "purgeOlderThan at step " + step);
        }
      }
      assertInvariants(storage);
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      assertInvariants(reopened);
      RateLimitStore store = new EclipseStoreRateLimitStore(reopened, maxEventsPerKey);
      for (RateLimitKey key : keys) {
        for (Instant since : probes) {
          assertEquals(reference.countSince(key, since), store.countSince(key, since),
              "countSince after the restart");
        }
        Instant since = now.minusSeconds(60);
        assertEquals(reference.tryAdmit(key, now, since, 1), store.tryAdmit(key, now, since, 1),
            "the oldest event in the window after the restart");
      }
    }
  }

  // ── helpers ──────────────────────────────────────────────────────────

  private static RateLimitBucket bucket(EclipseStoreJCustosStorage storage) {
    return storage.tables().rateLimitBuckets.get(KEY);
  }

  private static List<Integer> chunkSizes(EclipseStoreJCustosStorage storage) {
    return bucket(storage).eventChunks.stream().map(List::size).toList();
  }

  /**
   * The layout of 00.85.00 in every bucket: no list of the earlier layout, no empty or
   * overfull chunk, a skipped head shorter than the first chunk, and ascending events.
   */
  static void assertInvariants(EclipseStoreJCustosStorage storage) {
    for (RateLimitBucket bucket : storage.tables().rateLimitBuckets.values()) {
      assertNull(bucket.events, "no bucket keeps the list of the earlier layout");
      if (bucket.eventChunks.isEmpty()) {
        assertEquals(0, bucket.headSkip);
        continue;
      }
      assertTrue(bucket.headSkip >= 0 && bucket.headSkip < bucket.eventChunks.get(0).size(),
          "skipped head " + bucket.headSkip);
      Instant previous = Instant.MIN;
      for (List<Instant> chunk : bucket.eventChunks) {
        assertFalse(chunk.isEmpty(), "no empty chunk");
        assertTrue(chunk.size() <= EVENTS_PER_CHUNK, "chunk of " + chunk.size());
        for (Instant event : chunk) {
          assertFalse(event.isBefore(previous), "ascending events");
          previous = event;
        }
      }
    }
  }
}
