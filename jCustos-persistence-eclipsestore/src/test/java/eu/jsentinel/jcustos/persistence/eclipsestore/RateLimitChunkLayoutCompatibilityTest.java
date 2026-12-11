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
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.persistence.eclipsestore.LegacyStorageFixtures.T0;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB85: until 00.85.00 the events of a rate-limit key were one list that every admission wrote
 * as a whole; since then they are stored in chunks. A storage written by 00.84.30 - the layout
 * of 00.84.00 to 00.84.30 - opens, its buckets are converted once, counts and blocks are kept,
 * and a second start reads the new layout without converting again. The storage is a test
 * resource written with the released 00.84.30 artefacts by {@code RateLimitListFixtureWriter}
 * (source next to it, as .txt).
 */
@DisplayName("SB85 - rate-limit buckets written by 00.84.30 are converted to chunks when the storage opens")
class RateLimitChunkLayoutCompatibilityTest {

  private static final Duration HOUR = Duration.ofHours(1);
  private static final TenantId ACME = new TenantId("acme");
  /** 200 admissions a second apart from T0 under a limit of 200 an hour. */
  private static final RateLimitKey IMPORTER =
      new RateLimitKey(TenantId.DEFAULT, "api-client:importer");
  /** Three admissions from T0 in a window of a minute, blocked until T0 + 2 h. */
  private static final RateLimitKey CLIENT = new RateLimitKey(TenantId.DEFAULT, "ip:203.0.113.5");
  /** Recorded events only: T0 + 5 s and twice T0 + 10 s. */
  private static final RateLimitKey BOB = new RateLimitKey(ACME, "subject:bob");
  /** Blocked until T0 + 1 h, no event. */
  private static final RateLimitKey BLOCKED_ONLY = new RateLimitKey(ACME, "ip:198.51.100.77");

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("open, convert once, keep counts and blocks, admit, restart and read the new layout")
  void bucketsOfTheEarlierLayoutAreConverted() throws Exception {
    LegacyStorageFixtures.copyTo(LegacyStorageFixtures.RATE_LIMIT_LISTS_WRITTEN_BY_00_84_30,
        tempDir);

    Instant slid = T0.plus(HOUR).plusMillis(500);
    try (EclipseStoreJCustosStorage storage = logged(
        () -> EclipseStoreJCustosStorage.openAt(tempDir), "4 rate-limit keys")) {
      EclipseStoreRateLimitChunkTest.assertInvariants(storage);
      assertEquals(4, storage.tables().rateLimitBuckets.size());
      RateLimitBucket importer = storage.tables().rateLimitBuckets.get(IMPORTER);
      assertNotNull(importer);
      assertEquals(List.of(64, 64, 64, 8), importer.eventChunks.stream().map(List::size).toList());
      assertEquals(3_600_001L, importer.retentionMillis, "the widest window is kept");

      RateLimitStore store = storage.rateLimitStore();
      assertEquals(200, store.countSince(IMPORTER, T0));
      RateLimitStore.Admission refused =
          store.tryAdmit(IMPORTER, T0.plusSeconds(199), T0.plusSeconds(199).minus(HOUR), 200);
      assertFalse(refused.admitted(), "the conversion must not hand out a fresh budget");
      assertEquals(200, refused.eventsInWindow());
      assertEquals(Optional.of(T0), refused.oldestInWindow());

      assertEquals(Optional.of(T0.plus(Duration.ofHours(2))), store.blockedUntil(CLIENT));
      assertEquals(3, store.countSince(CLIENT, T0));
      assertEquals(3, store.countSince(BOB, T0));
      assertEquals(2, store.countSince(BOB, T0.plusSeconds(10)), "equal instants stay two events");
      assertEquals(0L, storage.tables().rateLimitBuckets.get(BOB).retentionMillis);
      assertEquals(Optional.of(T0.plus(HOUR)), store.blockedUntil(BLOCKED_ONLY));
      assertEquals(0, store.countSince(BLOCKED_ONLY, T0));

      // the window slides past the first event: it is skipped, and a new one is admitted
      RateLimitStore.Admission admitted = store.tryAdmit(IMPORTER, slid, slid.minus(HOUR), 200);
      assertTrue(admitted.admitted());
      assertEquals(200, admitted.eventsInWindow());
      assertEquals(Optional.of(T0.plusSeconds(1)), admitted.oldestInWindow());
    }

    try (EclipseStoreJCustosStorage reopened = logged(
        () -> EclipseStoreJCustosStorage.openAt(tempDir), null)) {
      EclipseStoreRateLimitChunkTest.assertInvariants(reopened);
      RateLimitStore store = reopened.rateLimitStore();
      RateLimitStore.Admission refused = store.tryAdmit(IMPORTER, slid, slid.minus(HOUR), 200);
      assertFalse(refused.admitted());
      assertEquals(200, refused.eventsInWindow());
      assertEquals(Optional.of(T0.plusSeconds(1)), refused.oldestInWindow());
      assertEquals(Optional.of(T0.plus(Duration.ofHours(2))), store.blockedUntil(CLIENT));
      assertEquals(3, store.countSince(BOB, T0));
      assertEquals(Optional.empty(), store.blockedUntil(BLOCKED_ONLY),
          "its block ended at T0 + 1 h: the admission after it swept the bucket away");
      for (RateLimitBucket bucket : reopened.tables().rateLimitBuckets.values()) {
        assertNull(bucket.events);
      }
    }
  }

  /**
   * Opens with {@code System.err} captured, where slf4j-simple writes, and checks the line of
   * the conversion: present and naming {@code expected}, or absent when {@code expected} is
   * {@code null}.
   */
  private static EclipseStoreJCustosStorage logged(Supplier<EclipseStoreJCustosStorage> open,
                                                   String expected) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    EclipseStoreJCustosStorage storage;
    try {
      storage = open.get();
    } finally {
      System.setErr(original);
    }
    List<String> lines = captured.toString(StandardCharsets.UTF_8).lines()
        .filter(line -> line.contains(EclipseStoreJCustosStorage.RATE_LIMIT_LAYOUT_MIGRATED_CODE))
        .toList();
    try {
      if (expected == null) {
        assertTrue(lines.isEmpty(), "nothing left to convert: " + lines);
      } else {
        assertEquals(1, lines.size(), "one line for the conversion: " + lines);
        assertTrue(lines.get(0).contains(expected), lines.get(0));
      }
    } catch (AssertionError failed) {
      storage.close(); // releases the directory for the other tests of this JVM
      throw failed;
    }
    return storage;
  }
}
