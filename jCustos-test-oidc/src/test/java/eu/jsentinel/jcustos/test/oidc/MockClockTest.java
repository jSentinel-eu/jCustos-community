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
package eu.jsentinel.jcustos.test.oidc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MockClockTest {

  private static final Instant START = Instant.parse("2026-06-27T12:00:00Z");

  @Test
  @DisplayName("fixed() starts at 2026-06-27T12:00:00Z and does not move by itself")
  void fixedStartsAtKnownInstant() {
    MockClock clock = MockClock.fixed();
    assertEquals(START, clock.get());
    assertEquals(START, clock.get());
  }

  @Test
  @DisplayName("advance moves the clock and returns the new instant")
  void advanceReturnsNewInstant() {
    MockClock clock = new MockClock(START);
    assertEquals(START.plusSeconds(30), clock.advance(Duration.ofSeconds(30)));
    assertEquals(START.plusSeconds(30), clock.get());
  }

  @Test
  @DisplayName("set moves the clock to an absolute instant")
  void setMovesToAbsoluteInstant() {
    MockClock clock = new MockClock(START);
    Instant target = Instant.parse("2030-01-01T00:00:00Z");
    clock.set(target);
    assertEquals(target, clock.get());
  }

  @Test
  @DisplayName("constructor, advance and set reject null")
  void rejectsNull() {
    assertThrows(NullPointerException.class, () -> new MockClock(null));
    MockClock clock = new MockClock(START);
    assertThrows(NullPointerException.class, () -> clock.advance(null));
    assertThrows(NullPointerException.class, () -> clock.set(null));
    assertEquals(START, clock.get());
  }

  @Test
  @DisplayName("ER49: concurrent advances add up and each returns its own instant")
  void concurrentAdvanceIsAtomic() throws InterruptedException {
    MockClock clock = new MockClock(START);
    int threads = 8;
    int perThread = 5_000;
    Set<Instant> returned = ConcurrentHashMap.newKeySet();
    Queue<Throwable> failures = new ConcurrentLinkedQueue<>();
    CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      for (int t = 0; t < threads; t++) {
        pool.execute(() -> {
          try {
            start.await();
            for (int i = 0; i < perThread; i++) {
              returned.add(clock.advance(Duration.ofSeconds(1)));
            }
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            failures.add(e);
          } catch (Throwable e) {
            failures.add(e);
          }
        });
      }
      start.countDown();
      pool.shutdown();
      assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS), "worker threads must finish");
    } finally {
      pool.shutdownNow();
    }

    assertTrue(failures.isEmpty(), "no thread may fail: " + failures);
    long total = (long) threads * perThread;
    assertEquals(START.plusSeconds(total), clock.get(), "an advance was lost");
    assertEquals(total, returned.size(), "two advances returned the same instant");
  }
}
