/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.abuse;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL048 (CWE-770, CWE-401), the incomplete fix of ER11 / JS-SEC-078 and the sibling of SA18 (b):
 * each table of {@link AbusePatternMonitor} keeps its keys and their order of arrival in one
 * structure, so {@link AbusePatternMonitor#purgeIdle(Instant)} removes a key with its place in
 * the order. Until 00.87.00 the order lived in a separate queue that only the bound shortened:
 * with a retention sweep the queues kept every key ever seen, and a stale queue entry evicted the
 * key it named after that key had been tracked anew. Real monitor, a collecting sink; no mocks.
 */
@DisplayName("SL048 - AbusePatternMonitor: the order of arrival shrinks with every purge")
class AbusePatternMonitorArrivalOrderTest {

  private static final Instant T0 = Instant.parse("2026-12-26T08:00:00Z");
  private static final int BOUND = 1_000;

  private static AbuseAttemptContext login(String user, String ip, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.LOGIN, Optional.of(user), Optional.of(ip),
        TenantId.DEFAULT, at);
  }

  private static AbuseAttemptContext reset(String user, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, Optional.of(user),
        Optional.empty(), TenantId.DEFAULT, at);
  }

  private static AbuseAttemptContext reset(String user, String ip, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, Optional.of(user),
        Optional.of(ip), TenantId.DEFAULT, at);
  }

  private static String ipv4(int n) {
    return "10." + ((n >>> 16) & 0xFF) + "." + ((n >>> 8) & 0xFF) + "." + (n & 0xFF);
  }

  @Test
  @DisplayName("500 rounds of 500 new keys per table, each followed by a purge: the order never holds more than the bound and the tables end empty")
  void orderStaysWithinTheBoundAcrossPurges() {
    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add, BOUND);
    int key = 0;
    Instant now = T0;
    for (int round = 0; round < 500; round++) {
      for (int i = 0; i < 500; i++, key++) {
        // new user name per reset, new client per login (spraying), new user per failure (stuffing)
        monitor.observe(reset("reset-" + key, ipv4(key), now), AttemptOutcome.SUCCESS);
        monitor.observe(login("login-" + key, ipv4(key), now), AttemptOutcome.FAILURE);
      }
      now = now.plus(Duration.ofHours(2));
      monitor.purgeIdle(now);
      for (int size : monitor.arrivalOrderSizes()) {
        assertTrue(size <= BOUND, "round " + round + ": " + monitor.arrivalOrderSizes());
      }
      assertEquals(Map.of(AbusePattern.PASSWORD_SPRAYING, 0, AbusePattern.CREDENTIAL_STUFFING, 0,
          AbusePattern.RESET_ABUSE, 0), monitor.snapshotCardinalities(), "round " + round);
      assertEquals(List.of(0, 0, 0, 0), monitor.arrivalOrderSizes(),
          "a purged key leaves nothing behind, round " + round);
    }
  }

  @Test
  @DisplayName("a key purged and tracked anew is not evicted by its stale place; its pattern still fires")
  void purgedKeyKeepsItsNewPlace() {
    List<AbusePatternSignal> signals = new ArrayList<>();
    AbusePatternMonitor monitor = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add, 3);
    Instant later = T0.plus(Duration.ofHours(2));
    monitor.observe(reset("a", T0), AttemptOutcome.SUCCESS);
    monitor.observe(reset("b", later), AttemptOutcome.SUCCESS);
    assertEquals(1, monitor.purgeIdle(later), "a is idle, b is not");

    // a is tracked anew after b; four requests, one short of the threshold of five
    for (int i = 0; i < 4; i++) {
      monitor.observe(reset("a", later.plusSeconds(i)), AttemptOutcome.SUCCESS);
    }
    monitor.observe(reset("c", later.plusSeconds(10)), AttemptOutcome.SUCCESS);
    // the table is full {b, a, c}; d evicts the key tracked longest - b, not a
    monitor.observe(reset("d", later.plusSeconds(11)), AttemptOutcome.SUCCESS);
    assertTrue(signals.isEmpty(), signals.toString());

    List<AbusePatternSignal> fifth = monitor.observe(reset("a", later.plusSeconds(12)),
        AttemptOutcome.SUCCESS);

    assertEquals(1, fifth.size(), "the fifth request for a completes its pattern: " + fifth);
    assertEquals(AbusePattern.RESET_ABUSE, fifth.getFirst().pattern());
    assertEquals(5, fifth.getFirst().attempts());
    assertEquals(1, fifth.getFirst().distinctTargets());
    assertEquals(3, monitor.snapshotCardinalities().get(AbusePattern.RESET_ABUSE));
  }

  @Test
  @DisplayName("concurrent observers and purges: the bound holds, nothing throws, each crossing signals once")
  void concurrentObserversAndPurges() throws Exception {
    List<AbusePatternSignal> signals = new CopyOnWriteArrayList<>();
    int bound = 64;
    AbusePatternMonitor churned = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add, bound);
    AbusePatternMonitor steady = new AbusePatternMonitor(
        AbusePatternMonitor.Config.defaults(), signals::add);
    int threads = 8;
    int clientsPerThread = 50;
    int sprayingThreshold = AbusePatternMonitor.Config.defaults().sprayingDistinctUsers();
    ExecutorService pool = Executors.newFixedThreadPool(threads + 2);
    CountDownLatch go = new CountDownLatch(1);
    AtomicBoolean running = new AtomicBoolean(true);
    AtomicInteger overBound = new AtomicInteger();
    try {
      List<Future<?>> work = new ArrayList<>();
      for (int t = 0; t < threads; t++) {
        int thread = t;
        work.add(pool.submit(() -> {
          go.await();
          for (int c = 0; c < clientsPerThread; c++) {
            String client = "192.0." + thread + "." + c;
            for (int u = 0; u < sprayingThreshold; u++) {
              // steady: purges never find these keys idle, so every client crosses once
              steady.observe(login("user-" + u, client, T0.plusSeconds(u)),
                  AttemptOutcome.SUCCESS);
            }
            for (int k = 0; k < 200; k++) {
              int n = (thread << 20) | (c << 8) | k;
              churned.observe(reset("r-" + n, ipv4(n), T0.plusMillis(n)), AttemptOutcome.SUCCESS);
              churned.observe(login("l-" + n, ipv4(n), T0.plusMillis(n)), AttemptOutcome.FAILURE);
            }
          }
          return null;
        }));
      }
      Future<?> purger = pool.submit(() -> {
        go.await();
        while (running.get()) {
          churned.purgeIdle(T0.plus(Duration.ofDays(1)));
          steady.purgeIdle(T0);
          for (int size : churned.arrivalOrderSizes()) {
            if (size > bound) {
              overBound.incrementAndGet();
            }
          }
        }
        return null;
      });
      go.countDown();
      for (Future<?> f : work) {
        f.get(2, TimeUnit.MINUTES);
      }
      running.set(false);
      purger.get(1, TimeUnit.MINUTES);
    } finally {
      pool.shutdownNow();
    }

    assertEquals(0, overBound.get(), "the bound held at every check");
    for (int size : churned.arrivalOrderSizes()) {
      assertTrue(size <= bound, churned.arrivalOrderSizes().toString());
    }
    long spraying = signals.stream()
        .filter(s -> s.pattern() == AbusePattern.PASSWORD_SPRAYING)
        .filter(s -> s.distinctTargets() == sprayingThreshold && s.attempts() == sprayingThreshold)
        .count();
    assertEquals((long) threads * clientsPerThread, spraying,
        "every steady client crosses the spraying threshold exactly once");
  }
}
