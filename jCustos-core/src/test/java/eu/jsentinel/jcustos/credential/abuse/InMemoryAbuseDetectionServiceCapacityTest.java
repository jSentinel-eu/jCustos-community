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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB03 (CWE-770, CWE-307, CWE-400): the counter table of {@link InMemoryAbuseDetectionService} is
 * bounded hard, a block protects its counter from eviction only until its count falls below the
 * block threshold, and a key the full table cannot take in is blocked instead of going uncounted.
 * Until 00.84.30 a counter that had once reached its block threshold stayed protected until the
 * process ended; once such stale blocks filled the map, every new key evicted the fresh counters
 * of the others and the service allowed every request. Real service, real policy, real threads,
 * a collecting audit sink; the instants come with the attempts.
 */
@DisplayName("SB03 - InMemoryAbuseDetectionService: bounded counters, time-bound protection, fail-closed when full")
class InMemoryAbuseDetectionServiceCapacityTest {

  private static final Instant T0 = Instant.parse("2026-12-08T10:00:00Z");
  private static final int MAX_ENTRIES = 1_000;
  private static final Duration WINDOW = Duration.ofMinutes(15);
  /** LOGIN, per user name only: three failures within 15 minutes block. */
  private static final AbuseLimitsPolicy BLOCK_AFTER_THREE = AbuseLimitsPolicy.builder()
      .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
          WINDOW, 0, 0, 3, Duration.ofSeconds(1), WINDOW))
      .build();

  /** Thread-safe collecting audit sink. */
  private static final class Audit implements JCustosAuditService {
    final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    long capacityEvents() {
      return events.stream()
          .filter(RateLimitExceeded.class::isInstance)
          .map(RateLimitExceeded.class::cast)
          .filter(event -> event.scope().equals("abuse/counters-capacity-exceeded"))
          .count();
    }
  }

  private static AbuseAttemptContext reset(String username, String address, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.RESET_REQUEST, Optional.of(username),
        Optional.ofNullable(address), TenantId.DEFAULT, at);
  }

  private static AbuseAttemptContext login(String username, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.LOGIN, Optional.of(username),
        Optional.empty(), TenantId.DEFAULT, at);
  }

  private static boolean accepted(AbuseDecision decision) {
    return !(decision instanceof AbuseDecision.Block)
        && !(decision instanceof AbuseDecision.RequireAdditionalCheck);
  }

  /**
   * The flood of the finding at {@link #T0}: six reset requests each for 2 000 made-up names, at
   * most five names per address, so that every address stays within its 30 an hour.
   */
  private static InMemoryAbuseDetectionService floodedAtT0(Audit audit) {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit, MAX_ENTRIES);
    for (int name = 0; name < 2_000; name++) {
      String address = "2001:db8::" + Integer.toHexString(name / 5);
      for (int request = 0; request < 6; request++) {
        service.recordOutcome(reset("ghost-" + name, address, T0), AttemptOutcome.FAILURE);
        assertTrue(service.trackedCounterCount() <= MAX_ENTRIES, "hard bound during the flood");
      }
    }
    return service;
  }

  @Test
  @DisplayName("1: stale blocks do not disable the throttle - five hours later 'victim' gets exactly six requests")
  void staleBlocksDoNotDisableTheThrottle() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service = floodedAtT0(audit);

    Instant later = T0.plus(Duration.ofHours(5));
    int acceptedCount = 0;
    for (int i = 0; i < 50; i++) {
      AbuseAttemptContext request = reset("victim", "198.51.100.7", later.plusSeconds(i));
      if (accepted(service.evaluate(request))) {
        acceptedCount++;
        service.recordOutcome(request, AttemptOutcome.SUCCESS);
      }
    }
    assertEquals(6, acceptedCount,
        "the documented limit of six reset requests an hour holds after the flood"
            + " (until 00.84.30: all 50 accepted)");
    assertTrue(service.trackedCounterCount() <= MAX_ENTRIES);
  }

  @Test
  @DisplayName("2: the address limit holds after the flood - 200 requests from one address for four accounts, 24 accepted")
  void addressLimitHoldsAfterTheFlood() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service = floodedAtT0(audit);

    Instant later = T0.plus(Duration.ofHours(5));
    List<String> accounts = List.of("anna", "bert", "carl", "dora");
    int acceptedCount = 0;
    for (int i = 0; i < 200; i++) {
      AbuseAttemptContext request =
          reset(accounts.get(i % accounts.size()), "203.0.113.7", later.plusSeconds(i));
      AbuseDecision decision = service.admit(request);
      if (accepted(decision)) {
        acceptedCount++;
        service.complete(request, AttemptOutcome.SUCCESS);
      } else if (!(decision instanceof AbuseDecision.Block)) {
        service.abandon(request);
      }
    }
    assertEquals(24, acceptedCount,
        "six per account and 30 per address an hour: at most 24 (until 00.84.30: 200)");
  }

  @Test
  @DisplayName("3: the table never holds more than maxEntries counters during a spray of 3 x maxEntries blocking keys")
  void hardBoundDuringSprayOfBlockingKeys() {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(BLOCK_AFTER_THREE, new Audit(), MAX_ENTRIES);
    for (int key = 0; key < 3 * MAX_ENTRIES; key++) {
      // 400 ms apart: the first 1 000 keys fill the table with live blocks, later keys are
      // refused until the earliest blocks expire, then the spray goes on
      Instant at = T0.plusMillis(key * 400L);
      for (int failure = 0; failure < 3; failure++) {
        AbuseAttemptContext attempt = login("spray-" + key, at);
        if (!(service.admit(attempt) instanceof AbuseDecision.Block)) {
          service.complete(attempt, AttemptOutcome.FAILURE);
        }
        assertTrue(service.trackedCounterCount() <= MAX_ENTRIES,
            "counter table exceeded its bound at key " + key);
      }
    }
  }

  @Test
  @DisplayName("4: a table full of live blocks blocks a new key, audits the phase once, and takes new keys again after the window")
  void fullTableFailsClosedAndRecovers() {
    Audit audit = new Audit();
    int maxEntries = 10;
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(BLOCK_AFTER_THREE, audit, maxEntries);
    for (int key = 0; key < maxEntries; key++) {
      for (int failure = 0; failure < 3; failure++) {
        service.recordOutcome(login("locked-" + key, T0), AttemptOutcome.FAILURE);
      }
    }
    assertEquals(maxEntries, service.trackedCounterCount());
    assertEquals(0, audit.capacityEvents(), "the table is full, but nothing was refused yet");

    Instant during = T0.plus(Duration.ofMinutes(1));
    AbuseAttemptContext newcomer = login("newcomer", during);
    AbuseDecision peeked = service.evaluate(newcomer);
    AbuseDecision.Block block = assertInstanceOf(AbuseDecision.Block.class, peeked,
        "a key the full table cannot track is blocked (until 00.84.30: allowed)");
    assertEquals(AbuseDimension.USERNAME, block.dimension());
    assertEquals(WINDOW, block.retryAfter());
    assertInstanceOf(AbuseDecision.Block.class, service.admit(newcomer));
    service.recordOutcome(newcomer, AttemptOutcome.FAILURE);
    service.complete(newcomer, AttemptOutcome.FAILURE);
    for (int i = 0; i < 20; i++) {
      assertInstanceOf(AbuseDecision.Block.class,
          service.admit(login("other-" + i, during.plusSeconds(i))));
    }
    assertEquals(maxEntries, service.trackedCounterCount(), "no block was evicted, no key added");
    assertInstanceOf(AbuseDecision.Block.class, service.evaluate(login("locked-0", during)),
        "the live blocks stay");
    assertEquals(1, audit.capacityEvents(), "one event per phase of refusals");
    RateLimitExceeded event = audit.events.stream()
        .filter(RateLimitExceeded.class::isInstance)
        .map(RateLimitExceeded.class::cast)
        .filter(e -> e.scope().equals(InMemoryAbuseDetectionService.CAPACITY_EXCEEDED_CODE))
        .findFirst()
        .orElseThrow();
    assertEquals(maxEntries, event.limit());
    assertEquals(maxEntries, event.eventsInWindow());
    assertEquals("", event.subjectId());

    // the blocks end by the clock - no evaluation of the blocked keys is needed
    Instant after = T0.plus(WINDOW);
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(login("newcomer", after)),
        "once the window is over the table takes new keys again");
    assertTrue(service.trackedCounterCount() <= maxEntries);

    // a new phase of refusals is reported again
    for (int key = 0; key < maxEntries; key++) {
      for (int failure = 0; failure < 3; failure++) {
        service.recordOutcome(login("again-" + key, after), AttemptOutcome.FAILURE);
      }
    }
    assertInstanceOf(AbuseDecision.Block.class, service.evaluate(login("late", after)));
    assertEquals(2, audit.capacityEvents(), "the second phase is reported once as well");
  }

  @Test
  @DisplayName("5: concurrent failures and successes on one key never push its count past blockAt")
  void concurrentFailuresAndSuccessesStayWithinBlockAt() throws InterruptedException {
    int blockAt = 5;
    AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofHours(1), 0, 0, blockAt, Duration.ofSeconds(1), Duration.ofHours(1)))
        .build();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(policy, new Audit(), 50);
    AbuseAttemptContext victim = login("victim", T0);

    int failureThreads = 8;
    int successThreads = 4;
    int iterations = 500;
    CountDownLatch start = new CountDownLatch(1);
    AtomicBoolean running = new AtomicBoolean(true);
    AtomicInteger maxSeen = new AtomicInteger();
    List<Thread> workers = new ArrayList<>();
    for (int t = 0; t < failureThreads + successThreads; t++) {
      AttemptOutcome outcome = t < failureThreads ? AttemptOutcome.FAILURE : AttemptOutcome.SUCCESS;
      workers.add(Thread.ofPlatform().unstarted(() -> {
        awaitQuietly(start);
        for (int i = 0; i < iterations; i++) {
          if (!(service.admit(victim) instanceof AbuseDecision.Block)) {
            service.complete(victim, outcome);
          }
        }
      }));
    }
    Thread observer = Thread.ofPlatform().unstarted(() -> {
      awaitQuietly(start);
      while (running.get()) {
        maxSeen.accumulateAndGet(service.countOf(victim, AbuseDimension.USERNAME), Math::max);
      }
    });
    workers.forEach(Thread::start);
    observer.start();
    start.countDown();
    for (Thread worker : workers) {
      worker.join();
    }
    running.set(false);
    observer.join();

    assertTrue(maxSeen.get() <= blockAt,
        "failures plus attempts in flight never exceeded blockAt, saw " + maxSeen.get());
    int count = service.countOf(victim, AbuseDimension.USERNAME);
    assertTrue(count <= blockAt, "final count " + count);
    // the remaining budget is exactly what is left below blockAt - nothing more gets through
    int admitted = 0;
    while (!(service.admit(victim) instanceof AbuseDecision.Block)) {
      service.complete(victim, AttemptOutcome.FAILURE);
      admitted++;
    }
    assertEquals(blockAt - count, admitted);
    assertInstanceOf(AbuseDecision.Block.class, service.evaluate(victim));
  }

  @Test
  @DisplayName("6a: a new key at a table full of 100 000 live blocks costs no scan of the table")
  void newKeyAtTableFullOfBlocksIsCheap() {
    AbuseLimitsPolicy blockAfterOne = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            WINDOW, 0, 0, 1, Duration.ofSeconds(1), WINDOW))
        .build();
    int maxEntries = InMemoryAbuseDetectionService.DEFAULT_MAX_ENTRIES;
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(blockAfterOne, new Audit(), maxEntries);
    for (int key = 0; key < maxEntries; key++) {
      service.recordOutcome(login("blocked-" + key, T0), AttemptOutcome.FAILURE);
    }
    assertEquals(maxEntries, service.trackedCounterCount());
    // Until 00.84.30 each new key scanned all 100 000 protected counters (about 3 600 us).
    long micros = averageMicrosForNewKeys(service, T0.plusSeconds(1));
    assertEquals(maxEntries, service.trackedCounterCount(), "no block was evicted");
    assertTrue(micros < 100, "a new key cost " + micros + " us on average");
  }

  @Test
  @DisplayName("6b: a new key at a table full of 100 000 evictable counters costs no scan of the table")
  void newKeyAtTableFullOfEvictableCountersIsCheap() {
    int maxEntries = InMemoryAbuseDetectionService.DEFAULT_MAX_ENTRIES;
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), new Audit(), maxEntries);
    for (int key = 0; key < maxEntries; key++) {
      service.recordOutcome(login("filler-" + key, T0), AttemptOutcome.FAILURE);
    }
    assertEquals(maxEntries, service.trackedCounterCount());
    long micros = averageMicrosForNewKeys(service, T0.plusSeconds(1));
    assertEquals(maxEntries, service.trackedCounterCount());
    assertTrue(micros < 100, "a new key cost " + micros + " us on average");
  }

  /**
   * Evaluates and records 10 000 new keys after a warm-up and returns the average cost of one
   * key. The bound the tests apply is generous for a loaded build machine; the table costs a few
   * microseconds.
   */
  private static long averageMicrosForNewKeys(InMemoryAbuseDetectionService service, Instant at) {
    for (int key = 0; key < 1_000; key++) { // warm-up
      AbuseAttemptContext attempt = login("warmup-" + key, at);
      service.evaluate(attempt);
      service.recordOutcome(attempt, AttemptOutcome.FAILURE);
    }
    int newKeys = 10_000;
    long started = System.nanoTime();
    for (int key = 0; key < newKeys; key++) {
      AbuseAttemptContext attempt = login("fresh-" + key, at);
      service.evaluate(attempt);
      service.recordOutcome(attempt, AttemptOutcome.FAILURE);
    }
    return (System.nanoTime() - started) / 1_000 / newKeys;
  }

  private static void awaitQuietly(CountDownLatch latch) {
    try {
      latch.await();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
