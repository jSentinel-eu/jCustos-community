/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitPolicy;
import eu.jsentinel.jcustos.ratelimiting.RateLimitDecision;
import eu.jsentinel.jcustos.ratelimiting.RateLimitKey;
import eu.jsentinel.jcustos.ratelimiting.RateLimitStore;
import eu.jsentinel.jcustos.ratelimiting.RateLimitWindowSharing;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Restart-persistence tests for the rate-limit store (R002). The other contract
 * tests never close and reopen the storage, so they cannot catch an in-place
 * nested-collection mutation that {@code store(parentMap)} fails to persist.
 * These tests open, mutate, {@code close()}, reopen the same directory, and
 * assert the change survived.
 */
@DisplayName("EclipseStoreRateLimitStore — survives restart (R002)")
class EclipseStoreRateLimitRestartTest {

  @TempDir
  Path tempDir;

  private static final RateLimitKey KEY = new RateLimitKey(TenantId.DEFAULT, "login");
  private static final Instant T0 = Instant.parse("2026-06-24T10:00:00Z");

  @Test
  @DisplayName("multiple recorded events survive a close/reopen")
  void recordedEventsSurviveRestart() {
    // The 2nd and 3rd recordEvent mutate an already-persisted set in place.
    try (EclipseStoreJCustosStorage storage =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      store.recordEvent(KEY, T0);
      store.recordEvent(KEY, T0.plusSeconds(1));
      store.recordEvent(KEY, T0.plusSeconds(2));
      assertEquals(3, store.countSince(KEY, T0));
    }
    try (EclipseStoreJCustosStorage reopened =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      assertEquals(3, reopened.rateLimitStore().countSince(KEY, T0),
          "all recorded events must survive a restart");
    }
  }

  @Test
  @DisplayName("a purge survives a close/reopen")
  void purgeSurvivesRestart() {
    Instant cutoff = T0.plusSeconds(10);
    try (EclipseStoreJCustosStorage storage =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      store.recordEvent(KEY, T0);                 // before cutoff
      store.recordEvent(KEY, T0.plusSeconds(1));  // before cutoff
      store.recordEvent(KEY, T0.plusSeconds(20)); // after cutoff — survives
      assertEquals(2, store.purgeOlderThan(cutoff));
      assertEquals(1, store.countSince(KEY, T0));
    }
    try (EclipseStoreJCustosStorage reopened =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = reopened.rateLimitStore();
      assertEquals(1, store.countSince(KEY, T0),
          "exactly one event must remain after the purge survives a restart");
      // the surviving event must be the post-cutoff one, not a stale pre-purge
      // element left behind by an unpersisted in-place mutation.
      assertEquals(1, store.countSince(KEY, T0.plusSeconds(15)),
          "the surviving event must be the after-cutoff one (T0+20)");
    }
  }

  @Test
  @DisplayName("JS-SEC-118: events with one and the same instant survive a close/reopen as separate events")
  void equalInstantsSurviveRestart() {
    try (EclipseStoreJCustosStorage storage =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      store.recordEvent(KEY, T0);
      store.recordEvent(KEY, T0);
      store.recordEvent(KEY, T0);
      assertEquals(3, store.countSince(KEY, T0));
    }
    try (EclipseStoreJCustosStorage reopened =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      assertEquals(3, reopened.rateLimitStore().countSince(KEY, T0),
          "a set would have kept one of the three");
    }
  }

  @Test
  @DisplayName("JS-SEC-118: a limit reached before a restart is still reached after it")
  void admissionsSurviveRestart() {
    Instant since = T0.minusSeconds(60);
    try (EclipseStoreJCustosStorage storage =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      for (int i = 0; i < 3; i++) {
        assertEquals(true, store.tryAdmit(KEY, T0, since, 3).admitted());
      }
      assertEquals(false, store.tryAdmit(KEY, T0, since, 3).admitted());
    }
    try (EclipseStoreJCustosStorage reopened =
             EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore.Admission refused = reopened.rateLimitStore().tryAdmit(KEY, T0, since, 3);
      assertEquals(false, refused.admitted(), "a restart must not hand out a fresh budget");
      assertEquals(3, refused.eventsInWindow());
    }
  }

  @Test
  @DisplayName("SB85: a full window spread over several chunks with a skipped head survives a close/reopen")
  void chunkedWindowSurvivesRestart() {
    Duration hour = Duration.ofHours(1);
    int limit = 300;
    Instant slid = T0.plus(hour).plusMillis(10_500);
    Instant blockedUntil = T0.plus(Duration.ofHours(2));
    RateLimitStore.Admission before;
    long retentionBefore;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore store = storage.rateLimitStore();
      for (int i = 0; i < limit; i++) {
        assertTrue(store.tryAdmit(KEY, T0.plusSeconds(i), T0.plusSeconds(i).minus(hour), limit)
            .admitted());
      }
      // the window slides past the first eleven events: they are skipped, not rewritten
      before = store.tryAdmit(KEY, slid, slid.minus(hour), limit);
      assertTrue(before.admitted());
      assertEquals(limit - 10, before.eventsInWindow());
      assertEquals(11, storage.tables().rateLimitBuckets.get(KEY).headSkip);
      store.block(KEY, blockedUntil);
      retentionBefore = storage.tables().rateLimitBuckets.get(KEY).retentionMillis;
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      EclipseStoreRateLimitChunkTest.assertInvariants(reopened);
      RateLimitStore store = reopened.rateLimitStore();
      assertEquals(limit - 10, store.countSince(KEY, slid.minus(hour)));
      assertEquals(retentionBefore, reopened.tables().rateLimitBuckets.get(KEY).retentionMillis);
      assertEquals(Optional.of(blockedUntil), store.blockedUntil(KEY));

      RateLimitStore.Admission refused = store.tryAdmit(KEY, slid, slid.minus(hour), limit - 10);
      assertEquals(false, refused.admitted(), "a restart must not hand out a fresh budget");
      assertEquals(before.eventsInWindow(), refused.eventsInWindow());
      assertEquals(before.oldestInWindow(), refused.oldestInWindow());
      assertEquals(Optional.of(T0.plusSeconds(11)), refused.oldestInWindow());
    }
  }

  @Test
  @DisplayName("SB10: a burst and a long-term policy on two adapters of one storage - the long-term limit holds across a restart")
  void longTermLimitHoldsAcrossARestartBesideABurstLimit() {
    SteppedClock clock = new SteppedClock(T0);
    RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, "ip:203.0.113.7");
    Instant restart = T0.plus(Duration.ofMinutes(10));
    int admitted;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      admitted = requestEverySevenSeconds(storage, clock, key, T0, restart);
    }
    assertEquals(86, admitted, "ten minutes below both limits: every request passes");
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      assertEquals(86, reopened.rateLimitStore().countSince(
              hourPolicy(reopened, clock).storeKey(key), T0),
          "the hour policy finds the events of the last ten minutes after the restart");
      admitted += requestEverySevenSeconds(reopened, clock, key, restart,
          T0.plus(Duration.ofHours(1)));
    }
    assertEquals(100, admitted, "100 an hour, not 515");
  }

  @Test
  @DisplayName("SB10: the widest window survives a restart; the warning comes once per bucket and start of the storage")
  void narrowerWindowIsReportedOncePerStartOfTheStorage() {
    RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, "ip:203.0.113.9");
    Duration minute = Duration.ofMinutes(1);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore longTerm = storage.rateLimitStore();
      RateLimitStore burst = storage.rateLimitStore();
      List<String> lines = windowWarnings(key, () -> {
        longTerm.tryAdmit(key, T0, T0.minus(Duration.ofHours(1)), 100);
        burst.tryAdmit(key, T0.plusSeconds(1), T0.plusSeconds(1).minus(minute), 100);
        burst.tryAdmit(key, T0.plusSeconds(2), T0.plusSeconds(2).minus(minute), 100);
      });
      assertEquals(1, lines.size(), "two adapters, one table, one warning: " + lines);
      assertTrue(lines.get(0).contains("PT1H0.001S"),
          "the window is rounded up to the millisecond: " + lines.get(0));
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RateLimitStore burst = reopened.rateLimitStore();
      List<String> lines = windowWarnings(key, () -> {
        burst.tryAdmit(key, T0.plusSeconds(3), T0.plusSeconds(3).minus(minute), 100);
        burst.tryAdmit(key, T0.plusSeconds(4), T0.plusSeconds(4).minus(minute), 100);
      });
      assertEquals(1, lines.size(),
          "the widest window is stored, the flag is not: one warning after the restart " + lines);
    }
  }

  /** Runs {@code action} with {@code System.err} captured, where slf4j-simple writes. */
  private static List<String> windowWarnings(RateLimitKey key, Runnable action) {
    String fingerprint = RateLimitWindowSharing.scopeFingerprint(key);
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

  /** Both policies on adapters of their own; a request is admitted when both allow it. */
  private static int requestEverySevenSeconds(EclipseStoreJCustosStorage storage,
                                              SteppedClock clock, RateLimitKey key, Instant from,
                                              Instant until) {
    InMemoryRateLimitPolicy minute = new InMemoryRateLimitPolicy(storage.rateLimitStore(),
        NoopJCustosAuditService.INSTANCE, 20, Duration.ofMinutes(1), clock);
    InMemoryRateLimitPolicy hour = hourPolicy(storage, clock);
    int admitted = 0;
    for (Instant at = from; at.isBefore(until); at = at.plusSeconds(7)) {
      clock.set(at);
      boolean byMinute = minute.tryAcquire(key) instanceof RateLimitDecision.Allowed;
      boolean byHour = hour.tryAcquire(key) instanceof RateLimitDecision.Allowed;
      if (byMinute && byHour) {
        admitted++;
      }
    }
    return admitted;
  }

  private static InMemoryRateLimitPolicy hourPolicy(EclipseStoreJCustosStorage storage,
                                                    Clock clock) {
    return new InMemoryRateLimitPolicy(storage.rateLimitStore(), NoopJCustosAuditService.INSTANCE,
        100, Duration.ofHours(1), clock);
  }

  /** A clock the test moves forward by hand - a real {@link Clock}, no mock. */
  private static final class SteppedClock extends Clock {
    private Instant now;

    SteppedClock(Instant now) {
      this.now = now;
    }

    void set(Instant at) {
      this.now = at;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
