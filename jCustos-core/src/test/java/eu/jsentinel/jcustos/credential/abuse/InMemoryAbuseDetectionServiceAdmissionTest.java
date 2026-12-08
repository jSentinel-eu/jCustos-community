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
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB02 (CWE-367, CWE-362, CWE-307, CWE-799): {@link InMemoryAbuseDetectionService#admit} decides
 * and counts in one step, so a concurrent burst passes no more attempts than the thresholds
 * allow. Real service, real audit sink, platform threads released together by a latch; no mocks.
 * Until 00.84.30 the only way in was the read-only {@code evaluate}, and a burst of 50 passed
 * some 24 to 33 reset requests instead of 6.
 */
@DisplayName("SB02 - atomic admission in InMemoryAbuseDetectionService")
class InMemoryAbuseDetectionServiceAdmissionTest {

  private static final Instant T0 = Instant.parse("2026-12-08T10:00:00Z");
  private static final String ADDRESS = "203.0.113.9";
  private static final int THREADS = 50;

  private static final class RecordingAudit implements JCustosAuditService {
    final List<AuditEvent> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }

  private static AbuseAttemptContext attempt(AbuseAttemptType type, String username,
                                             String address, Instant at) {
    return new AbuseAttemptContext(type, Optional.ofNullable(username),
        Optional.ofNullable(address), TenantId.DEFAULT, at);
  }

  private static boolean admitted(AbuseDecision decision) {
    return !(decision instanceof AbuseDecision.Block);
  }

  /**
   * Runs {@code attempt} on {@link #THREADS} platform threads that a latch releases together.
   *
   * @return the decisions of all threads
   */
  private static List<AbuseDecision> burst(Function<Integer, AbuseDecision> attempt)
      throws InterruptedException {
    CountDownLatch ready = new CountDownLatch(THREADS);
    CountDownLatch go = new CountDownLatch(1);
    CountDownLatch done = new CountDownLatch(THREADS);
    List<AbuseDecision> decisions = new CopyOnWriteArrayList<>();
    List<Throwable> failures = new CopyOnWriteArrayList<>();
    for (int i = 0; i < THREADS; i++) {
      int index = i;
      Thread.ofPlatform().start(() -> {
        try {
          ready.countDown();
          go.await();
          decisions.add(attempt.apply(index));
        } catch (Throwable failure) {
          failures.add(failure);
        } finally {
          done.countDown();
        }
      });
    }
    assertTrue(ready.await(10, TimeUnit.SECONDS), "threads started");
    go.countDown();
    assertTrue(done.await(30, TimeUnit.SECONDS), "burst finished");
    assertTrue(failures.isEmpty(), () -> "no thread failed: " + failures);
    return decisions;
  }

  private static void pause() {
    try {
      Thread.sleep(20);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  @Test
  @DisplayName("50 concurrent reset requests for one account: exactly 6 admitted, 44 blocked - 20 runs")
  void volumeCounterAdmitsExactlyTheLimit() throws InterruptedException {
    for (int run = 0; run < 20; run++) {
      InMemoryAbuseDetectionService service =
          new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), new RecordingAudit());
      List<AbuseDecision> decisions = burst(index -> {
        AbuseAttemptContext context =
            attempt(AbuseAttemptType.RESET_REQUEST, "victim", ADDRESS, T0);
        AbuseDecision decision = service.admit(context);
        if (admitted(decision)) {
          pause(); // the reset service issues and stores the link meanwhile
          service.complete(context, AttemptOutcome.SUCCESS);
        }
        return decision;
      });
      long admitted = decisions.stream().filter(InMemoryAbuseDetectionServiceAdmissionTest::admitted)
          .count();
      assertEquals(6, admitted, "run " + run + ": block at 6 requests per account and hour");
      assertEquals(THREADS - 6, decisions.size() - admitted, "run " + run);
    }
  }

  @Test
  @DisplayName("50 concurrent failed logins for one user: at most 15 admitted, the next is blocked")
  void failureCounterAdmitsAtMostTheLimit() throws InterruptedException {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), new RecordingAudit());
    List<AbuseDecision> decisions = burst(index -> {
      AbuseAttemptContext context = attempt(AbuseAttemptType.LOGIN, "victim", ADDRESS, T0);
      AbuseDecision decision = service.admit(context);
      if (admitted(decision)) {
        pause(); // the password check runs meanwhile
        service.complete(context, AttemptOutcome.FAILURE);
      }
      return decision;
    });
    long admitted = decisions.stream().filter(InMemoryAbuseDetectionServiceAdmissionTest::admitted)
        .count();
    assertTrue(admitted <= 15, "block at 15 failures per user, admitted " + admitted);
    assertEquals(15, admitted, "the in-flight reservations count, no attempt is lost either");
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "victim", ADDRESS, T0)));
  }

  @Test
  @DisplayName("a success reported after the block threshold was reached does not lift the block")
  void lateSuccessDoesNotLiftBlock() {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), new RecordingAudit());
    AbuseAttemptContext slow = attempt(AbuseAttemptType.LOGIN, "victim", ADDRESS, T0);
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(slow));

    // The slow attempt's reservation lapses; fifteen failures follow while it is still running.
    Instant later = T0.plus(InMemoryAbuseDetectionService.ATTEMPT_RESERVATION_TTL);
    for (int i = 0; i < 15; i++) {
      AbuseAttemptContext guess = attempt(AbuseAttemptType.LOGIN, "victim", ADDRESS, later);
      assertTrue(admitted(service.admit(guess)), "guess " + i);
      service.complete(guess, AttemptOutcome.FAILURE);
    }
    service.complete(slow, AttemptOutcome.SUCCESS);

    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "victim", ADDRESS, later)),
        "the block that started while the attempt was in flight stays");
  }

  @Test
  @DisplayName("a success before the block threshold still clears the failure counter")
  void successBelowThresholdClearsFailures() {
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        usernameOnly(AbuseAttemptType.LOGIN, 3), new RecordingAudit());
    for (int i = 0; i < 2; i++) {
      AbuseAttemptContext guess = attempt(AbuseAttemptType.LOGIN, "alice", null, T0);
      assertSame(AbuseDecision.Allow.INSTANCE, service.admit(guess));
      service.complete(guess, AttemptOutcome.FAILURE);
    }
    AbuseAttemptContext owner = attempt(AbuseAttemptType.LOGIN, "alice", null, T0);
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(owner));
    service.complete(owner, AttemptOutcome.SUCCESS);

    for (int i = 0; i < 3; i++) {
      AbuseAttemptContext guess = attempt(AbuseAttemptType.LOGIN, "alice", null, T0);
      assertSame(AbuseDecision.Allow.INSTANCE, service.admit(guess), "the full budget is back");
      service.complete(guess, AttemptOutcome.FAILURE);
    }
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "alice", null, T0)));
  }

  @Test
  @DisplayName("unreported admissions hold their places; abandon gives one back; a reservation lapses after the TTL")
  void abandonAndLapse() {
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        usernameOnly(AbuseAttemptType.LOGIN, 6), new RecordingAudit());
    List<AbuseAttemptContext> inFlight = new ArrayList<>();
    for (int i = 0; i < 6; i++) {
      AbuseAttemptContext context =
          attempt(AbuseAttemptType.LOGIN, "alice", null, T0.plusMillis(i));
      assertSame(AbuseDecision.Allow.INSTANCE, service.admit(context));
      inFlight.add(context);
    }
    Instant t1 = T0.plusSeconds(1);
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "alice", null, t1)),
        "six attempts in flight fill the budget");
    assertInstanceOf(AbuseDecision.Block.class,
        service.evaluate(attempt(AbuseAttemptType.LOGIN, "alice", null, t1)),
        "the read-only peek sees the reservations as well");

    service.abandon(inFlight.getFirst());
    AbuseAttemptContext next = attempt(AbuseAttemptType.LOGIN, "alice", null, t1);
    assertSame(AbuseDecision.Allow.INSTANCE, service.admit(next), "the abandoned place is free");
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "alice", null, t1)));

    Instant lapsed = t1.plus(InMemoryAbuseDetectionService.ATTEMPT_RESERVATION_TTL);
    assertSame(AbuseDecision.Allow.INSTANCE,
        service.admit(attempt(AbuseAttemptType.LOGIN, "alice", null, lapsed)),
        "unreported reservations lapse after the reservation TTL");
  }

  @Test
  @DisplayName("abandon takes the event of a volume counter back")
  void abandonOnVolumeCounter() {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), new RecordingAudit());
    List<AbuseAttemptContext> admitted = new ArrayList<>();
    for (int i = 0; i < 6; i++) {
      AbuseAttemptContext context =
          attempt(AbuseAttemptType.RESET_REQUEST, "victim", ADDRESS, T0.plusMillis(i));
      assertTrue(admitted(service.admit(context)));
      admitted.add(context);
    }
    Instant t1 = T0.plusSeconds(1);
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.RESET_REQUEST, "victim", ADDRESS, t1)));
    service.abandon(admitted.get(2));
    assertTrue(admitted(
        service.admit(attempt(AbuseAttemptType.RESET_REQUEST, "victim", ADDRESS, t1))));
  }

  @Test
  @DisplayName("an attempt a later dimension blocks takes no place in the earlier dimensions")
  void blockedAttemptCountsNowhere() {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), new RecordingAudit());
    // Thirty different accounts from one address exhaust the address budget of 30.
    for (int i = 0; i < 30; i++) {
      assertTrue(admitted(service.admit(
          attempt(AbuseAttemptType.RESET_REQUEST, "user-" + i, ADDRESS, T0))), "user " + i);
    }
    // The next request passes the per-account counter but the address blocks it.
    for (int i = 0; i < 5; i++) {
      AbuseDecision blocked = service.admit(
          attempt(AbuseAttemptType.RESET_REQUEST, "fresh", ADDRESS, T0));
      assertEquals(AbuseDimension.CLIENT_ADDRESS,
          assertInstanceOf(AbuseDecision.Block.class, blocked).dimension());
    }
    // Had the blocked requests counted for "fresh", the third request below would be delayed.
    for (int i = 0; i < 3; i++) {
      assertSame(AbuseDecision.Allow.INSTANCE, service.admit(
              attempt(AbuseAttemptType.RESET_REQUEST, "fresh", "198.51.100.1", T0)),
          "request " + i + " of 'fresh' from another address");
    }
  }

  @Test
  @DisplayName("a block is still audited as RateLimitExceeded")
  void blockIsAudited() {
    RecordingAudit audit = new RecordingAudit();
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        usernameOnly(AbuseAttemptType.LOGIN, 1), audit);
    assertSame(AbuseDecision.Allow.INSTANCE,
        service.admit(attempt(AbuseAttemptType.LOGIN, "alice", null, T0)));
    assertInstanceOf(AbuseDecision.Block.class,
        service.admit(attempt(AbuseAttemptType.LOGIN, "alice", null, T0)));
    assertTrue(audit.events.stream().anyMatch(RateLimitExceeded.class::isInstance));
  }

  @Test
  @DisplayName("an implementation with only evaluate and recordOutcome keeps working through the defaults")
  void legacyImplementationWorksThroughDefaults() {
    List<String> calls = new CopyOnWriteArrayList<>();
    AbuseDetectionService legacy = new AbuseDetectionService() {
      @Override
      public AbuseDecision evaluate(AbuseAttemptContext context) {
        calls.add("evaluate");
        return new AbuseDecision.Delay(Duration.ofSeconds(1), AbuseDimension.USERNAME);
      }

      @Override
      public void recordOutcome(AbuseAttemptContext context, AttemptOutcome outcome) {
        calls.add("recordOutcome:" + outcome);
      }
    };
    AbuseAttemptContext context = attempt(AbuseAttemptType.LOGIN, "alice", ADDRESS, T0);

    assertInstanceOf(AbuseDecision.Delay.class, legacy.admit(context));
    legacy.complete(context, AttemptOutcome.FAILURE);
    legacy.abandon(context);

    assertEquals(List.of("evaluate", "recordOutcome:FAILURE"), calls);
  }

  private static AbuseLimitsPolicy usernameOnly(AbuseAttemptType type, int blockAt) {
    return AbuseLimitsPolicy.builder()
        .with(type, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            Duration.ofMinutes(15), 0, 0, blockAt, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
  }
}
