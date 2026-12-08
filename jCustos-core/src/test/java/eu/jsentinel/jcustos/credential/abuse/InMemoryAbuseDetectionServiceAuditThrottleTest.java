/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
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
 * #L%
 */
package eu.jsentinel.jcustos.credential.abuse;

import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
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
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 3b182100 (follow-up of exit review RF11, CWE-779): the service audits the delay / step-up /
 * block decisions of a counter at most once a second, and the next event carries the decisions
 * that were held back. Until 00.84.20 every evaluation with such a decision published an event of
 * its own. Real service, real policy, real threads; the instants come with the attempts.
 */
@DisplayName("3b182100 - InMemoryAbuseDetectionService audits a counter's decisions once a second, with the count")
class InMemoryAbuseDetectionServiceAuditThrottleTest {

  private static final Instant T0 = Instant.parse("2026-12-04T10:00:00Z");
  private static final Duration SECOND = RefusalAuditThrottle.INTERVAL;
  private static final Duration WINDOW = Duration.ofMinutes(15);
  private static final String SCOPE = "LOGIN/USERNAME";
  /** One failed login per user name blocks it. */
  private static final AbuseLimitsPolicy BLOCK_AFTER_ONE_FAILURE = AbuseLimitsPolicy.builder()
      .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
          WINDOW, 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(15)))
      .build();

  /** Thread-safe audit recorder. */
  private static final class Audit implements JCustosAuditService {
    final List<RateLimitExceeded> events = new CopyOnWriteArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(assertInstanceOf(RateLimitExceeded.class, event));
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    List<RateLimitExceeded> of(String subjectId) {
      return events.stream().filter(event -> event.subjectId().equals(subjectId)).toList();
    }

    long sum() {
      return events.stream().mapToLong(RateLimitExceeded::eventsInWindow).sum();
    }
  }

  private static AbuseAttemptContext login(String username, Instant at) {
    return new AbuseAttemptContext(AbuseAttemptType.LOGIN, Optional.of(username),
        Optional.empty(), TenantId.DEFAULT, at);
  }

  /** A service in which {@code usernames} each failed once at {@link #T0}, and so are blocked. */
  private static InMemoryAbuseDetectionService blocked(Audit audit, List<String> usernames) {
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(BLOCK_AFTER_ONE_FAILURE, audit);
    for (String username : usernames) {
      service.recordOutcome(login(username, T0), AttemptOutcome.FAILURE);
    }
    return service;
  }

  private static void evaluateBlocked(InMemoryAbuseDetectionService service, String username,
                                      Instant at, int times) {
    for (int i = 0; i < times; i++) {
      assertInstanceOf(AbuseDecision.Block.class, service.evaluate(login(username, at)));
    }
  }

  @Test
  @DisplayName("1 000 blocked attempts within one second: one event; the first one a second later carries 1 000")
  void floodOfOneCounterIsAuditedOnceASecond() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service = blocked(audit, List.of("alice"));

    Instant first = T0.plusMillis(1);
    evaluateBlocked(service, "alice", first, 600);
    evaluateBlocked(service, "alice", first.plus(SECOND).minusNanos(1), 400);
    assertEquals(1, audit.events.size(), "one event for 1 000 decisions within one second");
    RateLimitExceeded event = audit.events.getFirst();
    assertEquals(SCOPE, event.scope());
    assertEquals("alice", event.subjectId());
    assertEquals(1, event.limit(), "the block threshold, as before");
    assertEquals(WINDOW, event.window());
    assertEquals(1, event.eventsInWindow(), "the first decision stands for itself");
    assertEquals(first, event.timestamp());

    Instant next = first.plus(SECOND);
    evaluateBlocked(service, "alice", next, 1);
    assertEquals(2, audit.events.size());
    assertEquals(1_000, audit.events.get(1).eventsInWindow(), "999 held back + the publishing one");
    assertEquals(next, audit.events.get(1).timestamp());
    assertEquals(1_001, audit.sum(), "summed: every blocked attempt, once");
  }

  /** One failed login: evaluated, then recorded as a failure, both at {@code at}. */
  private static AbuseDecision failedLogin(InMemoryAbuseDetectionService service, String username,
                                           Instant at) {
    AbuseDecision decision = service.evaluate(login(username, at));
    service.recordOutcome(login(username, at), AttemptOutcome.FAILURE);
    return decision;
  }

  @Test
  @DisplayName("RF09: a slow attacker under defaults() - the events of the blocks differ from those of the delays")
  void slowAttackerEventsNameTheKindOfDecision() {
    Audit audit = new Audit();
    AbuseLimitsPolicy.Limit limit = AbuseLimitsPolicy.defaults()
        .limit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME).orElseThrow();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);
    List<AbuseDecision> decisions = new ArrayList<>();
    for (int attempt = 0; attempt < 20; attempt++) {
      decisions.add(failedLogin(service, "victim", T0.plusSeconds(2L * attempt)));
    }
    assertInstanceOf(AbuseDecision.Block.class, decisions.get(15), "attempt 16 is blocked");
    List<AbuseDecision> reported = decisions.stream()
        .filter(decision -> !(decision instanceof AbuseDecision.Allow)).toList();
    assertEquals(15, audit.events.size(), "every decision two seconds apart has an event");
    for (int i = 0; i < reported.size(); i++) {
      RateLimitExceeded event = audit.events.get(i);
      int expected = switch (reported.get(i)) {
        case AbuseDecision.Delay _ -> limit.delayAt();
        case AbuseDecision.RequireAdditionalCheck _ -> limit.stepUpAt();
        case AbuseDecision.Block _ -> limit.blockAt();
        case AbuseDecision.Allow _ -> throw new AssertionError("Allow is not reported");
      };
      assertEquals(expected, event.limit(), "limit names the kind of decision " + i);
      assertEquals(1, event.eventsInWindow());
      assertEquals("victim", event.subjectId());
    }
    RateLimitExceeded blockOfAttempt16 = audit.events.get(10);
    assertEquals(T0.plusSeconds(30), blockOfAttempt16.timestamp());
    assertEquals(limit.blockAt(), blockOfAttempt16.limit(), "the start of the block is recognisable");
    assertEquals(List.of(5, 5, 5, 5, 5, 10, 10, 10, 10, 10, 15, 15, 15, 15, 15),
        audit.events.stream().map(RateLimitExceeded::limit).toList());
  }

  @Test
  @DisplayName("RF09: a burst of 20 failures in 100 ms publishes the block event of victim2 during the burst")
  void burstPublishesTheStartOfTheBlockAtOnce() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);
    Instant blockStart = null;
    for (int attempt = 0; attempt < 20; attempt++) {
      Instant at = T0.plusMillis(5L * attempt);
      AbuseDecision decision = failedLogin(service, "victim2", at);
      if (decision instanceof AbuseDecision.Block && blockStart == null) {
        blockStart = at;
        List<RateLimitExceeded> blocks = audit.of("victim2").stream()
            .filter(event -> event.limit() == 15).toList();
        assertEquals(1, blocks.size(), "the first block is published by the attempt itself");
        assertEquals(at, blocks.getFirst().timestamp());
      }
    }
    assertEquals(T0.plusMillis(75), blockStart, "attempt 16 is the first block");
    assertEquals(List.of(5, 10, 15),
        audit.of("victim2").stream().map(RateLimitExceeded::limit).toList(),
        "one event per kind within the second: delay, step-up, block");
    assertEquals(3, audit.sum());
    InMemoryAbuseDetectionService.DecisionKind block =
        InMemoryAbuseDetectionService.DecisionKind.BLOCK;
    assertEquals(4, service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, block)
        .pendingRefusals(), "the further blocks are counted, as before");
  }

  @Test
  @DisplayName("RF09: a block stronger than the counter's latest event publishes within the second of an earlier block")
  void escalationAfterADelayEventIsNotHeldBack() {
    Audit audit = new Audit();
    AbuseLimitsPolicy delayAtOneBlockAtTwo = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            WINDOW, 1, 0, 2, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(delayAtOneBlockAtTwo, audit);
    service.recordOutcome(login("dave", T0), AttemptOutcome.FAILURE);
    assertInstanceOf(AbuseDecision.Delay.class, failedLogin(service, "dave", T0.plusMillis(1)));
    evaluateBlocked(service, "dave", T0.plusMillis(2), 1);
    evaluateBlocked(service, "dave", T0.plusMillis(3), 1);
    assertEquals(List.of(1, 2), audit.events.stream().map(RateLimitExceeded::limit).toList());
    service.recordOutcome(login("dave", T0.plusMillis(3)), AttemptOutcome.SUCCESS);

    // a second episode: its delay is due, its block falls into the second of the first block
    Instant delayAt = T0.plusMillis(1_001).plusNanos(500_000);
    service.recordOutcome(login("dave", delayAt), AttemptOutcome.FAILURE);
    assertInstanceOf(AbuseDecision.Delay.class, failedLogin(service, "dave", delayAt));
    Instant blockAt = delayAt.plusNanos(100_000);
    evaluateBlocked(service, "dave", blockAt, 1);
    assertEquals(4, audit.events.size(), "the block after the delay is not held back");
    RateLimitExceeded block = audit.events.get(3);
    assertEquals(2, block.limit());
    assertEquals(blockAt, block.timestamp());
    assertEquals(2, block.eventsInWindow(), "the block held back at 3 ms and this one");

    evaluateBlocked(service, "dave", blockAt.plusNanos(1), 1);
    assertEquals(4, audit.events.size(), "a further block within the second is held back again");
  }

  @Test
  @DisplayName("RF09 (CWE-779): a flood of an escalating counter beyond the bound yields at most one aggregate event a second")
  void escalationBeyondTheBoundDoesNotDriveTheAggregate() {
    Audit audit = new Audit();
    AbuseLimitsPolicy delayAtOneBlockAtTwo = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            WINDOW, 1, 0, 2, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
    // the default maxEntries, so that no counter is evicted and the audit bound is the default
    int bound = RefusalAuditThrottle.MAX_TRACKED_KEYS;
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(delayAtOneBlockAtTwo, audit);
    // fill every slot of the block throttle with counters that published within this second
    Instant fill = T0.plusMillis(1);
    for (int i = 0; i < bound; i++) {
      String filler = "filler" + i;
      service.recordOutcome(login(filler, T0), AttemptOutcome.FAILURE);
      service.recordOutcome(login(filler, T0), AttemptOutcome.FAILURE);
      evaluateBlocked(service, filler, fill, 1);
    }
    InMemoryAbuseDetectionService.DecisionKind block =
        InMemoryAbuseDetectionService.DecisionKind.BLOCK;
    RefusalAuditThrottle<String> blockAudit =
        service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, block);
    assertEquals(bound, blockAudit.trackedKeyCount(), "every slot is taken");

    // dave's delay event makes each of his blocks an escalation, but he gets no block slot
    service.recordOutcome(login("dave", T0), AttemptOutcome.FAILURE);
    assertInstanceOf(AbuseDecision.Delay.class, failedLogin(service, "dave", T0.plusMillis(2)));
    int flood = 1_000;
    evaluateBlocked(service, "dave", T0.plusMillis(3), flood);

    List<RateLimitExceeded> aggregated = audit.of("");
    assertEquals(1, aggregated.size(), "one aggregate event within the second, not one per block");
    assertEquals(2, aggregated.getFirst().limit(), "the aggregate reports blocks");
    assertEquals(bound + 2, audit.events.size(), "the fillers, dave's delay and the aggregate");
    assertEquals(bound + 1 + flood, audit.sum() + blockAudit.pendingRefusals()
        + service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME,
            InMemoryAbuseDetectionService.DecisionKind.DELAY).pendingRefusals(),
        "no decision lost");
  }

  @Test
  @DisplayName("two counters are audited independently")
  void countersAreIndependent() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service = blocked(audit, List.of("alice", "bob"));

    Instant at = T0.plusMillis(10);
    evaluateBlocked(service, "alice", at, 50);
    evaluateBlocked(service, "bob", at, 20);
    assertEquals(1, audit.of("alice").size());
    assertEquals(1, audit.of("bob").size(), "Alice's flood does not silence Bob");

    evaluateBlocked(service, "bob", at.plus(SECOND), 1);
    assertEquals(List.of(1, 20), audit.of("bob").stream()
        .map(RateLimitExceeded::eventsInWindow).toList());
  }

  @Test
  @DisplayName("an evaluation a second later publishes the held-back decisions of every counter")
  void laterEvaluationSweepsHeldBackDecisions() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service = blocked(audit, List.of("Alice"));
    evaluateBlocked(service, "Alice", T0.plusMillis(1), 25);
    assertEquals(1, audit.events.size());
    assertEquals("alice", audit.events.getFirst().subjectId(), "the counter: the canonical name");

    // another user, allowed: within the second nothing is swept
    assertSame(AbuseDecision.Allow.INSTANCE, service.evaluate(login("carol", T0.plusMillis(500))));
    assertEquals(1, audit.events.size(), "not before the second is over");

    assertSame(AbuseDecision.Allow.INSTANCE,
        service.evaluate(login("carol", T0.plusMillis(1).plus(SECOND))));
    assertEquals(2, audit.events.size());
    RateLimitExceeded swept = audit.events.get(1);
    assertEquals(SCOPE, swept.scope());
    assertEquals("alice", swept.subjectId(), "a swept event names the same counter");
    assertEquals(24, swept.eventsInWindow(), "the trailing burst, published by the sweep");
    assertEquals(25, audit.sum());
    RefusalAuditThrottle<String> throttle =
        service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME,
            InMemoryAbuseDetectionService.DecisionKind.BLOCK);
    assertEquals(0, throttle.pendingRefusals());

    service.evaluate(login("carol", T0.plusSeconds(5)));
    assertEquals(0, throttle.trackedKeyCount(), "a counter with nothing counted is forgotten");
    assertEquals(2, audit.events.size());
  }

  /** 20 failed logins of {@code victim2} within 100 ms under {@code defaults()}; the non-Allow decisions. */
  private static int burstOfTwentyFailures(InMemoryAbuseDetectionService service) {
    int decisions = 0;
    for (int attempt = 0; attempt < 20; attempt++) {
      if (!(failedLogin(service, "victim2", T0.plusMillis(5L * attempt))
          instanceof AbuseDecision.Allow)) {
        decisions++;
      }
    }
    return decisions;
  }

  @Test
  @DisplayName("RF10: a burst and then silence - publishDueAudit a second later publishes every held-back decision")
  void publishDueAuditFlushesAQuietService() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);
    int decisions = burstOfTwentyFailures(service);
    assertEquals(15, decisions, "delays, step-ups and blocks from the sixth failure on");
    assertTrue(audit.sum() < decisions, "the burst holds decisions back: " + audit.events);

    assertEquals(0, service.publishDueAudit(T0.plusMillis(500)), "not before the second is over");
    assertTrue(service.publishDueAudit(T0.plusMillis(100).plus(SECOND)) > 0);
    assertEquals(decisions, audit.sum(), "summed: every decision, once, without a later evaluation");
    assertTrue(audit.events.stream().allMatch(event -> event.subjectId().equals("victim2")));
    assertEquals(0, service.publishDueAudit(T0.plusSeconds(5)), "nothing left to publish");
  }

  @Test
  @DisplayName("RF10: flushAudit publishes every held-back decision at once, within the second - for shutdown")
  void flushAuditPublishesEverythingAtShutdown() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), audit);
    int decisions = burstOfTwentyFailures(service);
    Instant shutdown = T0.plusMillis(100);
    assertEquals(0, service.publishDueAudit(shutdown), "nothing is due within the second");
    assertTrue(service.flushAudit(shutdown) > 0);
    assertEquals(decisions, audit.sum(), "nothing left for a shutdown to lose");
    for (InMemoryAbuseDetectionService.DecisionKind kind
        : InMemoryAbuseDetectionService.DecisionKind.values()) {
      assertEquals(0, service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, kind)
          .pendingRefusals(), kind.name());
    }
    assertEquals(0, service.flushAudit(shutdown), "nothing counted: nothing published");
  }

  @Test
  @DisplayName("an address sprays 505 user names, then Bob logs in from it: the events name the address, not Bob")
  void addressCounterNamesTheAddressNotTheUserOfOneAttempt() {
    Audit audit = new Audit();
    String address = "203.0.113.7";
    AbuseLimitsPolicy blockAddressAfterFive = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS, new AbuseLimitsPolicy.Limit(
            WINDOW, 0, 0, 5, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(blockAddressAfterFive, audit);
    for (int i = 0; i < 505; i++) {
      Instant at = T0.plusMillis(i);
      AbuseAttemptContext attempt = new AbuseAttemptContext(AbuseAttemptType.LOGIN,
          Optional.of("user" + i), Optional.of(address), TenantId.DEFAULT, at);
      service.evaluate(attempt);
      service.recordOutcome(attempt, AttemptOutcome.FAILURE);
    }
    assertEquals(1, audit.events.size(), "500 blocks within the second: one event");

    AbuseAttemptContext bob = new AbuseAttemptContext(AbuseAttemptType.LOGIN,
        Optional.of("bob"), Optional.of(address), TenantId.DEFAULT, T0.plusMillis(1_600));
    assertInstanceOf(AbuseDecision.Block.class, service.evaluate(bob));
    assertEquals(2, audit.events.size());
    RateLimitExceeded event = audit.events.get(1);
    assertEquals("LOGIN/CLIENT_ADDRESS", event.scope());
    assertEquals(500, event.eventsInWindow(), "499 held back + Bob's");
    assertEquals(address, event.subjectId(), "the counter, not the user of the publishing attempt");
    assertTrue(audit.of("bob").isEmpty(), "Bob is not credited with the address's blocks");
    assertTrue(audit.events.stream().allMatch(e -> e.subjectId().equals(address)));
  }

  @Test
  @DisplayName("a service built with maxEntries = 3 tracks the audit counts of at most 3 counters per dimension")
  void auditCountsHonourTheConfiguredBound() {
    // Since 00.84.30 (SB03) the counter table itself holds at most maxEntries counters and a
    // live block is never evicted, so more than three blocked counters cannot coexist. Delays of
    // counters that do not block are evictable: five user names, each failing and then delayed
    // twice within one second, pass five counters through the table and the audit throttle.
    AbuseLimitsPolicy delayAfterOneFailure = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            WINDOW, 1, 0, 0, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(delayAfterOneFailure, audit, 3);
    List<String> usernames = List.of("u0", "u1", "u2", "u3", "u4");
    Instant at = T0.plusMillis(1);
    for (String username : usernames) {
      service.recordOutcome(login(username, T0), AttemptOutcome.FAILURE);
      for (int i = 0; i < 2; i++) {
        assertInstanceOf(AbuseDecision.Delay.class, service.evaluate(login(username, at)));
      }
    }
    assertTrue(service.trackedCounterCount() <= 3, "the counters keep to their bound");
    RefusalAuditThrottle<String> throttle =
        service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME,
            InMemoryAbuseDetectionService.DecisionKind.DELAY);
    assertEquals(3, throttle.trackedKeyCount(), "the bound of the counters caps the audit counts");
    assertEquals(4, audit.events.size(), "one event per tracked counter plus the aggregate");
    assertEquals(1, audit.of("").size());
    long decisions = 2L * usernames.size();
    assertEquals(decisions, audit.sum() + throttle.pendingRefusals(), "no decision lost");
  }

  @Test
  @DisplayName("10 002 blocked counters within one second: 10 000 tracked, the last two counted without a subject")
  void countersBeyondTheBoundAreAggregated() {
    Audit audit = new Audit();
    int bound = RefusalAuditThrottle.MAX_TRACKED_KEYS;
    List<String> usernames = new ArrayList<>();
    for (int i = 0; i < bound + 2; i++) {
      usernames.add("user" + i);
    }
    InMemoryAbuseDetectionService service = blocked(audit, usernames);

    Instant at = T0.plusMillis(1);
    for (String username : usernames) {
      evaluateBlocked(service, username, at, 2);
    }
    RefusalAuditThrottle<String> throttle =
        service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME,
            InMemoryAbuseDetectionService.DecisionKind.BLOCK);
    assertEquals(bound, throttle.trackedKeyCount(), "the bound holds");
    List<RateLimitExceeded> aggregated = audit.of("");
    assertEquals(1, aggregated.size(), "one aggregate event, at once");
    assertEquals(SCOPE, aggregated.getFirst().scope(), "the aggregate keeps attempt type and dimension");
    assertEquals(1, aggregated.getFirst().eventsInWindow());
    assertEquals(bound + 1, audit.events.size(), "one event per tracked counter plus the aggregate");

    long decisions = 2L * usernames.size();
    assertEquals(decisions, audit.sum() + throttle.pendingRefusals(), "no decision lost");
    int before = audit.events.size();
    service.evaluate(login("carol", at.plus(SECOND)));
    assertEquals(RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP, audit.events.size() - before,
        "RF12 of 00.84.20: the sweep publishes at most 256 events, the aggregate among them");
    assertEquals(4, audit.of("").stream().mapToLong(RateLimitExceeded::eventsInWindow).sum(),
        "the two untracked counters, evaluated twice each");
    service.publishDueAudit(at.plus(SECOND));
    assertEquals(decisions, audit.sum(), "publishDueAudit publishes the rest, unbounded");
  }

  /** {@code count} fresh user names, each blocked at {@code at} and evaluated twice: one held back. */
  private static List<String> blockTwice(InMemoryAbuseDetectionService service, String prefix,
                                         int count, Instant at) {
    List<String> usernames = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      String username = prefix + i;
      usernames.add(username);
      service.recordOutcome(login(username, at), AttemptOutcome.FAILURE);
      evaluateBlocked(service, username, at, 2);
    }
    return usernames;
  }

  @Test
  @DisplayName("RF12 of 00.84.20: 1 000 counters with held-back blocks - the sweeping evaluation publishes at most 256 events, the next sweeps the rest")
  void sweepOnAnEvaluationThreadIsBounded() {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service =
        new InMemoryAbuseDetectionService(BLOCK_AFTER_ONE_FAILURE, audit);
    int counters = 1_000;
    int max = RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP;
    Instant at = T0.plusMillis(1);
    blockTwice(service, "user", counters, at);
    assertEquals(counters, audit.events.size());
    RefusalAuditThrottle<String> throttle =
        service.decisionAudit(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME,
            InMemoryAbuseDetectionService.DecisionKind.BLOCK);
    assertEquals(counters, throttle.pendingRefusals());

    int sweeps = 0;
    while (throttle.pendingRefusals() > 0) {
      at = at.plus(SECOND);
      int before = audit.events.size();
      assertSame(AbuseDecision.Allow.INSTANCE, service.evaluate(login("carol", at)));
      int swept = audit.events.size() - before;
      assertTrue(swept > 0 && swept <= max, "every sweep is bounded: " + swept);
      sweeps++;
    }
    assertEquals((counters + max - 1) / max, sweeps);
    assertEquals(2L * counters, audit.sum(), "summed: every block once, none lost, none doubled");
  }

  @Test
  @DisplayName("RF12 of 00.84.20: a lasting backlog in one audit throttle does not starve the held-back count of another")
  void sweepRotatesOverTheThrottles() {
    Audit audit = new Audit();
    String address = "198.51.100.7";
    AbuseLimitsPolicy blockAfterOne = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            WINDOW, 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .with(AbuseAttemptType.LOGIN, AbuseDimension.CLIENT_ADDRESS, new AbuseLimitsPolicy.Limit(
            WINDOW, 0, 0, 1, Duration.ofSeconds(1), Duration.ofMinutes(15)))
        .build();
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(blockAfterOne, audit);
    AbuseAttemptContext fromAddress = new AbuseAttemptContext(AbuseAttemptType.LOGIN,
        Optional.empty(), Optional.of(address), TenantId.DEFAULT, T0);
    service.recordOutcome(fromAddress, AttemptOutcome.FAILURE);
    for (int i = 0; i < 2; i++) { // one event, one block held back
      assertInstanceOf(AbuseDecision.Block.class, service.evaluate(fromAddress));
    }
    String scope = "LOGIN/CLIENT_ADDRESS";
    assertEquals(1, audit.events.stream().filter(e -> e.scope().equals(scope)).count());

    // every second 300 fresh user names leave a held-back block each - more than one sweep
    // publishes - in the user-name throttle, which the sweep visits before the address throttle
    Instant at = T0;
    int throttles = AbuseAttemptType.values().length * AbuseDimension.values().length
        * InMemoryAbuseDetectionService.DecisionKind.values().length;
    boolean swept = false;
    for (int second = 0; second < throttles && !swept; second++) {
      blockTwice(service, "s" + second + "-", 300, at);
      at = at.plus(SECOND);
      int before = audit.events.size();
      service.evaluate(login("carol", at));
      assertTrue(audit.events.size() - before <= RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP);
      swept = audit.events.stream().filter(e -> e.scope().equals(scope)).count() == 2;
    }
    assertTrue(swept, "a later sweep starts at another throttle and reaches the address count");
    RateLimitExceeded event = audit.events.stream().filter(e -> e.scope().equals(scope))
        .toList().get(1);
    assertEquals(address, event.subjectId());
    assertEquals(1, event.eventsInWindow());
  }

  @Test
  @DisplayName("32 threads evaluate one blocked counter 100 times each: one event; the next carries all 3 200")
  void concurrentDecisionsOfOneCounter() throws Exception {
    Audit audit = new Audit();
    InMemoryAbuseDetectionService service = blocked(audit, List.of("alice"));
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
          evaluateBlocked(service, "alice", T0, perThread);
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
    assertEquals(1, audit.events.size(), "exactly one event within the second");

    evaluateBlocked(service, "alice", T0.plus(SECOND), 1);
    assertEquals(2, audit.events.size());
    assertEquals(total, audit.events.get(1).eventsInWindow());
    assertEquals(total + 1, audit.sum());
  }

  /** RF11 of 00.84.20: the envelopes naming {@code subjectId}, with the correlation id each was stored with. */
  private static List<AuditEnvelope> envelopes(InMemoryAuditEventStore store, String subjectId) {
    return store.query(TenantId.DEFAULT, AuditQuery.all()).stream()
        .filter(envelope -> ((RateLimitExceeded) envelope.event()).subjectId().equals(subjectId))
        .toList();
  }

  /** A store-backed service in which {@code usernames} each failed once at {@link #T0}. */
  private static InMemoryAbuseDetectionService blocked(InMemoryAuditEventStore store, int maxEntries,
                                                       List<String> usernames) {
    InMemoryAbuseDetectionService service = new InMemoryAbuseDetectionService(
        BLOCK_AFTER_ONE_FAILURE, new StoreBackedJCustosAuditService(store), maxEntries);
    for (String username : usernames) {
      service.recordOutcome(login(username, T0), AttemptOutcome.FAILURE);
    }
    return service;
  }

  private static void evaluateBlockedIn(String correlationId, InMemoryAbuseDetectionService service,
                                        String username, Instant at) {
    try (AuditCorrelation.Scope _ = AuditCorrelation.open(correlationId)) {
      assertInstanceOf(AbuseDecision.Block.class, service.evaluate(login(username, at)));
      assertEquals(correlationId, AuditCorrelation.current().orElseThrow(),
          "the request keeps its correlation id after the service published");
    }
  }

  @Test
  @DisplayName("RF11 of 00.84.20: the sweep run by Bob's evaluation publishes Alice's held-back block without Bob's correlation id")
  void sweptEventDoesNotCarryTheCorrelationIdOfTheSweepingRequest() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    InMemoryAbuseDetectionService service =
        blocked(store, RefusalAuditThrottle.MAX_TRACKED_KEYS, List.of("alice", "bob"));
    Instant first = T0.plusMillis(1);
    evaluateBlockedIn("c-A1", service, "alice", first);
    evaluateBlockedIn("c-A2", service, "alice", first);

    evaluateBlockedIn("c-B", service, "bob", first.plus(SECOND));

    List<AuditEnvelope> alice = envelopes(store, "alice");
    assertEquals(2, alice.size(), "the first block, and the held-back one published by the sweep");
    assertEquals("c-A1", alice.get(0).correlationId(), "a decision's own event keeps its request's id");
    assertEquals(1, ((RateLimitExceeded) alice.get(1).event()).eventsInWindow());
    assertNull(alice.get(1).correlationId(),
        "the swept event stands for the decision of c-A2, not for Bob's request c-B");
    List<AuditEnvelope> bob = envelopes(store, "bob");
    assertEquals(1, bob.size());
    assertEquals("c-B", bob.getFirst().correlationId(), "Bob's own block keeps Bob's request id");
  }

  @Test
  @DisplayName("RF11 of 00.84.20: publishDueAudit and flushAudit called within a request publish without its correlation id")
  void flushesWithinARequestDoNotLendItsCorrelationId() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    InMemoryAbuseDetectionService service =
        blocked(store, RefusalAuditThrottle.MAX_TRACKED_KEYS, List.of("alice"));
    Instant first = T0.plusMillis(1);
    evaluateBlockedIn("c-A1", service, "alice", first);
    evaluateBlockedIn("c-A2", service, "alice", first);
    try (AuditCorrelation.Scope _ = AuditCorrelation.open("c-admin")) {
      assertEquals(1, service.flushAudit(first.plusMillis(10)));
      evaluateBlockedIn("c-A3", service, "alice", first.plusMillis(20));
      assertEquals(1, service.publishDueAudit(first.plusMillis(10).plus(SECOND)));
    }
    List<AuditEnvelope> alice = envelopes(store, "alice");
    assertEquals(3, alice.size());
    assertEquals("c-A1", alice.get(0).correlationId());
    assertNull(alice.get(1).correlationId(), "flushAudit");
    assertNull(alice.get(2).correlationId(), "publishDueAudit");
  }

  @Test
  @DisplayName("RF11 of 00.84.20: the aggregate event, which stands for decisions of many counters, carries no correlation id")
  void aggregateEventCarriesNoCorrelationId() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    List<String> usernames = List.of("u0", "u1", "u2", "u3");
    InMemoryAbuseDetectionService service = blocked(store, 3, usernames);
    Instant at = T0.plusMillis(1);
    for (String username : usernames) {
      evaluateBlockedIn("c-" + username, service, username, at);
    }
    List<AuditEnvelope> aggregated = envelopes(store, "");
    assertEquals(1, aggregated.size(), "the counter beyond the bound is counted in the aggregate");
    assertNull(aggregated.getFirst().correlationId(),
        "the aggregate is not the event of the request that happens to publish it");
    assertEquals(3, store.size() - aggregated.size());
    for (String username : List.of("u0", "u1", "u2")) {
      assertEquals("c-" + username, envelopes(store, username).getFirst().correlationId(),
          "a tracked counter's own event keeps its request's id");
    }
  }
}
