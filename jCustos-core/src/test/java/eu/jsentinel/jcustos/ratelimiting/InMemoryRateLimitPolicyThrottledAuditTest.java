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
package eu.jsentinel.jcustos.ratelimiting;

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

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 3b182100 (follow-up of exit review RF11, CWE-779): a policy without an escalation audits the
 * throttles of a key at most once a second, and the next event carries the throttles that were held
 * back. Until 00.84.20 every throttle published an event of its own. Real policy, real store, real
 * threads; time from a clock the test sets.
 */
@DisplayName("3b182100 - InMemoryRateLimitPolicy without escalation audits throttles once a second, with the count")
class InMemoryRateLimitPolicyThrottledAuditTest {

  private static final Instant T0 = Instant.parse("2026-12-04T10:00:00Z");
  private static final Duration WINDOW = Duration.ofMinutes(1);
  private static final Duration SECOND = Duration.ofSeconds(1);
  private static final RateLimitKey ALICE = new RateLimitKey(TenantId.DEFAULT, "subject:alice");
  private static final RateLimitKey BOB = new RateLimitKey(TenantId.DEFAULT, "subject:bob");

  /** Clock whose instant the test sets; safe to read from other threads. */
  private static final class SettableClock extends Clock {
    private volatile Instant now;

    SettableClock(Instant now) {
      this.now = now;
    }

    void set(Instant at) {
      this.now = at;
    }

    @Override
    public Instant instant() {
      return now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }
  }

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

    List<RateLimitExceeded> of(String scope) {
      return events.stream().filter(event -> event.scope().equals(scope)).toList();
    }

    long sum(String scope) {
      return of(scope).stream().mapToLong(RateLimitExceeded::eventsInWindow).sum();
    }

    long sum() {
      return events.stream().mapToLong(RateLimitExceeded::eventsInWindow).sum();
    }
  }

  /** A policy without an escalation that admits one request per window. */
  private static InMemoryRateLimitPolicy policy(JCustosAuditService audit, Clock clock) {
    return new InMemoryRateLimitPolicy(new InMemoryRateLimitStore(), audit, 1, WINDOW, clock);
  }

  /** Uses up the key's one admission; leaves the audit empty. */
  private static void exhaust(InMemoryRateLimitPolicy policy, RateLimitKey key) {
    assertInstanceOf(RateLimitDecision.Allowed.class, policy.tryAcquire(key));
  }

  private static void throttle(InMemoryRateLimitPolicy policy, RateLimitKey key, int times) {
    for (int i = 0; i < times; i++) {
      assertInstanceOf(RateLimitDecision.Throttled.class, policy.tryAcquire(key));
    }
  }

  @Test
  @DisplayName("1 000 throttled requests within one second: one event; the first one a second later carries 1 000")
  void floodOfThrottlesIsAuditedOnceASecond() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    exhaust(policy, ALICE);
    assertEquals(0, audit.events.size(), "an admitted request is not audited");

    Instant first = T0.plusMillis(1);
    clock.set(first);
    throttle(policy, ALICE, 600);
    clock.set(first.plus(SECOND).minusNanos(1));
    throttle(policy, ALICE, 400);
    assertEquals(1, audit.events.size(), "one event for 1 000 throttles within one second");
    RateLimitExceeded event = audit.events.getFirst();
    assertEquals("subject:alice", event.scope());
    assertEquals("alice", event.subjectId());
    assertEquals(1, event.limit());
    assertEquals(WINDOW, event.window());
    assertEquals(1, event.eventsInWindow(), "the first throttle stands for itself");
    assertEquals(first, event.timestamp());
    assertEquals(999, policy.refusalAudit().pendingRefusals());

    Instant next = first.plus(SECOND);
    clock.set(next);
    RateLimitDecision.Throttled decision = assertInstanceOf(RateLimitDecision.Throttled.class,
        policy.tryAcquire(ALICE));
    assertEquals(1, decision.eventsInWindow(), "the decision still reports the events in the window");
    assertEquals(2, audit.events.size());
    assertEquals(1_000, audit.events.get(1).eventsInWindow(), "999 held back + the publishing one");
    assertEquals(next, audit.events.get(1).timestamp());
    assertEquals(1_001, audit.sum("subject:alice"), "summed: every throttled request, once");
  }

  @Test
  @DisplayName("two throttled keys are audited independently")
  void keysAreIndependent() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    exhaust(policy, ALICE);
    exhaust(policy, BOB);

    clock.set(T0.plusMillis(10));
    throttle(policy, ALICE, 50);
    throttle(policy, BOB, 20);
    assertEquals(1, audit.of("subject:alice").size());
    assertEquals(1, audit.of("subject:bob").size(), "Alice's flood does not silence Bob");

    clock.set(T0.plusMillis(10).plus(SECOND));
    throttle(policy, BOB, 1);
    assertEquals(List.of(1, 20), audit.of("subject:bob").stream()
        .map(RateLimitExceeded::eventsInWindow).toList());
    assertEquals(List.of(1, 49), audit.of("subject:alice").stream()
        .map(RateLimitExceeded::eventsInWindow).toList(),
        "Alice's count is swept by Bob's request, not kept until Alice returns");
  }

  @Test
  @DisplayName("a burst that stops: the next request of another key a second later publishes the held-back count")
  void requestOfAnotherKeySweepsTheTrailingBurst() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    exhaust(policy, ALICE);
    clock.set(T0.plusMillis(1));
    throttle(policy, ALICE, 1_000);
    assertEquals(1, audit.events.size(), "one event for the burst so far");
    assertEquals(999, policy.refusalAudit().pendingRefusals());

    // the client stops, or rotates its address: only other keys arrive
    clock.set(T0.plusMillis(500));
    exhaust(policy, BOB);
    assertEquals(1, audit.events.size(), "not before the second is over");

    clock.set(T0.plusMillis(1).plus(SECOND));
    RateLimitKey carol = new RateLimitKey(TenantId.DEFAULT, "subject:carol");
    exhaust(policy, carol);
    assertEquals(2, audit.events.size(), "an admitted request of another key sweeps");
    RateLimitExceeded swept = audit.events.get(1);
    assertEquals("subject:alice", swept.scope());
    assertEquals("alice", swept.subjectId());
    assertEquals(999, swept.eventsInWindow(), "the trailing burst");
    assertEquals(T0.plusMillis(1).plus(SECOND), swept.timestamp());
    assertEquals(1_000, audit.sum("subject:alice"), "every throttle of the burst, once");
    assertEquals(0, policy.refusalAudit().pendingRefusals());

    clock.set(T0.plusMillis(2).plus(SECOND));
    exhaust(policy, new RateLimitKey(TenantId.DEFAULT, "subject:dave"));
    assertEquals(2, audit.events.size(), "at most one sweep a second, and nothing is left");
  }

  @Test
  @DisplayName("RF10: publishDueAudit publishes the held-back throttles of an idle policy, without purging the store")
  void publishDueAuditFlushesAnIdlePolicy() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    exhaust(policy, ALICE);
    clock.set(T0.plusMillis(1));
    throttle(policy, ALICE, 500);
    assertEquals(1, audit.events.size());

    clock.set(T0.plusMillis(900));
    assertEquals(0, policy.publishDueAudit(), "not before the second is over");

    clock.set(T0.plusMillis(1).plus(SECOND));
    assertEquals(1, policy.publishDueAudit());
    assertEquals(499, audit.events.get(1).eventsInWindow(), "the trailing burst, without a request");
    assertEquals(500, audit.sum("subject:alice"));
    assertInstanceOf(RateLimitDecision.Throttled.class, policy.tryAcquire(ALICE),
        "the store keeps its events: the admission still counts");
  }

  @Test
  @DisplayName("RF10: flushAudit publishes every held-back throttle at once, within the second - for shutdown")
  void flushAuditPublishesEverythingAtShutdown() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    exhaust(policy, ALICE);
    exhaust(policy, BOB);
    clock.set(T0.plusMillis(1));
    throttle(policy, ALICE, 30);
    throttle(policy, BOB, 20);
    assertEquals(2, audit.events.size());

    clock.set(T0.plusMillis(100));
    assertEquals(0, policy.publishDueAudit(), "nothing is due within the second");
    assertEquals(2, policy.flushAudit());
    assertEquals(30, audit.sum("subject:alice"));
    assertEquals(20, audit.sum("subject:bob"));
    assertEquals(0, policy.refusalAudit().pendingRefusals(), "nothing left for a shutdown to lose");
    assertEquals(0, policy.flushAudit(), "nothing counted: nothing published");
  }

  @Test
  @DisplayName("purgeOldEvents publishes the held-back throttles once their second is over")
  void purgeFlushesHeldBackThrottles() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    exhaust(policy, ALICE);
    clock.set(T0.plusMillis(1));
    throttle(policy, ALICE, 25);

    clock.set(T0.plusMillis(500));
    policy.purgeOldEvents();
    assertEquals(1, audit.events.size(), "not before the second is over");

    clock.set(T0.plusMillis(1).plus(SECOND));
    policy.purgeOldEvents();
    assertEquals(2, audit.events.size());
    assertEquals(24, audit.events.get(1).eventsInWindow(), "the trailing burst, published by the purge");
    assertEquals(25, audit.sum("subject:alice"));
    assertEquals(0, policy.refusalAudit().pendingRefusals());

    clock.set(T0.plusSeconds(5));
    policy.purgeOldEvents();
    assertEquals(0, policy.refusalAudit().trackedKeyCount(), "a key with nothing counted is forgotten");
    assertEquals(2, audit.events.size());
  }

  @Test
  @DisplayName("10 002 throttled keys within one second: 10 000 tracked, the last two counted under the aggregate scope")
  void freshKeysBeyondTheBoundAreAggregated() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    int bound = RefusalAuditThrottle.MAX_TRACKED_KEYS;
    List<RateLimitKey> keys = new ArrayList<>();
    for (int i = 0; i < bound + 2; i++) {
      RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, "ip:10.0." + (i / 256) + "." + (i % 256));
      keys.add(key);
      exhaust(policy, key);
    }

    clock.set(T0.plusMillis(1));
    for (RateLimitKey key : keys) {
      throttle(policy, key, 2);
    }
    assertEquals(bound, policy.refusalAudit().trackedKeyCount(), "the bound holds");
    List<RateLimitExceeded> aggregated = audit.of(InMemoryRateLimitPolicy.UNTRACKED_KEYS_AUDIT_SCOPE);
    assertEquals(1, aggregated.size(), "one aggregate event, at once");
    RateLimitExceeded aggregate = aggregated.getFirst();
    assertEquals("", aggregate.subjectId());
    assertEquals(1, aggregate.limit());
    assertEquals(WINDOW, aggregate.window());
    assertEquals(1, aggregate.eventsInWindow());
    assertEquals(bound + 1, audit.events.size(), "one event per tracked key plus the aggregate");

    long throttled = 2L * keys.size();
    assertEquals(throttled, audit.sum() + policy.refusalAudit().pendingRefusals(), "no throttle lost");
    clock.set(T0.plusMillis(1).plus(SECOND));
    policy.purgeOldEvents();
    assertEquals(throttled, audit.sum());
    assertEquals(4, audit.sum(InMemoryRateLimitPolicy.UNTRACKED_KEYS_AUDIT_SCOPE),
        "the two untracked keys, throttled twice each");
  }

  @Test
  @DisplayName("RF12 of 00.84.20: 10 000 keys with held-back throttles - the sweeping request publishes at most 256 events, the next sweeps the rest")
  void sweepOnARequestThreadIsBounded() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    int keys = RefusalAuditThrottle.MAX_TRACKED_KEYS;
    int max = RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP;
    List<RateLimitKey> attacker = new ArrayList<>();
    for (int i = 0; i < keys; i++) {
      RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, "ip:10.1." + (i / 256) + "." + (i % 256));
      attacker.add(key);
      exhaust(policy, key);
    }
    clock.set(T0.plusMillis(1));
    for (RateLimitKey key : attacker) {
      throttle(policy, key, 2); // one event, one throttle held back
    }
    long throttled = 2L * keys;
    assertEquals(keys, audit.events.size());
    assertEquals(keys, policy.refusalAudit().pendingRefusals());

    // a second later a regular user's request arrives first and runs the sweep
    Instant at = T0.plusMillis(1).plus(SECOND);
    clock.set(at);
    int before = audit.events.size();
    exhaust(policy, ALICE);
    int swept = audit.events.size() - before;
    assertEquals(max, swept, "the sweeping request publishes at most 256 events, not 10 000");
    assertEquals(keys - max, policy.refusalAudit().pendingRefusals(), "the rest waits");
    assertEquals(throttled, audit.sum() + policy.refusalAudit().pendingRefusals(), "nothing lost");

    // the following sweeps, one a second, publish the rest - each one bounded as well
    int sweeps = 1;
    for (int i = 0; policy.refusalAudit().pendingRefusals() > 0; i++) {
      at = at.plus(SECOND);
      clock.set(at);
      before = audit.events.size();
      exhaust(policy, new RateLimitKey(TenantId.DEFAULT, "subject:regular-" + i));
      swept = audit.events.size() - before;
      assertTrue(swept > 0 && swept <= max, "every sweep is bounded: " + swept);
      sweeps++;
    }
    assertEquals((keys + max - 1) / max, sweeps);
    assertEquals(throttled, audit.sum(), "summed: every throttle once, none lost, none doubled");
  }

  @Test
  @DisplayName("RF12 of 00.84.20: purgeOldEvents(int) and publishDueAudit(int) publish at most so many events, purge the store in full and lose nothing")
  void boundedPurgeAndPublication() {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    int keys = 600;
    List<RateLimitKey> attacker = new ArrayList<>();
    for (int i = 0; i < keys; i++) {
      RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, "ip:10.2." + (i / 256) + "." + (i % 256));
      attacker.add(key);
      exhaust(policy, key);
    }
    clock.set(T0.plusMillis(1));
    for (RateLimitKey key : attacker) {
      throttle(policy, key, 2); // one event, one throttle held back
    }
    long throttled = 2L * keys;
    assertEquals(keys, policy.refusalAudit().pendingRefusals());

    // a second later: nothing published by a request yet, a bounded purge runs on a request thread
    clock.set(T0.plusMillis(1).plus(SECOND));
    int before = audit.events.size();
    policy.purgeOldEvents(100);
    assertEquals(100, audit.events.size() - before, "the purge publishes at most 100 events");
    assertEquals(keys - 100, policy.refusalAudit().pendingRefusals(), "the rest waits");

    before = audit.events.size();
    assertEquals(0, policy.purgeOldEvents(0), "nothing in the store is older than the window");
    assertEquals(before, audit.events.size(), "zero publishes nothing");

    assertEquals(200, policy.publishDueAudit(200), "at most 200, reported");
    assertEquals(keys - 300, policy.refusalAudit().pendingRefusals());
    assertEquals(keys - 300, policy.publishDueAudit(keys), "the rest, fewer than the bound");
    assertEquals(0, policy.publishDueAudit(1), "nothing left");
    assertEquals(throttled, audit.sum(), "summed: every throttle once, none lost, none doubled");

    // the store is purged in full however small the audit bound
    clock.set(T0.plus(WINDOW).plus(SECOND));
    assertEquals(keys, policy.purgeOldEvents(0), "the admitted events of the window are removed");
    assertEquals(throttled, audit.sum());
  }

  @Test
  @DisplayName("RF12 of 00.84.20: the bounded overloads refuse a bound below their minimum")
  void boundedOverloadsCheckTheirBound() {
    InMemoryRateLimitPolicy policy = policy(new Audit(), new SettableClock(T0));
    assertThrows(IllegalArgumentException.class, () -> policy.purgeOldEvents(-1));
    assertThrows(IllegalArgumentException.class, () -> policy.publishDueAudit(0));
  }

  @Test
  @DisplayName("32 threads send 100 requests each for one throttled key: one event; the next carries all 3 200")
  void concurrentThrottlesOfOneKey() throws Exception {
    Audit audit = new Audit();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(audit, clock);
    exhaust(policy, ALICE);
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
          throttle(policy, ALICE, perThread);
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
    assertEquals(total - 1, policy.refusalAudit().pendingRefusals());

    clock.set(T0.plus(SECOND));
    throttle(policy, ALICE, 1);
    assertEquals(2, audit.events.size());
    assertEquals(total, audit.events.get(1).eventsInWindow());
    assertEquals(total + 1, audit.sum("subject:alice"));
  }

  /** RF11 of 00.84.20: the envelopes of {@code scope}, with the correlation id each was stored with. */
  private static List<AuditEnvelope> envelopes(InMemoryAuditEventStore store, String scope) {
    return store.query(TenantId.DEFAULT, AuditQuery.all()).stream()
        .filter(envelope -> ((RateLimitExceeded) envelope.event()).scope().equals(scope))
        .toList();
  }

  private static RateLimitDecision tryAcquireIn(String correlationId, InMemoryRateLimitPolicy policy,
                                                RateLimitKey key) {
    try (AuditCorrelation.Scope _ = AuditCorrelation.open(correlationId)) {
      RateLimitDecision decision = policy.tryAcquire(key);
      assertEquals(correlationId, AuditCorrelation.current().orElseThrow(),
          "the request keeps its correlation id after the policy published");
      return decision;
    }
  }

  @Test
  @DisplayName("RF11 of 00.84.20: the sweep run by Bob's request publishes Alice's held-back count without Bob's correlation id")
  void sweptEventDoesNotCarryTheCorrelationIdOfTheSweepingRequest() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(new StoreBackedJCustosAuditService(store), clock);
    exhaust(policy, ALICE);
    clock.set(T0.plusMillis(1));
    assertInstanceOf(RateLimitDecision.Throttled.class, tryAcquireIn("c-A1", policy, ALICE));
    assertInstanceOf(RateLimitDecision.Throttled.class, tryAcquireIn("c-A2", policy, ALICE));

    clock.set(T0.plusMillis(1).plus(SECOND));
    assertInstanceOf(RateLimitDecision.Allowed.class, tryAcquireIn("c-B", policy, BOB));

    List<AuditEnvelope> alice = envelopes(store, "subject:alice");
    assertEquals(2, alice.size(), "the first throttle, and the held-back one published by the sweep");
    assertEquals("c-A1", alice.get(0).correlationId(), "a refusal's own event keeps its request's id");
    assertEquals(1, ((RateLimitExceeded) alice.get(1).event()).eventsInWindow());
    assertNull(alice.get(1).correlationId(),
        "the swept event stands for the throttle of c-A2, not for Bob's request c-B");

    clock.set(T0.plusMillis(1).plus(SECOND).plus(SECOND));
    assertInstanceOf(RateLimitDecision.Throttled.class, tryAcquireIn("c-A3", policy, ALICE));
    assertEquals("c-A3", envelopes(store, "subject:alice").get(2).correlationId(),
        "the next refusal of Alice publishes under its own request's id again");
  }

  @Test
  @DisplayName("RF11 of 00.84.20: publishDueAudit, purgeOldEvents and flushAudit called within a request publish without its correlation id")
  void flushesWithinARequestDoNotLendItsCorrelationId() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(new StoreBackedJCustosAuditService(store), clock);
    exhaust(policy, ALICE);
    clock.set(T0.plusMillis(1));
    throttle(policy, ALICE, 4);
    try (AuditCorrelation.Scope _ = AuditCorrelation.open("c-admin")) {
      clock.set(T0.plusMillis(500));
      throttle(policy, ALICE, 1);
      assertEquals(1, policy.flushAudit());
      throttle(policy, ALICE, 1);
      clock.set(T0.plusMillis(500).plus(SECOND));
      assertEquals(1, policy.publishDueAudit());
      clock.set(T0.plusMillis(500).plus(SECOND).plus(SECOND));
      throttle(policy, ALICE, 2);
      clock.set(T0.plusMillis(500).plus(SECOND).plus(SECOND).plus(SECOND));
      policy.purgeOldEvents();
    }
    List<AuditEnvelope> alice = envelopes(store, "subject:alice");
    assertEquals(5, alice.size());
    assertNull(alice.get(0).correlationId(), "the first throttle, outside any request");
    assertNull(alice.get(1).correlationId(), "flushAudit");
    assertNull(alice.get(2).correlationId(), "publishDueAudit");
    assertEquals("c-admin", alice.get(3).correlationId(),
        "a refusal a second after the previous event publishes its own event under its request's id");
    assertNull(alice.get(4).correlationId(), "purgeOldEvents");
  }

  @Test
  @DisplayName("RF11 of 00.84.20: the aggregate event, which stands for refusals of many keys, carries no correlation id")
  void aggregateEventCarriesNoCorrelationId() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    SettableClock clock = new SettableClock(T0);
    InMemoryRateLimitPolicy policy = policy(new StoreBackedJCustosAuditService(store), clock);
    int bound = RefusalAuditThrottle.MAX_TRACKED_KEYS;
    List<RateLimitKey> keys = new ArrayList<>();
    for (int i = 0; i <= bound; i++) {
      RateLimitKey key = new RateLimitKey(TenantId.DEFAULT, "ip:10.1." + (i / 256) + "." + (i % 256));
      keys.add(key);
      exhaust(policy, key);
    }
    clock.set(T0.plusMillis(1));
    for (int i = 0; i < bound; i++) {
      throttle(policy, keys.get(i), 1);
    }
    assertInstanceOf(RateLimitDecision.Throttled.class, tryAcquireIn("c-last", policy, keys.get(bound)));

    List<AuditEnvelope> aggregated =
        envelopes(store, InMemoryRateLimitPolicy.UNTRACKED_KEYS_AUDIT_SCOPE);
    assertEquals(1, aggregated.size(), "the key beyond the bound is counted in the aggregate");
    assertNull(aggregated.getFirst().correlationId(),
        "the aggregate is not the event of the request that happens to publish it");
  }
}
