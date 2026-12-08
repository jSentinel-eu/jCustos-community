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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.ratelimiting.InMemoryRateLimitPolicyRetryAfterTest.MutableClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB10 (CWE-799, CWE-693): two policies with different windows over one store and one key keep
 * buckets of their own. Until 00.84.30 they shared one bucket, and the shorter window dropped
 * the events of the longer one: 515 instead of 100 admissions an hour.
 */
@DisplayName("InMemoryRateLimitPolicy - policies sharing a store (SB10)")
class InMemoryRateLimitPolicySharedStoreTest {

  private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
  private static final RateLimitKey KEY =
      new RateLimitKey(new TenantId("acme"), "ip:203.0.113.7");
  private static final Duration MINUTE = Duration.ofMinutes(1);
  private static final Duration HOUR = Duration.ofHours(1);

  @Test
  @DisplayName("burst limit first: one request every 7 s for an hour admits 100, not 515")
  void hourlyLimitHoldsBehindTheMinuteLimit() {
    assertEquals(100, admittedInOneHour(true));
  }

  @Test
  @DisplayName("long-term limit first: one request every 7 s for an hour admits 100, not 515")
  void hourlyLimitHoldsInFrontOfTheMinuteLimit() {
    assertEquals(100, admittedInOneHour(false));
  }

  /** A request is admitted when both policies allow it; both are asked every time. */
  private static int admittedInOneHour(boolean minuteFirst) {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy minute = policy(store, clock, 20, MINUTE);
    InMemoryRateLimitPolicy hour = policy(store, clock, 100, HOUR);
    int admitted = 0;
    for (Instant at = T0; at.isBefore(T0.plus(HOUR)); at = at.plusSeconds(7)) {
      clock.set(at);
      RateLimitDecision first = (minuteFirst ? minute : hour).tryAcquire(KEY);
      RateLimitDecision second = (minuteFirst ? hour : minute).tryAcquire(KEY);
      if (first instanceof RateLimitDecision.Allowed && second instanceof RateLimitDecision.Allowed) {
        admitted++;
      }
    }
    return admitted;
  }

  @Test
  @DisplayName("a burst of 30 at one instant: the minute policy admits 20, not 10")
  void burstLimitIsNotHalved() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy minute = policy(store, clock, 20, MINUTE);
    InMemoryRateLimitPolicy hour = policy(store, clock, 100, HOUR);
    int admittedByMinute = 0;
    for (int i = 0; i < 30; i++) {
      if (minute.tryAcquire(KEY) instanceof RateLimitDecision.Allowed) {
        admittedByMinute++;
      }
      hour.tryAcquire(KEY);
    }
    assertEquals(20, admittedByMinute);
    assertEquals(30, store.countSince(hour.storeKey(KEY), T0.minus(HOUR)),
        "the hour policy counted every request once");
  }

  @Test
  @DisplayName("reset of one policy leaves the count of the other as it was")
  void resetActsOnItsOwnPolicyOnly() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy minute = policy(store, clock, 20, MINUTE);
    InMemoryRateLimitPolicy hour = policy(store, clock, 100, HOUR);
    for (int i = 0; i < 5; i++) {
      minute.tryAcquire(KEY);
      hour.tryAcquire(KEY);
    }

    minute.reset(KEY);

    assertEquals(1, minute.tryAcquire(KEY).eventsInWindow(), "the minute policy starts afresh");
    assertEquals(6, hour.tryAcquire(KEY).eventsInWindow(), "the hour policy kept its five events");
  }

  @Test
  @DisplayName("a block of one escalating policy does not refuse the other")
  void blockActsOnItsOwnPolicyOnly() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy minute = new InMemoryRateLimitPolicy(store, new CollectingAudit(), 2,
        MINUTE, clock, new RateLimitEscalation(1, Duration.ofMinutes(5), Duration.ofMinutes(10)));
    InMemoryRateLimitPolicy hour = new InMemoryRateLimitPolicy(store, new CollectingAudit(), 100,
        HOUR, clock, new RateLimitEscalation(3, Duration.ofHours(1), Duration.ofHours(1)));

    assertInstanceOf(RateLimitDecision.Allowed.class, minute.tryAcquire(KEY));
    assertInstanceOf(RateLimitDecision.Allowed.class, minute.tryAcquire(KEY));
    assertInstanceOf(RateLimitDecision.Blocked.class, minute.tryAcquire(KEY),
        "the first throttle of the minute policy blocks");

    RateLimitDecision.Allowed allowed = assertInstanceOf(RateLimitDecision.Allowed.class,
        hour.tryAcquire(KEY), "the hour policy reads no block of the minute policy");
    assertEquals(1, allowed.eventsInWindow());
    assertEquals(Optional.empty(), store.blockedUntil(hour.storeKey(KEY)));
    assertEquals(Optional.of(T0.plus(Duration.ofMinutes(10))),
        store.blockedUntil(minute.storeKey(KEY)));
    assertInstanceOf(RateLimitDecision.Blocked.class, minute.tryAcquire(KEY));

    hour.reset(KEY);
    assertInstanceOf(RateLimitDecision.Blocked.class, minute.tryAcquire(KEY),
        "a reset of the hour policy does not lift the block of the minute policy");
  }

  @Test
  @DisplayName("two instances with the same configuration still count together")
  void sameConfigurationSharesItsBuckets() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy nodeA = policy(store, clock, 3, MINUTE);
    InMemoryRateLimitPolicy nodeB = policy(store, clock, 3, MINUTE);
    assertEquals(nodeA.bucketNamespace(), nodeB.bucketNamespace());
    int admitted = 0;
    for (int i = 0; i < 6; i++) {
      if ((i % 2 == 0 ? nodeA : nodeB).tryAcquire(KEY) instanceof RateLimitDecision.Allowed) {
        admitted++;
      }
    }
    assertEquals(3, admitted, "the limit holds once across both instances");
  }

  @Test
  @DisplayName("withPolicyId separates two policies with the same configuration")
  void policyIdSeparatesTheSameConfiguration() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy login = policy(store, clock, 2, MINUTE).withPolicyId("login");
    InMemoryRateLimitPolicy api = policy(store, clock, 2, MINUTE).withPolicyId("api");
    assertEquals("#p:id:login|", login.bucketNamespace());
    assertEquals(Optional.of("login"), login.policyId());
    assertEquals(Optional.empty(), policy(store, clock, 2, MINUTE).policyId());
    for (int i = 0; i < 2; i++) {
      assertInstanceOf(RateLimitDecision.Allowed.class, login.tryAcquire(KEY));
      assertInstanceOf(RateLimitDecision.Allowed.class, api.tryAcquire(KEY));
    }
    assertInstanceOf(RateLimitDecision.Throttled.class, login.tryAcquire(KEY));
    assertEquals(2, login.limit());
    assertEquals(MINUTE, login.window());

    InMemoryRateLimitPolicy base = policy(store, clock, 2, MINUTE);
    assertThrows(IllegalArgumentException.class, () -> base.withPolicyId(" "));
    assertThrows(IllegalArgumentException.class, () -> base.withPolicyId("a|b"));
    assertThrows(NullPointerException.class, () -> base.withPolicyId(null));
  }

  @Test
  @DisplayName("the namespace names the configuration; the store key keeps tenant and scope")
  void namespaceAndStoreKey() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    assertEquals("#p:20/PT1M|", policy(store, clock, 20, MINUTE).bucketNamespace());
    InMemoryRateLimitPolicy escalating = new InMemoryRateLimitPolicy(store, new CollectingAudit(),
        20, MINUTE, clock,
        new RateLimitEscalation(3, Duration.ofMinutes(5), Duration.ofMinutes(10)));
    assertEquals("#p:20/PT1M/3/PT5M/PT10M|", escalating.bucketNamespace(),
        "an escalation is part of the configuration, so its throttles are not shared either");
    RateLimitKey storeKey = escalating.storeKey(KEY);
    assertEquals(KEY.tenant(), storeKey.tenant());
    assertEquals("#p:20/PT1M/3/PT5M/PT10M|ip:203.0.113.7", storeKey.scope());
  }

  @Test
  @DisplayName("scopes that start with #p: are reserved, with and without an escalation")
  void policyScopePrefixIsReserved() {
    RateLimitKey forged = new RateLimitKey(TenantId.DEFAULT,
        InMemoryRateLimitPolicy.POLICY_SCOPE_PREFIX + "x");
    InMemoryRateLimitPolicy plain = new InMemoryRateLimitPolicy(new InMemoryRateLimitStore(),
        new CollectingAudit(), 1, MINUTE);
    InMemoryRateLimitPolicy escalating = new InMemoryRateLimitPolicy(new InMemoryRateLimitStore(),
        new CollectingAudit(), 1, MINUTE, new MutableClock(T0),
        new RateLimitEscalation(1, MINUTE, MINUTE));
    assertThrows(IllegalArgumentException.class, () -> plain.tryAcquire(forged));
    assertThrows(IllegalArgumentException.class, () -> escalating.tryAcquire(forged));
  }

  @Test
  @DisplayName("a policy without an escalation cannot write the throttle counts of an escalating one with the same id")
  void throttleScopePrefixIsReservedInEveryPolicy() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy escalating = new InMemoryRateLimitPolicy(store, new CollectingAudit(),
        1, MINUTE, clock, new RateLimitEscalation(3, MINUTE, MINUTE)).withPolicyId("shared");
    InMemoryRateLimitPolicy plain = policy(store, clock, 100, MINUTE).withPolicyId("shared");
    assertEquals(escalating.bucketNamespace(), plain.bucketNamespace(),
        "the same id shares the namespace, whatever the configuration");
    RateLimitKey forged = new RateLimitKey(KEY.tenant(),
        InMemoryRateLimitPolicy.THROTTLE_SCOPE_PREFIX + KEY.scope());

    for (int i = 0; i < 5; i++) {
      assertThrows(IllegalArgumentException.class, () -> plain.tryAcquire(forged));
    }

    assertEquals(0, store.countSince(plain.storeKey(forged), T0.minus(MINUTE)),
        "nothing was written into the escalating policy's throttle bucket");
    assertInstanceOf(RateLimitDecision.Allowed.class, escalating.tryAcquire(KEY));
    assertInstanceOf(RateLimitDecision.Throttled.class, escalating.tryAcquire(KEY),
        "a single throttle does not block: no forged throttle counts stand before it");
  }

  @Test
  @DisplayName("the audit event carries the caller's scope, without the namespace")
  void auditKeepsTheCallersScope() {
    CollectingAudit audit = new CollectingAudit();
    InMemoryRateLimitPolicy policy = new InMemoryRateLimitPolicy(new InMemoryRateLimitStore(),
        audit, 1, MINUTE, new MutableClock(T0));
    RateLimitKey alice = new RateLimitKey(TenantId.DEFAULT, "subject:alice");
    policy.tryAcquire(alice);
    assertInstanceOf(RateLimitDecision.Throttled.class, policy.tryAcquire(alice));
    assertEquals(1, audit.published.size());
    RateLimitExceeded exceeded = assertInstanceOf(RateLimitExceeded.class,
        audit.published.get(0));
    assertEquals("subject:alice", exceeded.scope());
    assertEquals("alice", exceeded.subjectId());
  }

  @Test
  @DisplayName("the purge of the minute policy keeps the events the hour policy still counts")
  void purgeActsOnItsOwnPolicyOnly() {
    InMemoryRateLimitStore store = new InMemoryRateLimitStore();
    MutableClock clock = new MutableClock(T0);
    InMemoryRateLimitPolicy minute = policy(store, clock, 20, MINUTE);
    InMemoryRateLimitPolicy hour = policy(store, clock, 100, HOUR);
    for (int i = 0; i < 4; i++) {
      minute.tryAcquire(KEY);
      hour.tryAcquire(KEY);
    }
    clock.set(T0.plus(Duration.ofMinutes(30)));

    assertEquals(4, minute.purgeOldEvents(), "the minute policy purged its own four events");
    assertEquals(4, store.countSince(hour.storeKey(KEY), T0.minus(HOUR)),
        "the hour policy kept its four");
    assertEquals(5, hour.tryAcquire(KEY).eventsInWindow());
    assertTrue(store.trackedKeyCount() >= 1);
    assertFalse(minute.storeKey(KEY).equals(hour.storeKey(KEY)));
  }

  private static InMemoryRateLimitPolicy policy(RateLimitStore store, MutableClock clock, int limit,
                                                Duration window) {
    return new InMemoryRateLimitPolicy(store, new CollectingAudit(), limit, window, clock);
  }

  /** A real in-memory audit sink. */
  private static final class CollectingAudit implements JCustosAuditService {
    final List<AuditEvent> published = new ArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      published.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(published);
    }
  }
}
