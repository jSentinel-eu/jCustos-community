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
package eu.jsentinel.jcustos.bruteforce;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicyTest.MutableClock;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiFunction;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL018 (CWE-778): the attempts a shipped login policy refuses in {@code beforeAttempt} - a
 * lockout, an address lockout, a threshold used up by attempts in flight, a full table - and the
 * failures a policy or store cannot count reach the audit trail as bundled
 * {@link RateLimitExceeded} events, at most one per key and second. Until 00.87.00 they left no
 * event. Real policies over a real store, a clock the test moves, a recording audit service.
 */
@DisplayName("SL018 - refused login attempts are audited, bundled per key and second")
class LoginRefusalAuditTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  /** 3 failures / 5 min window / 60 s lockout / 10 min cap. */
  private static final LoginAttemptConfiguration CONFIG = new LoginAttemptConfiguration(
      3, Duration.ofMinutes(5), Duration.ofSeconds(60), Duration.ofMinutes(10));
  private static final String ADDRESS = "192.0.2.77";

  /** Thread-safe recorder; optionally fails every publish. */
  static final class Recorder implements JCustosAuditService {
    final List<AuditEvent> events = new CopyOnWriteArrayList<>();
    volatile boolean failing;

    @Override
    public void publish(AuditEvent event) {
      if (failing) {
        throw new IllegalStateException("audit sink down\nforged line");
      }
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    List<RateLimitExceeded> scope(String scope) {
      return events.stream()
          .filter(RateLimitExceeded.class::isInstance)
          .map(RateLimitExceeded.class::cast)
          .filter(event -> event.scope().equals(scope))
          .toList();
    }

    long sum(String scope) {
      return scope(scope).stream().mapToLong(RateLimitExceeded::eventsInWindow).sum();
    }
  }

  record Factory(String name, BiFunction<Clock, Recorder, LoginAttemptPolicy> build,
                 BiFunction<Clock, Recorder, LoginAttemptPolicy> withAddressLimit) {
    @Override
    public String toString() {
      return name;
    }
  }

  static Stream<Arguments> policies() {
    LoginAttemptLimits withAddress = LoginAttemptLimits.of(CONFIG).withAddressLimit(
        new LoginAttemptLimits.AddressLimit(3, CONFIG.window(), CONFIG.initialLockout(),
            CONFIG.maxLockout(), LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH));
    return Stream.of(
        Arguments.of(new Factory("InMemoryLoginAttemptPolicy",
            (clock, audit) -> new InMemoryLoginAttemptPolicy(CONFIG, clock, audit),
            (clock, audit) -> new InMemoryLoginAttemptPolicy(withAddress, clock, audit))),
        Arguments.of(new Factory("StoreBackedLoginAttemptPolicy",
            (clock, audit) -> new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore(),
                CONFIG, TenantId.DEFAULT, clock, SubjectKeyCanonicalizer.defaults(), audit),
            (clock, audit) -> new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore(),
                withAddress, TenantId.DEFAULT, clock, SubjectKeyCanonicalizer.defaults(),
                audit))));
  }

  private static LoginAttemptContext ctx(String user, String address, Clock clock) {
    return new LoginAttemptContext(user, address, null, clock.instant());
  }

  private static void failedLogin(LoginAttemptPolicy policy, String user, String address,
                                  Clock clock) {
    LoginAttemptContext context = ctx(user, address, clock);
    assertInstanceOf(LoginAttemptDecision.Allowed.class, policy.beforeAttempt(context));
    policy.recordFailure(context);
  }

  /** 1 000 refusals within one second and one a second later: two events, 1 001 refusals. */
  private static void refuseThousandAndOneLater(LoginAttemptPolicy policy, String user,
                                                MutableClock clock) {
    for (int i = 0; i < 1_000; i++) {
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx(user, ADDRESS, clock)), "refusal " + i);
      if (i % 100 == 99) {
        clock.advance(Duration.ofMillis(90));
      }
    }
    clock.advance(Duration.ofSeconds(1));
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(ctx(user, ADDRESS, clock)));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("a lockout: 1 000 refusals within a second and one later give two events summing to 1 001")
  void lockoutRefusalsAreBundled(Factory factory) {
    MutableClock clock = new MutableClock(T0);
    Recorder audit = new Recorder();
    LoginAttemptPolicy policy = factory.build().apply(clock, audit);
    for (int i = 0; i < CONFIG.failureThreshold(); i++) {
      failedLogin(policy, "alice", ADDRESS, clock);
    }
    assertEquals(List.of(), audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT),
        "the failures themselves are no refusals");

    refuseThousandAndOneLater(policy, "alice", clock);

    List<RateLimitExceeded> events = audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT);
    assertEquals(2, events.size(), "events: " + events);
    assertEquals(1_001, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT));
    for (RateLimitExceeded event : events) {
      assertEquals("alice", event.subjectId());
      assertEquals(CONFIG.failureThreshold(), event.limit());
      assertEquals(CONFIG.window(), event.window());
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("an address lockout is audited with the address bucket as subject")
  void addressLockoutRefusalsAreBundled(Factory factory) {
    MutableClock clock = new MutableClock(T0);
    Recorder audit = new Recorder();
    LoginAttemptPolicy policy = factory.withAddressLimit().apply(clock, audit);
    for (int i = 0; i < 3; i++) {
      failedLogin(policy, "spray-" + i, ADDRESS, clock);
    }

    refuseThousandAndOneLater(policy, "bob", clock);

    List<RateLimitExceeded> events = audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT);
    assertEquals(2, events.size(), "events: " + events);
    assertEquals(1_001, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT));
    events.forEach(event -> assertEquals(ADDRESS, event.subjectId()));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("a threshold used up by attempts in flight is audited like a lockout")
  void saturationRefusalsAreBundled(Factory factory) {
    MutableClock clock = new MutableClock(T0);
    Recorder audit = new Recorder();
    LoginAttemptPolicy policy = factory.build().apply(clock, audit);
    for (int i = 0; i < CONFIG.failureThreshold(); i++) {
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          policy.beforeAttempt(ctx("carol", ADDRESS, clock)));
    }

    refuseThousandAndOneLater(policy, "carol", clock);

    assertEquals(2, audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT).size());
    assertEquals(1_001, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("a failing audit sink leaves every refusal a lockout")
  void failingSinkDoesNotChangeTheDecision(Factory factory) {
    MutableClock clock = new MutableClock(T0);
    Recorder audit = new Recorder();
    LoginAttemptPolicy policy = factory.build().apply(clock, audit);
    for (int i = 0; i < CONFIG.failureThreshold(); i++) {
      failedLogin(policy, "dave", ADDRESS, clock);
    }
    audit.failing = true;
    for (int i = 0; i < 50; i++) {
      clock.advance(Duration.ofMillis(300));
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx("dave", ADDRESS, clock)));
    }
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("held-back counts are published by the sweep of a later call and by flushRefusalAudit")
  void heldBackCountsAreSweptAndFlushed(Factory factory) {
    MutableClock clock = new MutableClock(T0);
    Recorder audit = new Recorder();
    LoginAttemptPolicy policy = factory.build().apply(clock, audit);
    for (int i = 0; i < CONFIG.failureThreshold(); i++) {
      failedLogin(policy, "erin", ADDRESS, clock);
    }
    for (int i = 0; i < 5; i++) {
      policy.beforeAttempt(ctx("erin", ADDRESS, clock));
    }
    assertEquals(1, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT), "the first at once");

    // an unrelated, allowed attempt a second later sweeps the four held back
    clock.advance(Duration.ofSeconds(1));
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx("frank", "198.51.100.9", clock)));
    assertEquals(5, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT));

    for (int i = 0; i < 3; i++) {
      policy.beforeAttempt(ctx("erin", ADDRESS, clock));
    }
    int flushed = policy instanceof InMemoryLoginAttemptPolicy inMemory
        ? inMemory.flushRefusalAudit()
        : ((StoreBackedLoginAttemptPolicy) policy).flushRefusalAudit();
    assertTrue(flushed >= 1);
    assertEquals(8, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT), "no refusal is lost");
  }

  @Test
  @DisplayName("a full table: one login:capacity event per second, whatever the number of refusals")
  void capacityRefusalsAreAggregated() {
    MutableClock clock = new MutableClock(T0);
    Recorder audit = new Recorder();
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(CONFIG, clock, audit, 2);
    for (String account : List.of("locked-0", "locked-1")) {
      for (int i = 0; i < CONFIG.failureThreshold(); i++) {
        failedLogin(policy, account, ADDRESS, clock);
      }
    }

    for (int i = 0; i < 500; i++) {
      assertInstanceOf(LoginAttemptDecision.LockedOut.class,
          policy.beforeAttempt(ctx("new-" + i, ADDRESS, clock)));
    }
    assertEquals(1, audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_CAPACITY).size());
    clock.advance(Duration.ofSeconds(1));
    policy.beforeAttempt(ctx("one-more", ADDRESS, clock));

    List<RateLimitExceeded> events = audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_CAPACITY);
    assertEquals(2, events.size(), "events: " + events);
    assertEquals(501, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_CAPACITY));
    events.forEach(event -> {
      assertEquals("", event.subjectId());
      assertEquals(2, event.limit());
    });
    assertEquals(List.of(), audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_LOCKOUT),
        "a capacity refusal is not reported as a lockout of the new key");
  }

  @Test
  @DisplayName("a failure the in-memory policy cannot count is audited as login:failure-not-recorded")
  void policyFailureNotRecordedIsAudited() {
    MutableClock clock = new MutableClock(T0);
    Recorder audit = new Recorder();
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(CONFIG, clock, audit, 2);
    for (String account : List.of("locked-0", "locked-1")) {
      for (int i = 0; i < CONFIG.failureThreshold(); i++) {
        failedLogin(policy, account, ADDRESS, clock);
      }
    }

    // a failure reported without a reservation, while the table is full of lockouts
    policy.recordFailure(ctx("late", ADDRESS, clock));
    policy.recordFailure(ctx("later", ADDRESS, clock));

    assertEquals(2, policy.unrecordedFailureCount());
    List<RateLimitExceeded> events = audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_FAILURE_NOT_RECORDED);
    assertEquals(1, events.size(), "bundled within the second: " + events);
    assertEquals(1, policy.pendingRefusalAudit());
    assertEquals(1, policy.flushRefusalAudit());
    assertEquals(2, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_FAILURE_NOT_RECORDED));
  }

  @Test
  @DisplayName("a failure InMemoryLoginAttemptStore cannot count is audited as login:failure-not-recorded")
  void storeFailureNotRecordedIsAudited() {
    Recorder audit = new Recorder();
    InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore(1, null, audit);
    LoginAttemptStore.AttemptLimits limits = new LoginAttemptStore.AttemptLimits(
        1, Duration.ofMinutes(5), Duration.ofMinutes(1), Duration.ofSeconds(30));
    LoginAttemptKey locked = LoginAttemptKey.forAccount(TenantId.DEFAULT, "locked");
    store.tryBeginAttempt(locked, T0, limits);
    store.completeFailure(locked, T0, limits);

    store.completeFailure(LoginAttemptKey.forAccount(TenantId.DEFAULT, "a"), T0, limits);
    store.completeFailure(LoginAttemptKey.forAccount(TenantId.DEFAULT, "b"), T0, limits);
    store.recordFailure(LoginAttemptKey.forAccount(TenantId.DEFAULT, "c"), T0.plusSeconds(1));

    assertEquals(3, store.unrecordedFailureCount());
    List<RateLimitExceeded> events = audit.scope(LoginAttemptPolicy.AUDIT_SCOPE_FAILURE_NOT_RECORDED);
    assertEquals(2, events.size(), "one per second: " + events);
    assertEquals(3, audit.sum(LoginAttemptPolicy.AUDIT_SCOPE_FAILURE_NOT_RECORDED));
  }
}
