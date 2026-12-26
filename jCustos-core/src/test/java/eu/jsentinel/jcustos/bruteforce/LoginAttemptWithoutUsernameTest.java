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

import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.util.CapacityBound;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL010 (CWE-645, CWE-684): an attempt without a user name has no user-name counter. It is counted
 * on the (empty name, client address) pair and on the address counter only, in both shipped
 * policies; nameless attempts from different addresses no longer share one counter, one lockout
 * and one budget of attempts in flight, and - for the store-backed policy - no longer share the
 * counter of a real account named {@code "-"}.
 */
@DisplayName("SL010 - login attempts without a user name")
class LoginAttemptWithoutUsernameTest {

  private static final Instant T0 = Instant.parse("2026-12-26T09:00:00Z");
  /** 5 failures / 15 min window / 15 min lockout. */
  private static final LoginAttemptConfiguration CONFIG = LoginAttemptConfiguration.defaults();
  private static final int THRESHOLD = CONFIG.failureThreshold();

  /** A named policy factory, so that every case runs against both shipped policies. */
  record PolicyFactory(String name, Function<Clock, LoginAttemptPolicy> factory) {
    @Override
    public String toString() {
      return name;
    }
  }

  static Stream<Arguments> policies() {
    return Stream.of(
        Arguments.of(new PolicyFactory("InMemoryLoginAttemptPolicy",
            clock -> new InMemoryLoginAttemptPolicy(CONFIG, clock, audit()))),
        Arguments.of(new PolicyFactory("StoreBackedLoginAttemptPolicy",
            clock -> new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore(), CONFIG,
                TenantId.DEFAULT, clock, SubjectKeyCanonicalizer.defaults(), audit()))));
  }

  /** Both shipped policies over a canonicaliser of the caller's choice. */
  static Stream<Arguments> policiesWithCanonicalizer() {
    BiFunction<Clock, SubjectKeyCanonicalizer, LoginAttemptPolicy> inMemory =
        (clock, canonicalizer) -> new InMemoryLoginAttemptPolicy(CONFIG, clock, audit(),
            CapacityBound.DEFAULT_MAX_ENTRIES, canonicalizer);
    BiFunction<Clock, SubjectKeyCanonicalizer, LoginAttemptPolicy> storeBacked =
        (clock, canonicalizer) -> new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore(),
            CONFIG, TenantId.DEFAULT, clock, canonicalizer, audit());
    return Stream.of(Arguments.of("InMemoryLoginAttemptPolicy", inMemory),
        Arguments.of("StoreBackedLoginAttemptPolicy", storeBacked));
  }

  private static JCustosAuditService audit() {
    return new CompositeAuditService(new RingBufferAuditSink(1_000));
  }

  private static Clock fixed() {
    return Clock.fixed(T0, ZoneOffset.UTC);
  }

  private static LoginAttemptContext ctx(String user, String address) {
    return new LoginAttemptContext(user, address, null, T0);
  }

  private static void fail(LoginAttemptPolicy policy, String user, String address) {
    LoginAttemptContext attempt = ctx(user, address);
    assertInstanceOf(LoginAttemptDecision.Allowed.class, policy.beforeAttempt(attempt),
        "attempt of " + user + " from " + address + " was refused");
    policy.recordFailure(attempt);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("acceptance 1: five nameless failures from five addresses lock no sixth address")
  void namelessFailuresFromManyAddressesDoNotLockAnother(PolicyFactory factory) {
    LoginAttemptPolicy policy = factory.factory().apply(fixed());
    for (int i = 1; i <= THRESHOLD; i++) {
      fail(policy, null, "192.0.2." + i);
    }

    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx(null, "192.0.2.99")));
    // the empty name behaves like the missing one
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx("   ", "192.0.2.98")));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("acceptance 2: six nameless attempts in flight from six addresses are all admitted")
  void namelessAttemptsInFlightDoNotShareABudget(PolicyFactory factory) {
    LoginAttemptPolicy policy = factory.factory().apply(fixed());
    List<LoginAttemptDecision> decisions = new ArrayList<>();
    for (int i = 1; i <= THRESHOLD + 1; i++) {
      decisions.add(policy.beforeAttempt(ctx(null, "198.51.100." + i)));
    }

    decisions.forEach(decision ->
        assertInstanceOf(LoginAttemptDecision.Allowed.class, decision));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("acceptance 3: five nameless failures from one address still lock that pair")
  void namelessFailuresFromOneAddressLockThatPair(PolicyFactory factory) {
    LoginAttemptPolicy policy = factory.factory().apply(fixed());
    for (int i = 0; i < THRESHOLD; i++) {
      fail(policy, null, "203.0.113.7");
    }

    LoginAttemptDecision.LockedOut locked = assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(ctx(null, "203.0.113.7")));
    assertEquals(CONFIG.initialLockout(), locked.remaining());
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx(null, "203.0.113.8")));
    // a named account from the same address is not affected
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx("alice", "203.0.113.7")));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("SL010-D1: without user name and address all such attempts keep sharing one counter")
  void unattributableAttemptsStayThrottled(PolicyFactory factory) {
    LoginAttemptPolicy policy = factory.factory().apply(fixed());
    for (int i = 0; i < THRESHOLD; i++) {
      fail(policy, null, null);
    }

    assertInstanceOf(LoginAttemptDecision.LockedOut.class, policy.beforeAttempt(ctx(null, null)));
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, policy.beforeAttempt(ctx("", " ")));
    // an attempt that carries an address is counted on its own pair
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx(null, "192.0.2.50")));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("an address limit still catches a nameless spray from one address")
  void addressLimitStillCountsNamelessAttempts(PolicyFactory factory) {
    LoginAttemptLimits limits = LoginAttemptLimits.of(CONFIG).withAddressLimit(
        new LoginAttemptLimits.AddressLimit(3, CONFIG.window(), CONFIG.initialLockout(),
            CONFIG.maxLockout(), LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH));
    LoginAttemptPolicy policy = factory.name().startsWith("InMemory")
        ? new InMemoryLoginAttemptPolicy(limits, fixed(), audit())
        : new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore(), limits,
            TenantId.DEFAULT, fixed(), SubjectKeyCanonicalizer.defaults(), audit());
    for (int i = 0; i < 3; i++) {
      fail(policy, null, "192.0.2.77");
    }

    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(ctx("bob", "192.0.2.77")));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policiesWithCanonicalizer")
  @DisplayName("a blank name stays nameless with a canonicaliser that does not trim")
  void blankNameIsNamelessWithExactCanonicalizer(
      String name, BiFunction<Clock, SubjectKeyCanonicalizer, LoginAttemptPolicy> factory) {
    // SubjectKeyCanonicalizer.exact() keeps " " - without the blank rule it would be one user-name
    // counter for every blank-name attempt from every address
    LoginAttemptPolicy policy = factory.apply(fixed(), SubjectKeyCanonicalizer.exact());
    for (int i = 1; i <= THRESHOLD; i++) {
      fail(policy, " ", "192.0.2." + i);
    }

    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx(" ", "192.0.2.99")), name);
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx("\t", "192.0.2.98")), name);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policiesWithCanonicalizer")
  @DisplayName("a name the canonicaliser empties is nameless, and unlock(...) refuses it")
  void canonicallyEmptyNameIsNameless(
      String name, BiFunction<Clock, SubjectKeyCanonicalizer, LoginAttemptPolicy> factory) {
    SubjectKeyCanonicalizer dropsDigits = raw -> raw.replaceAll("[0-9]", "");
    LoginAttemptPolicy policy = factory.apply(fixed(), dropsDigits);
    for (int i = 1; i <= THRESHOLD; i++) {
      fail(policy, "1234", "198.51.100." + i);
    }

    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx("5678", "198.51.100.99")), name);
    assertInstanceOf(UnlockError.InvalidTarget.class,
        ((LoginAttemptAdministration) policy).unlock(TenantId.DEFAULT, "1234", "admin")
            .fold(ok -> null, e -> e), name);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policies")
  @DisplayName("unlockAddress lifts the locked pair of the nameless attempts from that address")
  void unlockAddressLiftsTheNamelessPair(PolicyFactory factory) {
    LoginAttemptPolicy policy = factory.factory().apply(fixed());
    for (int i = 0; i < THRESHOLD; i++) {
      fail(policy, null, "203.0.113.9");
    }
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(ctx(null, "203.0.113.9")));

    UnlockOutcome outcome = ((LoginAttemptAdministration) policy)
        .unlockAddress(TenantId.DEFAULT, "203.0.113.9", "admin").getOrThrow();

    assertEquals(1, outcome.keysReset(), factory.name());
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx(null, "203.0.113.9")), factory.name());
  }

  @Test
  @DisplayName("acceptance 4: nameless failures and the account \"-\" no longer share a counter")
  void namelessAttemptsDoNotShareTheCounterOfAccountDash() {
    StoreBackedLoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(
        new InMemoryLoginAttemptStore(), CONFIG, TenantId.DEFAULT, fixed(),
        SubjectKeyCanonicalizer.defaults(), audit());
    for (int i = 1; i <= THRESHOLD; i++) {
      fail(policy, "", "192.0.2." + i);
    }
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx("-", "192.0.2.200")));
    policy.abandonAttempt(ctx("-", "192.0.2.200"));
    assertTrue(policy.lockoutOf(TenantId.DEFAULT, "-").isEmpty());

    for (int i = 1; i <= THRESHOLD; i++) {
      fail(policy, "-", "198.51.100." + i);
    }
    assertTrue(policy.lockoutOf(TenantId.DEFAULT, "-").isPresent(), "the account '-' locks");
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        policy.beforeAttempt(ctx(null, "198.51.100.200")));
  }

  @Test
  @DisplayName("the store-backed policy writes no account key for a nameless attempt")
  void storeBackedPolicyWritesNoAccountKeyForNamelessAttempts() {
    InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore();
    StoreBackedLoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store, CONFIG,
        TenantId.DEFAULT, fixed(), SubjectKeyCanonicalizer.defaults(), audit());
    fail(policy, null, "192.0.2.1");

    assertEquals(0, store.failureCount(LoginAttemptKey.forAccount(TenantId.DEFAULT, "-")));
    assertEquals(1, store.failureCount(
        new LoginAttemptKey(TenantId.DEFAULT, LoginAttemptKey.ANONYMOUS_USER_ID, "192.0.2.1")));
    assertEquals(1, store.trackedKeyCount(), "only the tuple key was written");
  }

  @Test
  @DisplayName("a locked nameless pair is reported with an empty user name")
  void lockedNamelessPairIsReportedWithAnEmptyName() {
    StoreBackedLoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(
        new InMemoryLoginAttemptStore(), CONFIG, TenantId.DEFAULT, fixed(),
        SubjectKeyCanonicalizer.defaults(), audit());
    for (int i = 0; i < THRESHOLD; i++) {
      fail(policy, null, "192.0.2.9");
    }

    List<LockoutInfo> lockouts = policy.lockouts(10);
    assertEquals(1, lockouts.size(), lockouts.toString());
    assertEquals(LockoutInfo.Scope.ACCOUNT_AT_ADDRESS, lockouts.getFirst().scope());
    assertEquals("", lockouts.getFirst().userName());
    assertEquals("192.0.2.9", lockouts.getFirst().address());
  }
}
