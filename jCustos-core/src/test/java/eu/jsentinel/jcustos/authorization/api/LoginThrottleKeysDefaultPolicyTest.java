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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.BruteForceLimitReached;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_ADDRESS_THRESHOLD_ENV;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_ADDRESS_THRESHOLD_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_ADDRESS_WINDOW_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_GATE_WAIT_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_MAX_CONCURRENT_CHECKS_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_THRESHOLD_ENV;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.LOGIN_THRESHOLD_PROPERTY;
import static eu.jsentinel.jcustos.bruteforce.LoginAttemptConfigurationLoader.BOOTSTRAP_THRESHOLD_ENV;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB68 (CWE-684, CWE-1188): the login-throttle keys {@code security.login.attempts.*} /
 * {@code SECURITY_LOGIN_ATTEMPTS_*} reach the secure default of
 * {@link JCustosContext#loginAttemptPolicy()} and the no-argument constructors of both shipped
 * policies. Until 00.84.30 every one of them was built from
 * {@link LoginAttemptConfiguration#defaults()}: the keys had no effect and invalid values did not
 * stop anything. Real contexts, real policies, a recording audit sink; no mocks.
 */
@DisplayName("SB68 - the login-throttle keys reach the default policy and the no-argument constructors")
class LoginThrottleKeysDefaultPolicyTest {

  /** An isolated context whose default reads only {@code properties}. */
  private static JCustosContext contextWith(Map<String, String> properties,
                                            JCustosAuditService audit) {
    JCustosContext context = JCustosContext.createIsolated();
    context.useLoginAttemptConfigurationLoader(
        new LoginAttemptConfigurationLoader(properties::get, Map.<String, String>of()::get));
    context.setJCustosAuditService(audit);
    return context;
  }

  private static LoginAttemptContext attempt(String user, String address) {
    return LoginAttemptContext.now(user, address, null);
  }

  @Test
  @DisplayName("account threshold 2: the third attempt for alice is locked out")
  void accountThresholdFromTheKeys() {
    JCustosContext context = contextWith(Map.of(LOGIN_THRESHOLD_PROPERTY, "2"),
        new RecordingAudit());
    LoginAttemptPolicy policy = context.loginAttemptPolicy();
    assertInstanceOf(InMemoryLoginAttemptPolicy.class, policy);
    assertTrue(context.findLoginAttemptPolicy().isEmpty(),
        "the configured default still counts as the default, not as a registration");

    for (int i = 0; i < 2; i++) {
      LoginAttemptContext failure = attempt("alice", null);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(failure), "failure " + i);
      policy.recordFailure(failure);
    }
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(attempt("alice", null)),
        "two failures lock the account; the built-in default would allow five");
  }

  @Test
  @DisplayName("address threshold 3: a fourth account from the same address is refused, another address is not, and the lockout is audited without a user name")
  void addressCounterFromTheKeys() {
    RecordingAudit audit = new RecordingAudit();
    JCustosContext context = contextWith(Map.of(LOGIN_ADDRESS_THRESHOLD_PROPERTY, "3"), audit);
    LoginAttemptPolicy policy = context.loginAttemptPolicy();

    for (String user : List.of("u1", "u2", "u3")) {
      LoginAttemptContext failure = attempt(user, "203.0.113.7");
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(failure), user);
      policy.recordFailure(failure);
    }
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        policy.beforeAttempt(attempt("u4", "203.0.113.7")),
        "password spraying from one address is stopped");
    assertEquals(LoginAttemptDecision.allowed(), policy.peek(attempt("u4", "203.0.113.8")),
        "another address is a client of its own");

    List<BruteForceLimitReached> limitReached = audit.events.stream()
        .filter(BruteForceLimitReached.class::isInstance)
        .map(BruteForceLimitReached.class::cast)
        .toList();
    assertEquals(1, limitReached.size(), audit.events.toString());
    assertEquals("", limitReached.getFirst().username(), "the address lockout names no account");
    assertEquals("203.0.113.7", limitReached.getFirst().clientAddress());
  }

  @Test
  @DisplayName("gate with one permit: while one thread holds it, a second is deferred")
  void credentialCheckGateFromTheKeys() throws Exception {
    JCustosContext context = contextWith(Map.of(
        LOGIN_MAX_CONCURRENT_CHECKS_PROPERTY, "1",
        LOGIN_GATE_WAIT_PROPERTY, "PT0.05S"), new RecordingAudit());
    CredentialCheckGate gate = context.loginAttemptPolicy().credentialCheckGate();
    assertTrue(gate.bounded(), "the built-in default is unbounded");
    assertEquals(1, gate.maxConcurrent());

    CredentialCheckGate.Admission.Entered held =
        assertInstanceOf(CredentialCheckGate.Admission.Entered.class, gate.enter());
    ExecutorService other = Executors.newSingleThreadExecutor();
    try {
      Future<CredentialCheckGate.Admission> second = other.submit(gate::enter);
      assertInstanceOf(CredentialCheckGate.Admission.Deferred.class, second.get());
    } finally {
      held.close();
      other.shutdownNow();
    }
  }

  @Test
  @DisplayName("fail closed: an IPv6 prefix of 200, or an address window without a threshold, stops the first resolution with the key in the message")
  void invalidKeysStopTheFirstResolution() {
    JCustosContext prefix = contextWith(Map.of(
        LOGIN_ADDRESS_THRESHOLD_PROPERTY, "3",
        LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY, "200"), new RecordingAudit());
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        prefix::loginAttemptPolicy);
    assertTrue(refused.getMessage().contains(LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY),
        refused.getMessage());
    assertThrows(IllegalArgumentException.class, prefix::loginAttemptPolicy,
        "no default was cached on the way: the next resolution fails as well");

    JCustosContext window = contextWith(Map.of(LOGIN_ADDRESS_WINDOW_PROPERTY, "PT5M"),
        new RecordingAudit());
    IllegalArgumentException withoutThreshold = assertThrows(IllegalArgumentException.class,
        window::loginAttemptPolicy);
    assertTrue(withoutThreshold.getMessage().contains(LOGIN_ADDRESS_THRESHOLD_PROPERTY),
        withoutThreshold.getMessage());
  }

  @Test
  @DisplayName("without keys the default keeps the built-in limits")
  void withoutKeysNothingChanges() {
    JCustosContext context = contextWith(Map.of(), new RecordingAudit());
    InMemoryLoginAttemptPolicy policy = assertInstanceOf(InMemoryLoginAttemptPolicy.class,
        context.loginAttemptPolicy());
    assertEquals(LoginAttemptLimits.of(LoginAttemptConfiguration.defaults()), policy.limits());
  }

  @Test
  @DisplayName("the real sources: a system property reaches the default of a fresh context and both no-argument constructors")
  void systemPropertiesReachEveryDefault() {
    withProperty(LOGIN_THRESHOLD_PROPERTY, "3", () -> {
      JCustosContext context = JCustosContext.createIsolated();
      context.setJCustosAuditService(new RecordingAudit());
      InMemoryLoginAttemptPolicy resolved = assertInstanceOf(InMemoryLoginAttemptPolicy.class,
          context.loginAttemptPolicy());
      assertEquals(3, resolved.limits().perAccount().failureThreshold(), "resolver default");
      assertEquals(3, new InMemoryLoginAttemptPolicy().limits().perAccount().failureThreshold(),
          "InMemoryLoginAttemptPolicy()");
      assertEquals(3, new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore())
          .limits().perAccount().failureThreshold(), "StoreBackedLoginAttemptPolicy(store)");
      return null;
    });
  }

  @Test
  @DisplayName("fail closed for the no-argument constructors as well")
  void noArgumentConstructorsRefuseInvalidKeys() {
    withProperty(LOGIN_ADDRESS_THRESHOLD_PROPERTY, "3", () ->
        withProperty(LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY, "200", () -> {
          IllegalArgumentException inMemory = assertThrows(IllegalArgumentException.class,
              InMemoryLoginAttemptPolicy::new);
          assertTrue(inMemory.getMessage().contains(LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY),
              inMemory.getMessage());
          IllegalArgumentException storeBacked = assertThrows(IllegalArgumentException.class,
              () -> new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore()));
          assertTrue(storeBacked.getMessage().contains(LOGIN_ADDRESS_IPV6_PREFIX_PROPERTY),
              storeBacked.getMessage());
          return null;
        }));
    withProperty(LOGIN_ADDRESS_WINDOW_PROPERTY, "PT5M", () -> {
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          InMemoryLoginAttemptPolicy::new);
      assertTrue(refused.getMessage().contains(LOGIN_ADDRESS_THRESHOLD_PROPERTY),
          refused.getMessage());
      return null;
    });
  }

  @Test
  @DisplayName("loginKeysSet names the keys that are set - the property before the variable - and never a value")
  void loginKeysSetNamesKeysOnly() {
    LoginAttemptConfigurationLoader loader = new LoginAttemptConfigurationLoader(
        Map.of(LOGIN_THRESHOLD_PROPERTY, "2", LOGIN_ADDRESS_WINDOW_PROPERTY, " ")::get,
        Map.of(LOGIN_THRESHOLD_ENV, "4", LOGIN_ADDRESS_THRESHOLD_ENV, "9",
            BOOTSTRAP_THRESHOLD_ENV, "1")::get);
    assertEquals(List.of(LOGIN_THRESHOLD_PROPERTY, LOGIN_ADDRESS_THRESHOLD_ENV),
        List.copyOf(loader.loginKeysSet()), "a blank value counts as not set");
    assertEquals(List.of(BOOTSTRAP_THRESHOLD_ENV), List.copyOf(loader.bootstrapKeysSet()));
    assertTrue(new LoginAttemptConfigurationLoader(Map.<String, String>of()::get,
        Map.<String, String>of()::get).loginKeysSet().isEmpty());
  }

  /** Sets a system property for the duration of {@code body} and restores the previous value. */
  private static <T> T withProperty(String key, String value, Supplier<T> body) {
    String previous = System.getProperty(key);
    System.setProperty(key, value);
    try {
      return body.get();
    } finally {
      if (previous == null) {
        System.clearProperty(key);
      } else {
        System.setProperty(key, previous);
      }
    }
  }

  /** A real, recording audit sink. */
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
}
