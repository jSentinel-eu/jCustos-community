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

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore.AttemptLimits;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL014 (CWE-367, CWE-307): the four attempt operations of {@link LoginAttemptStore} are abstract,
 * so a store of one's own can no longer inherit the non-atomic behaviour without noticing. The
 * behaviour of the former defaults is available as {@link LegacyLoginAttemptStore}, and the
 * store-backed policy says so through {@link StoreBackedLoginAttemptPolicy#isStoreAtomic()}.
 */
@DisplayName("SL014 - the attempt operations of LoginAttemptStore are abstract")
class LoginAttemptStoreAtomicityChoiceTest {

  private static final Instant T0 = Instant.parse("2026-12-26T09:00:00Z");
  private static final AttemptLimits LIMITS =
      new AttemptLimits(5, Duration.ofMinutes(15), Duration.ofMinutes(15), Duration.ofMinutes(1));
  private static final List<String> OPERATIONS =
      List.of("tryBeginAttempt", "completeFailure", "completeSuccess", "abandonAttempt");

  @Test
  @DisplayName("acceptance 1: tryBeginAttempt, completeFailure, completeSuccess and abandonAttempt have no default")
  void operationsAreAbstract() {
    for (String name : OPERATIONS) {
      Method method = operation(LoginAttemptStore.class, name);
      assertFalse(method.isDefault(), name + " must not be a default method");
      assertTrue(Modifier.isAbstract(method.getModifiers()), name + " must be abstract");
    }
  }

  @Test
  @DisplayName("acceptance 2: LegacyLoginAttemptStore keeps the former behaviour - sequential failures lock, nothing is reserved")
  void legacyAdapterKeepsTheFormerBehaviour() {
    CountersOnly store = new CountersOnly();
    LoginAttemptKey key = new LoginAttemptKey(TenantId.DEFAULT, "alice", "-");

    // nothing reserved: six attempts in flight are all admitted, against a threshold of five
    for (int i = 0; i < 6; i++) {
      assertFalse(store.tryBeginAttempt(key, T0, LIMITS).blocked(), "attempt " + (i + 1));
    }
    for (int i = 0; i < 5; i++) {
      store.completeFailure(key, T0, LIMITS);
    }
    assertTrue(store.tryBeginAttempt(key, T0, LIMITS).blocked(), "sequential failures still lock");
    assertTrue(store.completeSuccess(key, T0, LIMITS).blocked(), "a success does not lift a lockout it reads");
  }

  @Test
  @DisplayName("the in-memory store reserves where the adapter does not")
  void atomicStoreReserves() {
    InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore();
    LoginAttemptKey key = new LoginAttemptKey(TenantId.DEFAULT, "alice", "-");
    for (int i = 0; i < 5; i++) {
      assertFalse(store.tryBeginAttempt(key, T0, LIMITS).blocked(), "attempt " + (i + 1));
    }
    assertTrue(store.tryBeginAttempt(key, T0, LIMITS).blocked(),
        "the sixth attempt in flight is refused by a reserving store");
  }

  @Test
  @DisplayName("acceptance 3: isStoreAtomic is false for an adapter store and true for the shipped stores")
  void policyReportsTheChoice() {
    StoreBackedLoginAttemptPolicy legacy = policyOver(new CountersOnly());
    StoreBackedLoginAttemptPolicy atomic = policyOver(new InMemoryLoginAttemptStore());

    assertFalse(legacy.isStoreAtomic());
    assertTrue(atomic.isStoreAtomic());
    // the legacy store still throttles sequential guesses through the policy
    for (int i = 0; i < 5; i++) {
      LoginAttemptContext attempt = new LoginAttemptContext("alice", "192.0.2.1", null, T0);
      assertEquals(LoginAttemptDecision.allowed(), legacy.beforeAttempt(attempt));
      legacy.recordFailure(attempt);
    }
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        legacy.beforeAttempt(new LoginAttemptContext("alice", "192.0.2.1", null, T0)));
  }

  private static StoreBackedLoginAttemptPolicy policyOver(LoginAttemptStore store) {
    return new StoreBackedLoginAttemptPolicy(store, LoginAttemptConfiguration.defaults(),
        TenantId.DEFAULT, Clock.fixed(T0, ZoneOffset.UTC), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);
  }

  private static Method operation(Class<?> type, String name) {
    for (Method method : type.getDeclaredMethods()) {
      if (method.getName().equals(name)) {
        return method;
      }
    }
    throw new AssertionError("no operation " + name + " on " + type.getName());
  }

  /** A store of one's own with the counter methods only, as third parties wrote them. */
  private static final class CountersOnly extends LegacyLoginAttemptStore {
    private final InMemoryLoginAttemptStore counters = new InMemoryLoginAttemptStore();

    @Override
    public void recordFailure(LoginAttemptKey key, Instant at) {
      counters.recordFailure(key, at);
    }

    @Override
    public int failureCount(LoginAttemptKey key) {
      return counters.failureCount(key);
    }

    @Override
    public Optional<Instant> lastFailureAt(LoginAttemptKey key) {
      return counters.lastFailureAt(key);
    }

    @Override
    public void reset(LoginAttemptKey key) {
      counters.reset(key);
    }
  }
}
