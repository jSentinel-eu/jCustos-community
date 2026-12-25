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
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC013 (CWE-639, CWE-668): the lockouts of one tenant. Real policies over a real
 * {@link InMemoryLoginAttemptStore}; no mocks. Until 00.86.00 the limit of the listing applied
 * before the tenant filter, so the lockouts of another tenant sharing the store crowded out the
 * tenant's own, and an address counter shared by every tenant could be lifted for any tenant.
 */
@DisplayName("SC013 - the lockouts of one tenant: listing, limit and the address counter")
class LoginAttemptAdministrationTenantListingTest {

  private static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");
  private static final TenantId ACME = TenantId.ofExternal("acme");
  private static final TenantId BETA = TenantId.ofExternal("beta");

  private static StoreBackedLoginAttemptPolicy storeBacked(LoginAttemptStore store, TenantId tenant,
                                                           Instant now) {
    return new StoreBackedLoginAttemptPolicy(store, LoginAttemptLimits.defaults(), tenant,
        Clock.fixed(now, ZoneOffset.UTC), SubjectKeyCanonicalizer.defaults(),
        NoopJCustosAuditService.INSTANCE);
  }

  private static void lock(LoginAttemptPolicy policy, TenantId tenant, String user, Instant at) {
    for (int i = 1; i <= LoginAttemptLimits.defaults().perAccount().failureThreshold(); i++) {
      LoginAttemptContext guess =
          new LoginAttemptContext(user, "198.51.100." + i, null, at, tenant);
      policy.beforeAttempt(guess);
      policy.recordFailure(guess);
    }
  }

  @Test
  @DisplayName("two bound policies over one store: acme lists its 3 lockouts although beta's 10 end sooner")
  void boundPolicyIsNotCrowdedOut() {
    InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore();
    StoreBackedLoginAttemptPolicy beta = storeBacked(store, BETA, T0);
    StoreBackedLoginAttemptPolicy acme = storeBacked(store, ACME, T0.plus(Duration.ofMinutes(1)));
    for (int i = 0; i < 10; i++) {
      lock(beta, TenantId.DEFAULT, "beta-user-" + i, T0);
    }
    for (int i = 0; i < 3; i++) {
      lock(acme, TenantId.DEFAULT, "acme-user-" + i, T0.plus(Duration.ofMinutes(1)));
    }

    List<LockoutInfo> own = acme.lockouts(3);
    assertEquals(3, own.size(), "until 00.86.00 the lockouts of beta took the limit: " + own);
    assertTrue(own.stream().allMatch(info -> info.tenant().equals(ACME)), own.toString());
    assertEquals(3, acme.lockouts(ACME, 3).size());
    assertEquals(List.of(), acme.lockouts(BETA, 10), "a bound policy lists nothing of another");
    assertEquals(10, beta.lockouts(BETA, 10).size());
    assertEquals(3, store.lockedKeys(T0.plus(Duration.ofMinutes(1)), 3, limits(), null, ACME)
        .size());
    assertTrue(acme.separatesTenants());
  }

  @Test
  @DisplayName("a default policy serving every tenant lists per tenant and lifts the address key for the default only")
  void defaultPolicyListsPerTenant() {
    InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore();
    StoreBackedLoginAttemptPolicy all = storeBacked(store, TenantId.DEFAULT, T0);
    for (int i = 0; i < 6; i++) {
      lock(all, BETA, "user-" + i, T0);
    }
    lock(all, ACME, "user-0", T0);

    List<LockoutInfo> acme = all.lockouts(ACME, 1);
    assertEquals(1, acme.size(), acme.toString());
    assertEquals(ACME, acme.getFirst().tenant());
    assertEquals(6, all.lockouts(BETA, 100).size());
    assertEquals(List.of(), all.lockouts(TenantId.DEFAULT, 100));

    assertInstanceOf(UnlockError.ForeignTenant.class,
        all.unlockAddress(ACME, "198.51.100.1", "operator").fold(ok -> null, error -> error),
        "the address key is shared by all tenants; acme may not lift it");
    assertEquals(TenantId.DEFAULT,
        all.unlockAddress(TenantId.DEFAULT, "198.51.100.1", "operator").getOrThrow().tenant());
    StoreBackedLoginAttemptPolicy bound = storeBacked(store, ACME, T0);
    assertEquals(ACME, bound.unlockAddress(ACME, "198.51.100.1", "operator").getOrThrow().tenant());
    assertInstanceOf(UnlockError.ForeignTenant.class,
        bound.unlockAddress(null, "198.51.100.1", "operator").fold(ok -> null, error -> error));
  }

  @Test
  @DisplayName("the in-memory policy lists per tenant before the limit and keeps its shared address counter to the default")
  void inMemoryListsPerTenant() {
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.defaults(), Clock.fixed(T0, ZoneOffset.UTC),
        NoopJCustosAuditService.INSTANCE);
    for (int i = 0; i < 8; i++) {
      lock(policy, BETA, "user-" + i, T0);
    }
    lock(policy, ACME, "carol", T0);

    List<LockoutInfo> acme = policy.lockouts(ACME, 1);
    assertEquals(1, acme.size(), acme.toString());
    assertEquals("carol", acme.getFirst().userName());
    assertEquals(ACME, acme.getFirst().tenant());
    assertEquals(8, policy.lockouts(BETA, 100).stream()
        .filter(info -> info.scope() == LockoutInfo.Scope.ACCOUNT).count());
    assertTrue(policy.separatesTenants());

    assertInstanceOf(UnlockError.ForeignTenant.class,
        policy.unlockAddress(ACME, "198.51.100.1", "operator").fold(ok -> null, error -> error));
    assertEquals(TenantId.DEFAULT,
        policy.unlockAddress(null, "198.51.100.1", "operator").getOrThrow().tenant(),
        "until 00.86.00 the requested tenant was reported for the shared counter");
    assertEquals(ACME, policy.unlock(ACME, "carol", "operator").getOrThrow().tenant());
  }

  @Test
  @DisplayName("the combined administration answers per tenant and separates tenants when every path does")
  void combinedAdministration() {
    InMemoryLoginAttemptPolicy password = new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.defaults(), Clock.fixed(T0, ZoneOffset.UTC),
        NoopJCustosAuditService.INSTANCE);
    SignInPathAdministration administration = new SignInPathAdministration(
        java.util.Map.of(SignInPath.PASSWORD, password));
    lock(password, ACME, "carol", T0);
    lock(password, BETA, "dave", T0);

    assertEquals(List.of("carol"), administration.lockouts(ACME, 10).stream()
        .map(LockoutInfo::userName).toList());
    assertEquals(List.of("dave"), administration.lockouts(SignInPath.PASSWORD, BETA, 10).stream()
        .map(LockoutInfo::userName).toList());
    assertEquals(List.of(), administration.lockouts(SignInPath.TOTP, BETA, 10));
    assertEquals(Set.of(SignInPath.PASSWORD), administration.signInPaths());
    assertTrue(administration.separatesTenants());
    assertEquals(false, new SignInPathAdministration(java.util.Map.of()).separatesTenants());
    assertThrows(IllegalArgumentException.class, () -> administration.lockouts(ACME, 0));
  }

  @Test
  @DisplayName("the store default asks again until it finds enough keys of the tenant")
  void storeDefaultPagesUntilEnough() {
    InMemoryLoginAttemptStore backing = new InMemoryLoginAttemptStore();
    LoginAttemptStore plain = withDefaultTenantListing(backing);
    StoreBackedLoginAttemptPolicy beta = storeBacked(backing, BETA, T0);
    StoreBackedLoginAttemptPolicy acme = storeBacked(backing, ACME, T0);
    for (int i = 0; i < 9; i++) {
      lock(beta, TenantId.DEFAULT, "beta-" + i, T0);
    }
    lock(acme, TenantId.DEFAULT, "acme-0", T0);
    lock(acme, TenantId.DEFAULT, "acme-1", T0);

    List<LoginAttemptStore.LockedKey> found = plain.lockedKeys(T0, 2, limits(), null, ACME);
    assertEquals(2, found.size(), found.toString());
    assertTrue(found.stream().allMatch(locked -> locked.key().tenant().equals(ACME)));
    assertEquals(List.of(), plain.lockedKeys(T0, 5, limits(), null, TenantId.ofExternal("none")));
  }

  private static LoginAttemptStore.AttemptLimits limits() {
    LoginAttemptConfiguration account = LoginAttemptLimits.defaults().perAccount();
    return new LoginAttemptStore.AttemptLimits(account.failureThreshold(), account.window(),
        account.initialLockout(), InMemoryLoginAttemptPolicy.ATTEMPT_RESERVATION_TTL);
  }

  /**
   * {@code backing} as a store written before 00.87.00 sees it: a JDK dynamic proxy that hands
   * every method to the real store, except the tenant overload of {@code lockedKeys}, for which it
   * runs the interface default.
   */
  private static LoginAttemptStore withDefaultTenantListing(InMemoryLoginAttemptStore backing) {
    return (LoginAttemptStore) Proxy.newProxyInstance(LoginAttemptStore.class.getClassLoader(),
        new Class<?>[] {LoginAttemptStore.class}, (proxy, method, args) -> {
          if (method.getName().equals("lockedKeys") && method.getParameterCount() == 5) {
            return InvocationHandler.invokeDefault(proxy, method, args);
          }
          try {
            return method.invoke(backing, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }
}
