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

import eu.jsentinel.jcustos.authentication.SubjectSignInGate;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC008 (CWE-307, CWE-639): the counters of the sign-in paths are keyed on the tenant of the
 * account. Two accounts of the same name in two tenants neither clear nor lock each other's
 * counter. Real policies over a real in-memory store, a mutable clock; every attempt from a
 * fresh address, so that the address counter cannot mask the result.
 */
@DisplayName("SC008 - SignInPathPolicies keys the counters on the tenant")
class SignInPathPoliciesTenantIsolationTest {

  private static final TenantId ACME = TenantId.ofExternal("acme");
  private static final TenantId EVIL = TenantId.ofExternal("evil");
  private static final SignInPath PATH = SignInPath.TOTP;
  private static final int THRESHOLD = SignInPathPolicies.defaultLimits(PATH).perAccount()
      .failureThreshold();

  /** The two shipped policies the TOTP path can run on. */
  enum Kind {
    IN_MEMORY, STORE_BACKED_DEFAULT
  }

  private final CredentialTestKit kit = new CredentialTestKit();
  private final AtomicInteger addresses = new AtomicInteger();

  private LoginAttemptPolicy policy(Kind kind) {
    return switch (kind) {
      case IN_MEMORY -> new InMemoryLoginAttemptPolicy(SignInPathPolicies.defaultLimits(PATH),
          kit.clock, kit.audit);
      case STORE_BACKED_DEFAULT -> new StoreBackedLoginAttemptPolicy(
          new InMemoryLoginAttemptStore(), SignInPathPolicies.defaultLimits(PATH),
          TenantId.DEFAULT, kit.clock, SubjectKeyCanonicalizer.defaults(), kit.audit);
    };
  }

  private SignInPathPolicies paths(LoginAttemptPolicy policy) {
    return SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy(
            LoginAttemptConfiguration.defaults(), kit.clock, kit.audit))
        .path(PATH, policy)
        .clock(kit.clock)
        .auditService(kit.audit)
        .signInGate(SubjectSignInGate.allowAll())
        .build();
  }

  private LoginAttemptContext attempt(String user) {
    int n = addresses.incrementAndGet();
    return new LoginAttemptContext(user, "198.51." + (n / 250) + "." + (n % 250 + 1), null,
        kit.clock.instant());
  }

  private void fail(SignInPathPolicies paths, TenantId tenant, String user) {
    LoginAttemptContext guess = attempt(user);
    assertEquals(SignInPathDecision.Admitted.INSTANCE,
        paths.admit(PATH, guess, tenant, SubjectId.of(user)));
    paths.recordFailure(PATH, guess, tenant, null);
  }

  private SignInPathDecision signIn(SignInPathPolicies paths, TenantId tenant, String user) {
    LoginAttemptContext rightful = attempt(user);
    SignInPathDecision admitted = paths.admit(PATH, rightful, tenant, SubjectId.of(user));
    return admitted.admitted()
        ? paths.confirmSuccess(PATH, rightful, tenant, SubjectId.of(user))
        : admitted;
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(Kind.class)
  @DisplayName("a success in another tenant does not clear the failures of the account")
  void successInOtherTenantDoesNotReset(Kind kind) {
    SignInPathPolicies paths = paths(policy(kind));
    for (int i = 0; i < THRESHOLD - 1; i++) {
      fail(paths, ACME, "alice");
    }
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(paths, EVIL, "alice"));
    fail(paths, ACME, "alice");

    assertInstanceOf(SignInPathDecision.LockedOut.class,
        paths.admit(PATH, attempt("alice"), ACME, SubjectId.of("alice")));
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(paths, EVIL, "alice"));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(Kind.class)
  @DisplayName("failures in another tenant do not lock the account; the administration sees "
      + "the lockout in its own tenant only")
  void failuresInOtherTenantDoNotLock(Kind kind) {
    SignInPathPolicies paths = paths(policy(kind));
    for (int i = 0; i < THRESHOLD; i++) {
      fail(paths, EVIL, "admin");
    }

    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(paths, ACME, "admin"));
    assertInstanceOf(LoginAttemptDecision.LockedOut.class,
        paths.peek(PATH, attempt("admin"), EVIL));
    assertInstanceOf(LoginAttemptDecision.Allowed.class,
        paths.peek(PATH, attempt("admin"), ACME));

    List<LockoutInfo> lockouts = paths.administration().lockouts(100);
    assertFalse(lockouts.isEmpty());
    assertTrue(lockouts.stream().filter(info -> info.scope() != LockoutInfo.Scope.ADDRESS)
        .allMatch(info -> EVIL.equals(info.tenant())), lockouts.toString());
    assertTrue(paths.administration().lockoutOf(PATH, ACME, "admin").isEmpty());
    assertTrue(paths.administration().lockoutOf(PATH, EVIL, "admin").isPresent());

    paths.administration().unlock(PATH, ACME, "admin", "operator");
    assertInstanceOf(SignInPathDecision.LockedOut.class,
        paths.admit(PATH, attempt("admin"), EVIL, SubjectId.of("admin")),
        "an unlock in acme must not lift the lockout in evil");
    paths.administration().unlock(PATH, EVIL, "admin", "operator");
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(paths, EVIL, "admin"));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(Kind.class)
  @DisplayName("no collision between (a/b, c) and (a, b/c)")
  void noSeparatorCollision(Kind kind) {
    SignInPathPolicies paths = paths(policy(kind));
    for (int i = 0; i < THRESHOLD; i++) {
      fail(paths, TenantId.ofExternal("a/b"), "c");
    }
    assertEquals(SignInPathDecision.Admitted.INSTANCE,
        signIn(paths, TenantId.ofExternal("a"), "b/c"));
  }

  @ParameterizedTest(name = "{0}")
  @EnumSource(Kind.class)
  @DisplayName("the default tenant behaves as before: five failures lock, the sixth is refused")
  void defaultTenantUnchanged(Kind kind) {
    SignInPathPolicies paths = paths(policy(kind));
    for (int i = 0; i < THRESHOLD; i++) {
      fail(paths, null, "alice");
    }
    assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(paths, TenantId.DEFAULT, "alice"));
  }

  @Test
  @DisplayName("an overlong tenant text is bounded in the keys (SB06/RF06)")
  void overlongTenantIsBounded() {
    InMemoryLoginAttemptPolicy policy = (InMemoryLoginAttemptPolicy) policy(Kind.IN_MEMORY);
    SignInPathPolicies paths = paths(policy);
    TenantId huge = TenantId.ofExternal("t".repeat(10_000));
    for (int i = 0; i < THRESHOLD; i++) {
      fail(paths, huge, "alice");
    }
    assertTrue(policy.longestTrackedKeyLength() <= SubjectKeyCanonicalizer.MAX_KEY_LENGTH);
    assertInstanceOf(SignInPathDecision.LockedOut.class,
        paths.admit(PATH, attempt("alice"), huge, SubjectId.of("alice")));
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(paths, ACME, "alice"));
  }

  @Test
  @DisplayName("a policy bound to acme refuses a context in evil before it writes a key")
  void boundPolicyRefusesForeignTenant() {
    InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore();
    StoreBackedLoginAttemptPolicy policy = new StoreBackedLoginAttemptPolicy(store,
        SignInPathPolicies.defaultLimits(PATH), ACME, kit.clock,
        SubjectKeyCanonicalizer.defaults(), kit.audit);
    SignInPathPolicies paths = paths(policy);

    assertThrows(IllegalArgumentException.class,
        () -> paths.admit(PATH, attempt("alice"), EVIL, SubjectId.of("alice")));
    assertEquals(0, store.failureCount(LoginAttemptKey.forAccount(EVIL, "alice")));
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(paths, ACME, "alice"));
    assertTrue(policy.lockoutOf(EVIL, "alice").isEmpty());
  }

  @Test
  @DisplayName("an argument tenant and a context tenant that differ are refused; null keeps the "
      + "context's")
  void mismatchRefused() {
    LoginAttemptContext inAcme = attempt("alice").withTenant(ACME);
    assertThrows(IllegalArgumentException.class,
        () -> SignInPathPolicies.keyedContext(inAcme, EVIL));
    assertSame(inAcme, SignInPathPolicies.keyedContext(inAcme, null));
    assertSame(inAcme, SignInPathPolicies.keyedContext(inAcme, TenantId.DEFAULT));
    assertEquals(EVIL, SignInPathPolicies.keyedContext(attempt("alice"), EVIL).tenant());
    assertEquals(TenantId.DEFAULT,
        new LoginAttemptContext("alice", null, null, kit.clock.instant(), null).tenant());
  }
}
