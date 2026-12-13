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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authentication.SubjectSignInGate;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleDecision;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S3 (WebAuthn-6, Architecture 5.9 of 00.86.00; TOTP concept A.5): separate counters per sign-in
 * path, and the administrative lock on every path. Real policies, a real in-memory credential
 * store behind a real {@link CredentialStatusSignInGate}; the only stand-in is a JDK proxy for a
 * credential store that fails.
 */
@DisplayName("S3 - SignInPathPolicies: separate counters per path, administrative lock on all")
class SignInPathPoliciesTest {

  static final String ALICE = "alice";
  static final SubjectId ALICE_ID = SubjectId.of(ALICE);
  static final int THRESHOLD = LoginAttemptConfiguration.defaults().failureThreshold();

  private final CredentialTestKit kit = new CredentialTestKit();

  private SignInPathPolicies policies() {
    kit.register(ALICE, "correct horse battery", CredentialStatus.ACTIVE);
    return SignInPathPolicies.builder(
            new InMemoryLoginAttemptPolicy(LoginAttemptConfiguration.defaults(), kit.clock,
                kit.audit))
        .clock(kit.clock)
        .auditService(kit.audit)
        .signInGate(new CredentialStatusSignInGate(kit.credentials, kit.lifecycle()))
        .build();
  }

  static LoginAttemptContext attempt(String address) {
    return new LoginAttemptContext(ALICE, address, null, CredentialTestKit.T0);
  }

  /** {@link #THRESHOLD} failures on {@code path}, each from another address. */
  static void lock(SignInPathPolicies policies, SignInPath path) {
    for (int i = 0; i < THRESHOLD; i++) {
      LoginAttemptContext guess = attempt("198.51.100." + (i + 1));
      assertEquals(SignInPathDecision.Admitted.INSTANCE,
          policies.admit(path, guess, TenantId.DEFAULT, ALICE_ID), "guess " + i + " on " + path);
      policies.recordFailure(path, guess);
    }
  }

  /** A full successful sign-in on {@code path}: admitted, credential accepted, confirmed. */
  static SignInPathDecision signIn(SignInPathPolicies policies, SignInPath path) {
    LoginAttemptContext rightful = attempt("192.0.2.10");
    SignInPathDecision admitted = policies.admit(path, rightful, TenantId.DEFAULT, ALICE_ID);
    if (!admitted.admitted()) {
      return admitted;
    }
    return policies.confirmSuccess(path, rightful, TenantId.DEFAULT, ALICE_ID);
  }

  @Nested
  @DisplayName("separate counters")
  class SeparateCounters {

    @Test
    @DisplayName("a password lockout locks neither the security key, nor TOTP, nor the recovery code")
    void passwordLockoutLocksNoOtherPath() {
      SignInPathPolicies policies = policies();
      lock(policies, SignInPath.PASSWORD);

      assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(policies, SignInPath.PASSWORD));
      for (SignInPath path : EnumSet.complementOf(EnumSet.of(SignInPath.PASSWORD))) {
        assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, path),
            "the password lockout must not lock " + path);
      }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SignInPath.class, names = "PASSWORD", mode = EnumSource.Mode.EXCLUDE)
    @DisplayName("failures on a second-factor path lock that path only")
    void failuresLockTheirOwnPathOnly(SignInPath failing) {
      SignInPathPolicies policies = policies();
      lock(policies, failing);

      SignInPathDecision refused = signIn(policies, failing);
      SignInPathDecision.LockedOut lockedOut =
          assertInstanceOf(SignInPathDecision.LockedOut.class, refused);
      assertEquals(failing, lockedOut.path());
      assertEquals(LoginAttemptConfiguration.defaults().initialLockout(), lockedOut.remaining());
      assertEquals("sign-in-path/locked-out", refused.code());
      for (SignInPath other : EnumSet.complementOf(EnumSet.of(failing))) {
        assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, other),
            failing + " failures must not lock " + other);
      }
    }

    @Test
    @DisplayName("every path has its own policy instance; the password path keeps the one given")
    void everyPathHasItsOwnInstance() {
      InMemoryLoginAttemptPolicy password = new InMemoryLoginAttemptPolicy(
          LoginAttemptConfiguration.defaults(), kit.clock, kit.audit);
      SignInPathPolicies policies = SignInPathPolicies.of(password);

      assertSame(password, policies.policy(SignInPath.PASSWORD));
      assertEquals(SignInPath.values().length, EnumSet.allOf(SignInPath.class).stream()
          .map(policies::policy).distinct().count());
      for (SignInPath path : SignInPath.values()) {
        LoginAttemptPolicy policy = policies.policy(path);
        assertEquals(Set.of(path), LoginAttemptAdministration.of(policy).orElseThrow()
            .signInPaths(), "the shipped policy is bound to " + path);
        assertSame(policy.credentialCheckGate(), policies.credentialCheckGate(path));
      }
    }

    @Test
    @DisplayName("default limits: five failures per account and an address counter of 20")
    void defaultLimits() {
      LoginAttemptLimits limits = SignInPathPolicies.defaultLimits(SignInPath.TOTP);
      assertEquals(LoginAttemptConfiguration.defaults(), limits.perAccount());
      LoginAttemptLimits.AddressLimit address = limits.perAddress().orElseThrow();
      assertEquals(SignInPathPolicies.DEFAULT_ADDRESS_FAILURE_THRESHOLD,
          address.failureThreshold());
      assertEquals(Duration.ofMinutes(15), address.window());
      assertEquals(Duration.ofMinutes(15), address.initialLockout());
      assertEquals(Duration.ofHours(4), address.maxLockout());
    }

    @Test
    @DisplayName("a failure is audited as LoginFailed with the path in the reason")
    void failureReasonNamesThePath() {
      SignInPathPolicies policies = policies();
      LoginAttemptContext guess = attempt("198.51.100.7");
      policies.admit(SignInPath.TOTP, guess, TenantId.DEFAULT, ALICE_ID);
      policies.recordFailure(SignInPath.TOTP, guess);
      policies.admit(SignInPath.TOTP, guess, TenantId.DEFAULT, ALICE_ID);
      policies.recordFailure(SignInPath.TOTP, guess, "totp: replayed code");
      policies.admit(SignInPath.TOTP, guess, TenantId.DEFAULT, ALICE_ID);
      policies.recordFailure(SignInPath.TOTP, guess, " ");

      List<String> reasons = kit.audit.events.stream()
          .filter(LoginFailed.class::isInstance).map(LoginFailed.class::cast)
          .map(LoginFailed::reason).toList();
      assertEquals(List.of("totp: credentials rejected", "totp: replayed code",
          "totp: credentials rejected"), reasons);
    }

    @Test
    @DisplayName("an abandoned attempt gives the reservation back without counting")
    void abandonDoesNotCount() {
      SignInPathPolicies policies = policies();
      for (int i = 0; i < THRESHOLD * 3; i++) {
        LoginAttemptContext attempt = attempt("198.51.100." + (i + 1));
        assertEquals(SignInPathDecision.Admitted.INSTANCE,
            policies.admit(SignInPath.SECURITY_KEY, attempt, TenantId.DEFAULT, ALICE_ID));
        policies.abandonAttempt(SignInPath.SECURITY_KEY, attempt);
      }
      assertEquals(SignInPathDecision.Admitted.INSTANCE,
          signIn(policies, SignInPath.SECURITY_KEY));
    }
  }

  @Nested
  @DisplayName("administrative lock")
  class AdministrativeLock {

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = CredentialStatus.class, names = {"LOCKED", "DISABLED", "COMPROMISED"})
    @DisplayName("LOCKED, DISABLED and COMPROMISED refuse every path")
    void administrativeLockRefusesEveryPath(CredentialStatus blocked) {
      SignInPathPolicies policies = policies();
      kit.lifecycle().transition(ALICE, CredentialStatus.ACTIVE, blocked, "admin");

      for (SignInPath path : EnumSet.complementOf(EnumSet.of(SignInPath.PASSWORD))) {
        SignInPathDecision refused = signIn(policies, path);
        assertEquals(new SignInPathDecision.AccountRefused(path), refused, path.name());
        assertEquals("sign-in-path/account-refused", refused.code());
      }
      // the password path: its credential check judges the status itself
      CredentialRecord record = kit.credentials.findByUsername(ALICE).orElseThrow();
      assertFalse(kit.lifecycle().decide(record.status())
          instanceof CredentialLifecycleDecision.Proceed,
          "the password check refuses " + blocked + " as well");
    }

    @Test
    @DisplayName("a refused account counts no failure: unlocking the account lets every path in")
    void refusalCountsNothing() {
      SignInPathPolicies policies = policies();
      kit.lifecycle().transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.LOCKED, "admin");
      for (int i = 0; i < THRESHOLD * 2; i++) {
        assertInstanceOf(SignInPathDecision.AccountRefused.class,
            signIn(policies, SignInPath.SECURITY_KEY));
      }
      kit.lifecycle().transition(ALICE, CredentialStatus.LOCKED, CredentialStatus.ACTIVE, "admin");

      assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, SignInPath.SECURITY_KEY));
    }

    @Test
    @DisplayName("a lock set while the credential is checked refuses the confirmation")
    void lockDuringTheCheckRefusesTheConfirmation() {
      SignInPathPolicies policies = policies();
      LoginAttemptContext attempt = attempt("192.0.2.10");
      assertEquals(SignInPathDecision.Admitted.INSTANCE,
          policies.admit(SignInPath.TOTP, attempt, TenantId.DEFAULT, ALICE_ID));

      kit.lifecycle().transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.LOCKED, "admin");

      assertEquals(new SignInPathDecision.AccountRefused(SignInPath.TOTP),
          policies.confirmSuccess(SignInPath.TOTP, attempt, TenantId.DEFAULT, ALICE_ID));
    }

    @Test
    @DisplayName("an unknown account is refused on every path but the password")
    void unknownAccountIsRefused() {
      SignInPathPolicies policies = policies();
      SubjectId mallory = SubjectId.of("mallory");
      LoginAttemptContext attempt = new LoginAttemptContext("mallory", "192.0.2.10", null,
          CredentialTestKit.T0);

      assertEquals(new SignInPathDecision.AccountRefused(SignInPath.SECURITY_KEY),
          policies.admit(SignInPath.SECURITY_KEY, attempt, TenantId.DEFAULT, mallory));
      assertEquals(SignInPathDecision.Admitted.INSTANCE,
          policies.admit(SignInPath.PASSWORD, attempt, TenantId.DEFAULT, null),
          "the password path is not asked: its check refuses an unknown name itself");
    }

    @Test
    @DisplayName("a gate that cannot judge refuses (fail closed) and counts no failure")
    void undecidableGateRefuses() {
      kit.register(ALICE, "correct horse battery", CredentialStatus.ACTIVE);
      CredentialStore failing = (CredentialStore) Proxy.newProxyInstance(
          CredentialStore.class.getClassLoader(), new Class<?>[] {CredentialStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("findByUsername")) {
              throw new IllegalStateException("database down");
            }
            return method.invoke(kit.credentials, args);
          });
      SignInPathPolicies policies = SignInPathPolicies.builder(
              new InMemoryLoginAttemptPolicy(LoginAttemptConfiguration.defaults(), kit.clock,
                  kit.audit))
          .clock(kit.clock)
          .auditService(kit.audit)
          .signInGate(new CredentialStatusSignInGate(failing, kit.lifecycle()))
          .build();

      for (int i = 0; i < THRESHOLD * 2; i++) {
        SignInPathDecision refused = signIn(policies, SignInPath.RECOVERY_CODE);
        assertEquals(new SignInPathDecision.AccountUndecidable(SignInPath.RECOVERY_CODE),
            refused);
        assertEquals("sign-in-path/account-undecidable", refused.code());
      }
      assertTrue(LoginAttemptAdministration.of(policies.policy(SignInPath.RECOVERY_CODE))
          .orElseThrow().lockouts(10).isEmpty(), "an undecidable account counts no failure");
    }

    @Test
    @DisplayName("a gate that throws, or answers null, refuses as undecidable")
    void misbehavingGatesRefuse() {
      SubjectSignInGate throwing = (tenant, subject) -> {
        throw new IllegalStateException("boom");
      };
      SubjectSignInGate answersNull = new SubjectSignInGate() {
        @Override
        public boolean maySignIn(TenantId tenant, SubjectId subject) {
          return true;
        }

        @Override
        public Result<Boolean, String> judge(
            TenantId tenant, SubjectId subject) {
          return null;
        }
      };
      SubjectSignInGate judgeThrows = new SubjectSignInGate() {
        @Override
        public boolean maySignIn(TenantId tenant, SubjectId subject) {
          return true;
        }

        @Override
        public Result<Boolean, String> judge(
            TenantId tenant, SubjectId subject) {
          throw new IllegalStateException("judge broke");
        }
      };
      for (SubjectSignInGate gate : List.of(throwing, answersNull, judgeThrows)) {
        SignInPathPolicies policies = SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
            .clock(kit.clock).auditService(kit.audit).signInGate(gate).build();
        assertEquals(new SignInPathDecision.AccountUndecidable(SignInPath.TOTP),
            signIn(policies, SignInPath.TOTP));
      }
    }

    @Test
    @DisplayName("allowAll is the default gate and is reported as not account-aware")
    void allowAllIsReported() {
      SignInPathPolicies plain = SignInPathPolicies.of(NoopLoginAttemptPolicy.INSTANCE);
      assertSame(SubjectSignInGate.allowAll(), plain.signInGate());
      assertFalse(plain.hasAccountAwareSignInGate());
      assertTrue(policies().hasAccountAwareSignInGate());
    }

    @Test
    @DisplayName("every path but the password needs the subject")
    void secondFactorPathsNeedTheSubject() {
      SignInPathPolicies policies = policies();
      LoginAttemptContext attempt = attempt("192.0.2.10");
      assertThrows(NullPointerException.class,
          () -> policies.admit(SignInPath.TOTP, attempt, TenantId.DEFAULT, null));
      assertThrows(NullPointerException.class,
          () -> policies.confirmSuccess(SignInPath.TOTP, attempt, TenantId.DEFAULT, null));
      assertThrows(NullPointerException.class,
          () -> policies.admit(SignInPath.TOTP, null, TenantId.DEFAULT, ALICE_ID));
      assertThrows(NullPointerException.class, () -> policies.policy(null));
    }
  }

  @Nested
  @DisplayName("builder")
  class BuilderRules {

    @Test
    @DisplayName("one policy instance for two paths is refused")
    void sharedPolicyIsRefused() {
      InMemoryLoginAttemptPolicy shared = new InMemoryLoginAttemptPolicy(
          LoginAttemptConfiguration.defaults(), kit.clock, kit.audit);
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          () -> SignInPathPolicies.builder(shared).path(SignInPath.TOTP, shared).build());
      assertTrue(refused.getMessage().contains("password and totp"), refused.getMessage());
    }

    @Test
    @DisplayName("one login-attempt store for two paths is refused")
    void sharedStoreIsRefused() {
      InMemoryLoginAttemptStore store = new InMemoryLoginAttemptStore();
      StoreBackedLoginAttemptPolicy password = new StoreBackedLoginAttemptPolicy(store,
          LoginAttemptLimits.defaults(), TenantId.DEFAULT, kit.clock,
          SubjectKeyCanonicalizer.defaults(), kit.audit);
      StoreBackedLoginAttemptPolicy key = new StoreBackedLoginAttemptPolicy(store,
          LoginAttemptLimits.defaults(), TenantId.DEFAULT, kit.clock,
          SubjectKeyCanonicalizer.defaults(), kit.audit);
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          () -> SignInPathPolicies.builder(password).path(SignInPath.SECURITY_KEY, key).build());
      assertTrue(refused.getMessage().contains("login-attempt store"), refused.getMessage());
    }

    @Test
    @DisplayName("store-backed policies over stores of their own count apart")
    void storeBackedPathsCountApart() {
      kit.register(ALICE, "correct horse battery", CredentialStatus.ACTIVE);
      StoreBackedLoginAttemptPolicy password = new StoreBackedLoginAttemptPolicy(
          new InMemoryLoginAttemptStore(), LoginAttemptLimits.defaults(), TenantId.DEFAULT,
          kit.clock, SubjectKeyCanonicalizer.defaults(), kit.audit);
      StoreBackedLoginAttemptPolicy totp = new StoreBackedLoginAttemptPolicy(
          new InMemoryLoginAttemptStore(), LoginAttemptLimits.defaults(), TenantId.DEFAULT,
          kit.clock, SubjectKeyCanonicalizer.defaults(), kit.audit);
      SignInPathPolicies policies = SignInPathPolicies.builder(password)
          .path(SignInPath.TOTP, totp)
          .signInGate(new CredentialStatusSignInGate(kit.credentials, kit.lifecycle()))
          .clock(kit.clock).auditService(kit.audit)
          .build();

      lock(policies, SignInPath.PASSWORD);

      assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(policies, SignInPath.PASSWORD));
      assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, SignInPath.TOTP));
      assertEquals(Set.of(SignInPath.TOTP),
          LoginAttemptAdministration.of(totp).orElseThrow().signInPaths());
    }

    @Test
    @DisplayName("a shipped policy bound to one path cannot be bound to another")
    void bindingIsFinal() {
      InMemoryLoginAttemptPolicy totp = new InMemoryLoginAttemptPolicy(
          LoginAttemptConfiguration.defaults(), kit.clock, kit.audit);
      SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE).path(SignInPath.TOTP, totp)
          .build();
      // binding the same path again is fine ...
      SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE).path(SignInPath.TOTP, totp)
          .build();
      // ... another path is not
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
              .path(SignInPath.RECOVERY_CODE, totp).build());
      assertTrue(refused.getMessage().contains("totp"), refused.getMessage());
      assertThrows(IllegalStateException.class,
          () -> SignInPathPolicies.builder(totp).build(), "nor back to the password");
    }

    @Test
    @DisplayName("a policy bound to the password path cannot be rebound to another path later")
    void passwordBindingIsFinal() {
      InMemoryLoginAttemptPolicy password = new InMemoryLoginAttemptPolicy(
          LoginAttemptConfiguration.defaults(), kit.clock, kit.audit);
      SignInPathPolicies first = SignInPathPolicies.builder(password)
          .clock(kit.clock).auditService(kit.audit).build();
      // binding it to the password path again is fine ...
      SignInPathPolicies.builder(password).clock(kit.clock).auditService(kit.audit).build();

      // ... but no second build may give it the TOTP path
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
              .path(SignInPath.TOTP, password).build());
      assertTrue(refused.getMessage().contains("totp"), refused.getMessage());
      assertEquals(Set.of(SignInPath.PASSWORD), password.signInPaths());

      // the password counter still locks the password path, named as such, and its unlock is
      // audited with the password role
      kit.register(ALICE, "correct horse battery", CredentialStatus.ACTIVE);
      lock(first, SignInPath.PASSWORD);
      SignInPathDecision.LockedOut lockedOut = assertInstanceOf(
          SignInPathDecision.LockedOut.class, signIn(first, SignInPath.PASSWORD));
      assertEquals(SignInPath.PASSWORD, lockedOut.path());
      assertEquals(Set.of(SignInPath.PASSWORD), first.administration()
          .unlock(SignInPath.PASSWORD, TenantId.DEFAULT, ALICE, "operator").getOrThrow().paths());
      assertEquals(List.of(LoginAttemptAdministration.AUDIT_ROLE_ACCOUNT_LOCKOUT),
          kit.audit.events.stream().filter(eu.jsentinel.jcustos.audit.RoleRevoked.class::isInstance)
              .map(eu.jsentinel.jcustos.audit.RoleRevoked.class::cast)
              .map(eu.jsentinel.jcustos.audit.RoleRevoked::role).toList());
    }

    @Test
    @DisplayName("a store-backed policy bound to the password path cannot be rebound either")
    void storeBackedPasswordBindingIsFinal() {
      StoreBackedLoginAttemptPolicy password = new StoreBackedLoginAttemptPolicy(
          new InMemoryLoginAttemptStore(), LoginAttemptLimits.defaults(), TenantId.DEFAULT,
          kit.clock, SubjectKeyCanonicalizer.defaults(), kit.audit);
      SignInPathPolicies.builder(password).clock(kit.clock).auditService(kit.audit).build();

      assertThrows(IllegalStateException.class,
          () -> SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
              .path(SignInPath.SECURITY_KEY, password).build());
      assertEquals(Set.of(SignInPath.PASSWORD), password.signInPaths());
    }

    @Test
    @DisplayName("a refused build binds none of its policies")
    void refusedBuildBindsNothing() {
      InMemoryLoginAttemptPolicy boundToTotp = new InMemoryLoginAttemptPolicy(
          LoginAttemptConfiguration.defaults(), kit.clock, kit.audit);
      SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
          .path(SignInPath.TOTP, boundToTotp).build();
      InMemoryLoginAttemptPolicy fresh = new InMemoryLoginAttemptPolicy(
          LoginAttemptConfiguration.defaults(), kit.clock, kit.audit);

      // SECURITY_KEY comes before RECOVERY_CODE: a bind-as-you-go build would bind fresh first
      assertThrows(IllegalStateException.class,
          () -> SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
              .path(SignInPath.SECURITY_KEY, fresh)
              .path(SignInPath.RECOVERY_CODE, boundToTotp)
              .build());

      assertEquals(Set.of(SignInPath.PASSWORD), fresh.signInPaths(), "fresh stayed unbound");
      SignInPathPolicies later = SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
          .path(SignInPath.ENROLMENT_LINK, fresh).build();
      assertSame(fresh, later.policy(SignInPath.ENROLMENT_LINK));
      assertEquals(Set.of(SignInPath.ENROLMENT_LINK), fresh.signInPaths());
    }

    @Test
    @DisplayName("the Noop policy may throttle several paths - it counts nothing")
    void noopMayBeShared() {
      SignInPathPolicies policies = SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
          .path(SignInPath.TOTP, NoopLoginAttemptPolicy.INSTANCE)
          .build();
      assertSame(NoopLoginAttemptPolicy.INSTANCE, policies.policy(SignInPath.TOTP));
      assertEquals(EnumSet.of(SignInPath.SECURITY_KEY, SignInPath.RECOVERY_CODE,
          SignInPath.ENROLMENT_LINK), policies.administration().signInPaths());
    }

    @Test
    @DisplayName("null arguments are refused")
    void nullsAreRefused() {
      assertThrows(NullPointerException.class, () -> SignInPathPolicies.builder(null));
      SignInPathPolicies.Builder builder = SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE);
      assertThrows(NullPointerException.class, () -> builder.path(null, NoopLoginAttemptPolicy.INSTANCE));
      assertThrows(NullPointerException.class, () -> builder.path(SignInPath.TOTP, null));
      assertThrows(NullPointerException.class, () -> builder.signInGate(null));
      assertThrows(NullPointerException.class, () -> builder.clock(null));
      assertThrows(NullPointerException.class, () -> SignInPathPolicies.defaultLimits(null));
    }
  }
}
