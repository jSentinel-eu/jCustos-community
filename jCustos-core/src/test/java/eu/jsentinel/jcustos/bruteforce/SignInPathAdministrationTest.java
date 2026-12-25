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
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.ALICE;
import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.lock;
import static eu.jsentinel.jcustos.bruteforce.SignInPathPoliciesTest.signIn;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S3 (Architecture 6.6 and 7.1 of 00.86.00): the combined {@link LoginAttemptAdministration} of
 * {@link SignInPathPolicies} - lockouts that name their path, unlocking one path or all, the
 * audit role per path, and the defaults that keep a single-path administration unchanged.
 */
@DisplayName("S3 - combined lockout administration across sign-in paths")
class SignInPathAdministrationTest {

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

  private List<String> unlockRoles() {
    return kit.audit.events.stream().filter(RoleRevoked.class::isInstance)
        .map(RoleRevoked.class::cast).map(RoleRevoked::role).toList();
  }

  @Test
  @DisplayName("every lockout names its path; lockoutsOf lists the account on every locked path")
  void lockoutsNameTheirPath() {
    SignInPathPolicies policies = policies();
    lock(policies, SignInPath.PASSWORD);
    lock(policies, SignInPath.TOTP);
    LoginAttemptAdministration administration = policies.administration();

    assertEquals(EnumSet.allOf(SignInPath.class), administration.signInPaths());
    List<LockoutInfo> account = administration.lockoutsOf(TenantId.DEFAULT, "ALICE");
    assertEquals(List.of(SignInPath.PASSWORD, SignInPath.TOTP),
        account.stream().map(LockoutInfo::path).toList());
    assertTrue(account.stream().allMatch(info -> info.scope() == LockoutInfo.Scope.ACCOUNT
        && info.userName().equals(ALICE)));
    assertEquals(SignInPath.PASSWORD,
        administration.lockoutOf(TenantId.DEFAULT, ALICE).orElseThrow().path());
    assertEquals(SignInPath.TOTP,
        administration.lockoutOf(SignInPath.TOTP, TenantId.DEFAULT, ALICE).orElseThrow().path());
    assertEquals(Optional.empty(),
        administration.lockoutOf(SignInPath.SECURITY_KEY, TenantId.DEFAULT, ALICE));

    List<LockoutInfo> all = administration.lockouts(100);
    assertEquals(Set.of(SignInPath.PASSWORD, SignInPath.TOTP),
        Set.copyOf(all.stream().map(LockoutInfo::path).toList()));
    assertEquals(all.stream().sorted(java.util.Comparator.comparing(LockoutInfo::lockedUntil)
        .thenComparing(LockoutInfo::path)).toList(), all, "soonest end first");
    assertEquals(1, administration.lockouts(1).size());
    assertThrows(IllegalArgumentException.class, () -> administration.lockouts(0));
  }

  @Test
  @DisplayName("unlocking one path lifts that path only and is audited with its role")
  void unlockOnePath() {
    SignInPathPolicies policies = policies();
    lock(policies, SignInPath.PASSWORD);
    lock(policies, SignInPath.TOTP);
    LoginAttemptAdministration administration = policies.administration();

    UnlockOutcome outcome = administration.unlock(SignInPath.TOTP, TenantId.DEFAULT, "Alice",
        "operator").getOrThrow();

    assertEquals(Set.of(SignInPath.TOTP), outcome.paths());
    assertEquals(ALICE, outcome.userName());
    assertTrue(outcome.keysReset() >= 1, String.valueOf(outcome.keysReset()));
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, SignInPath.TOTP));
    assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(policies, SignInPath.PASSWORD),
        "the password path stays locked");
    assertEquals(List.of("jcustos:login-lockout:totp"), unlockRoles());
  }

  @Test
  @DisplayName("unlocking without a path lifts every path; each policy audits its own role")
  void unlockEveryPath() {
    SignInPathPolicies policies = policies();
    lock(policies, SignInPath.PASSWORD);
    lock(policies, SignInPath.SECURITY_KEY);
    lock(policies, SignInPath.RECOVERY_CODE);

    UnlockOutcome outcome = policies.administration()
        .unlock(TenantId.DEFAULT, ALICE, "operator").getOrThrow();

    assertEquals(EnumSet.allOf(SignInPath.class), outcome.paths());
    assertTrue(outcome.keysReset() >= 3, String.valueOf(outcome.keysReset()));
    for (SignInPath path : SignInPath.values()) {
      assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, path), path.name());
    }
    assertEquals(List.of("jcustos:login-lockout", "jcustos:login-lockout:security-key",
        "jcustos:login-lockout:totp", "jcustos:login-lockout:recovery-code",
        "jcustos:login-lockout:enrolment-link"), unlockRoles());
  }

  @Test
  @DisplayName("address unlock per path and for all paths; audited with the address role")
  void unlockAddress() {
    SignInPathPolicies policies = policies();
    LoginAttemptAdministration administration = policies.administration();

    UnlockOutcome one = administration.unlockAddress(SignInPath.SECURITY_KEY, TenantId.DEFAULT,
        "203.0.113.9", "operator").getOrThrow();
    assertEquals(Set.of(SignInPath.SECURITY_KEY), one.paths());
    assertEquals("203.0.113.9", one.address());
    UnlockOutcome all = administration.unlockAddress(TenantId.DEFAULT, "203.0.113.9", "operator")
        .getOrThrow();
    assertEquals(EnumSet.allOf(SignInPath.class), all.paths());
    assertEquals("jcustos:address-lockout:security-key", unlockRoles().getFirst());
    assertTrue(unlockRoles().contains("jcustos:address-lockout"));
  }

  @Test
  @DisplayName("missing actor and blank target are refused before any path is touched")
  void argumentsAreCheckedFirst() {
    SignInPathPolicies policies = policies();
    lock(policies, SignInPath.TOTP);
    LoginAttemptAdministration administration = policies.administration();

    assertEquals("lockout/missing-actor", administration.unlock(TenantId.DEFAULT, ALICE, null)
        .fold(ok -> "", UnlockError::code));
    assertEquals("lockout/invalid-target", administration.unlock(TenantId.DEFAULT, " ", "op")
        .fold(ok -> "", UnlockError::code));
    assertEquals("lockout/missing-actor",
        administration.unlockAddress(TenantId.DEFAULT, "203.0.113.9", " ")
            .fold(ok -> "", UnlockError::code));
    assertEquals("lockout/missing-actor",
        administration.unlock(SignInPath.TOTP, TenantId.DEFAULT, ALICE, null)
            .fold(ok -> "", UnlockError::code));
    assertTrue(unlockRoles().isEmpty());
    assertInstanceOf(SignInPathDecision.LockedOut.class, signIn(policies, SignInPath.TOTP));
  }

  @Test
  @DisplayName("a path without an administration has no lockouts and refuses an unlock")
  void pathWithoutAdministration() {
    SignInPathPolicies policies = SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
        .clock(kit.clock).auditService(kit.audit).build();
    LoginAttemptAdministration administration = policies.administration();

    assertFalse(administration.signInPaths().contains(SignInPath.PASSWORD));
    assertEquals(Optional.empty(),
        administration.lockoutOf(SignInPath.PASSWORD, TenantId.DEFAULT, ALICE));
    Result<UnlockOutcome, UnlockError> refused =
        administration.unlock(SignInPath.PASSWORD, TenantId.DEFAULT, ALICE, "operator");
    UnlockError error = refused.fold(ok -> null, e -> e);
    assertInstanceOf(UnlockError.InvalidTarget.class, error);
    assertEquals("the sign-in path password is not counted by this administration",
        error.message());
    assertInstanceOf(UnlockError.InvalidTarget.class, administration
        .unlockAddress(SignInPath.PASSWORD, TenantId.DEFAULT, "203.0.113.9", "operator")
        .fold(ok -> null, e -> e));

    SignInPathPolicies none = SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
        .path(SignInPath.SECURITY_KEY, NoopLoginAttemptPolicy.INSTANCE)
        .path(SignInPath.TOTP, NoopLoginAttemptPolicy.INSTANCE)
        .path(SignInPath.RECOVERY_CODE, NoopLoginAttemptPolicy.INSTANCE)
        .path(SignInPath.ENROLMENT_LINK, NoopLoginAttemptPolicy.INSTANCE)
        .build();
    assertTrue(none.administration().signInPaths().isEmpty());
    assertEquals("lockout/invalid-target", none.administration()
        .unlock(TenantId.DEFAULT, ALICE, "operator").fold(ok -> "", UnlockError::code));
  }

  @Test
  @DisplayName("a failing path does not stop the others; the first failure is the answer")
  void failureOnOnePath() {
    kit.register(ALICE, "correct horse battery", CredentialStatus.ACTIVE);
    // the password policy counts for tenant acme, the other paths for the default tenant
    StoreBackedLoginAttemptPolicy acme = new StoreBackedLoginAttemptPolicy(
        new InMemoryLoginAttemptStore(), LoginAttemptLimits.defaults(), TenantId.of("acme"),
        kit.clock, SubjectKeyCanonicalizer.defaults(), kit.audit);
    SignInPathPolicies policies = SignInPathPolicies.builder(acme)
        .clock(kit.clock).auditService(kit.audit)
        .signInGate(new CredentialStatusSignInGate(kit.credentials, kit.lifecycle()))
        .build();
    lock(policies, SignInPath.TOTP);

    Result<UnlockOutcome, UnlockError> result =
        policies.administration().unlock(TenantId.DEFAULT, ALICE, "operator");

    assertEquals("lockout/foreign-tenant", result.fold(ok -> "", UnlockError::code));
    assertEquals(SignInPathDecision.Admitted.INSTANCE, signIn(policies, SignInPath.TOTP),
        "the other paths were lifted all the same");
    assertEquals(4, unlockRoles().size());
  }

  @Test
  @DisplayName("lockouts(path, limit): lockouts of other paths never crowd out the asked path")
  void lockoutsOfOnePathApplyTheLimitToThatPath() {
    SignInPathPolicies policies = policies();
    // three password lockouts that end before the TOTP lockout
    for (String user : List.of("bob", "carol", "dave")) {
      for (int i = 0; i < SignInPathPoliciesTest.THRESHOLD; i++) {
        LoginAttemptContext guess = new LoginAttemptContext(user, "198.51.100." + (i + 1), null,
            CredentialTestKit.T0);
        assertTrue(policies.admit(SignInPath.PASSWORD, guess, TenantId.DEFAULT, null).admitted());
        policies.recordFailure(SignInPath.PASSWORD, guess);
      }
    }
    kit.clock.advance(java.time.Duration.ofMinutes(1));
    lock(policies, SignInPath.TOTP);
    LoginAttemptAdministration administration = policies.administration();

    assertTrue(administration.lockouts(2).stream()
        .noneMatch(info -> info.path() == SignInPath.TOTP), "the merged list is full of passwords");
    List<LockoutInfo> totp = administration.lockouts(SignInPath.TOTP, 2);
    assertEquals(1, totp.size(), totp.toString());
    assertEquals(SignInPath.TOTP, totp.getFirst().path());
    assertEquals(ALICE, totp.getFirst().userName());
    assertEquals(2, administration.lockouts(SignInPath.PASSWORD, 2).size());
    assertTrue(administration.lockouts(SignInPath.PASSWORD, 10).stream()
        .allMatch(info -> info.path() == SignInPath.PASSWORD));
    assertEquals(List.of(), administration.lockouts(SignInPath.SECURITY_KEY, 10));
    assertThrows(IllegalArgumentException.class,
        () -> administration.lockouts(SignInPath.TOTP, 0));
    assertThrows(NullPointerException.class, () -> administration.lockouts((SignInPath) null, 10));
  }

  @Test
  @DisplayName("an administration written by an application is re-tagged with its path")
  void applicationAdministrationIsTagged() {
    Instant until = CredentialTestKit.T0.plusSeconds(600);
    LockoutInfo foreign = new LockoutInfo(LockoutInfo.Scope.ACCOUNT, TenantId.DEFAULT, "bob", "",
        5, until, 0);
    ApplicationPolicy application = new ApplicationPolicy(foreign);
    SignInPathPolicies policies = SignInPathPolicies.builder(NoopLoginAttemptPolicy.INSTANCE)
        .path(SignInPath.ENROLMENT_LINK, application)
        .clock(kit.clock).auditService(kit.audit).build();
    LoginAttemptAdministration administration = policies.administration();

    assertEquals(Set.of(SignInPath.PASSWORD), application.signInPaths(),
        "the default of a single-path administration");
    assertEquals(SignInPath.ENROLMENT_LINK,
        administration.lockoutOf(SignInPath.ENROLMENT_LINK, TenantId.DEFAULT, "bob")
            .orElseThrow().path());
    assertTrue(administration.lockouts(10).contains(foreign.withPath(SignInPath.ENROLMENT_LINK)));
    assertEquals(Set.of(SignInPath.ENROLMENT_LINK), administration
        .unlock(SignInPath.ENROLMENT_LINK, TenantId.DEFAULT, "bob", "operator").getOrThrow()
        .paths());
    assertEquals(Set.of(SignInPath.ENROLMENT_LINK), administration
        .unlockAddress(SignInPath.ENROLMENT_LINK, TenantId.DEFAULT, "203.0.113.1", "operator")
        .getOrThrow().paths());
  }

  @Test
  @DisplayName("the defaults of a single-path administration answer for PASSWORD only")
  void singlePathDefaults() {
    LockoutInfo info = new LockoutInfo(LockoutInfo.Scope.ACCOUNT, TenantId.DEFAULT, "bob", "",
        5, CredentialTestKit.T0, 0);
    ApplicationPolicy application = new ApplicationPolicy(info);

    assertEquals(List.of(info), application.lockoutsOf(TenantId.DEFAULT, "bob"));
    assertEquals(Optional.of(info),
        application.lockoutOf(SignInPath.PASSWORD, TenantId.DEFAULT, "bob"));
    assertEquals(Optional.empty(), application.lockoutOf(SignInPath.TOTP, TenantId.DEFAULT, "bob"));
    assertEquals(Set.of(SignInPath.PASSWORD), application
        .unlock(SignInPath.PASSWORD, TenantId.DEFAULT, "bob", "op").getOrThrow().paths());
    assertEquals("lockout/invalid-target", application
        .unlock(SignInPath.TOTP, TenantId.DEFAULT, "bob", "op").fold(ok -> "", UnlockError::code));
    assertEquals("lockout/invalid-target", application
        .unlockAddress(SignInPath.TOTP, TenantId.DEFAULT, "203.0.113.1", "op")
        .fold(ok -> "", UnlockError::code));
    assertThrows(NullPointerException.class,
        () -> application.lockoutOf(null, TenantId.DEFAULT, "bob"));
    assertEquals(application.lockouts(10), application.lockouts(SignInPath.PASSWORD, 10));
    assertEquals(List.of(), application.lockouts(SignInPath.TOTP, 10));
    assertThrows(IllegalArgumentException.class,
        () -> application.lockouts(SignInPath.PASSWORD, 0));
  }

  @Test
  @DisplayName("LockoutInfo and UnlockOutcome: the constructors of 00.84.30 mean PASSWORD")
  void compatibleConstructors() {
    LockoutInfo info = new LockoutInfo(LockoutInfo.Scope.ADDRESS, null, null, "203.0.113.0", 3,
        CredentialTestKit.T0, 1);
    assertEquals(SignInPath.PASSWORD, info.path());
    assertEquals(SignInPath.PASSWORD, info.withPath(null).path());
    assertEquals(SignInPath.TOTP, info.withPath(SignInPath.TOTP).path());
    UnlockOutcome outcome = new UnlockOutcome(null, null, null, 2);
    assertEquals(Set.of(SignInPath.PASSWORD), outcome.paths());
    assertEquals(Set.of(SignInPath.PASSWORD),
        new UnlockOutcome(null, "", "", 0, null).paths());
    assertThrows(IllegalArgumentException.class,
        () -> new UnlockOutcome(null, "", "", 0, Set.of()));
    assertEquals(List.of(SignInPath.PASSWORD, SignInPath.TOTP), List.copyOf(
        new UnlockOutcome(null, "", "", 0, Set.of(SignInPath.TOTP, SignInPath.PASSWORD))
            .paths()), "declaration order");
    assertThrows(UnsupportedOperationException.class,
        () -> outcome.paths().add(SignInPath.TOTP));
  }

  /** A policy of an application that knows nothing of sign-in paths. */
  private static final class ApplicationPolicy
      implements LoginAttemptPolicy, LoginAttemptAdministration {

    private final LockoutInfo lockout;

    ApplicationPolicy(LockoutInfo lockout) {
      this.lockout = lockout;
    }

    @Override
    public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      return LoginAttemptDecision.allowed();
    }

    @Override
    public void recordSuccess(LoginAttemptContext context) {
      // counts nothing
    }

    @Override
    public void recordFailure(LoginAttemptContext context) {
      // counts nothing
    }

    @Override
    public Optional<LockoutInfo> lockoutOf(TenantId tenant, String userName) {
      return lockout.userName().equals(userName) ? Optional.of(lockout) : Optional.empty();
    }

    @Override
    public List<LockoutInfo> lockouts(int limit) {
      return List.of(lockout);
    }

    @Override
    public Result<UnlockOutcome, UnlockError> unlock(TenantId tenant, String userName,
                                                     String actor) {
      return Result.success(new UnlockOutcome(tenant, userName, "", 1));
    }

    @Override
    public Result<UnlockOutcome, UnlockError> unlockAddress(TenantId tenant, String address,
                                                            String actor) {
      return Result.success(new UnlockOutcome(tenant, "", address, 1));
    }
  }
}
