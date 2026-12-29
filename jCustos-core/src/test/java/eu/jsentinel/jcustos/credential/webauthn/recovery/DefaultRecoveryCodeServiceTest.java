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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.RecoveryCodeRejected;
import eu.jsentinel.jcustos.audit.RecoveryCodeUsed;
import eu.jsentinel.jcustos.audit.RecoveryCodesGenerated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialStatusSignInGate;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.limiter.KdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link DefaultRecoveryCodeService} (S8 of 00.86.00; Architecture 3.2, 4.4, 5.7, 5.9, 6.7;
 * ER07-B 3.1 rule 2). The acceptance of the work package:
 * <ul>
 *   <li>a dummy KDF run for an unknown selector (timing) - {@link Timing};</li>
 *   <li>a new generation retires the old one - {@link Generations};</li>
 *   <li>not for a hardware requirement - {@link HardwareRequirement}.</li>
 * </ul>
 * Everything over real implementations: the in-memory single-use token store, the password
 * pipeline with a counting KDF limiter, the store-backed step-up service, the security-key policy
 * evaluator, in-memory role assignments and the sign-in path policies with the credential-status
 * gate. No mocks.
 */
@DisplayName("S8 - DefaultRecoveryCodeService")
class DefaultRecoveryCodeServiceTest {

  private static final TenantId TENANT = TenantId.DEFAULT;
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SubjectId BOB = SubjectId.of("bob");
  private static final SessionId SESSION = SessionId.of(SessionRef.of("session-cookie-1"));
  private static final RoleName EDITOR = new RoleName("editor");
  private static final RoleName FINANCE = new RoleName("finance");
  private static final RoleName OFFICE = new RoleName("office");
  private static final RoleName ADMIN = new RoleName("admin");
  private static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");

  private final CredentialTestKit kit = new CredentialTestKit();
  private final RecoveryFixture.CountingLimiter kdf = new RecoveryFixture.CountingLimiter();
  private final InMemorySingleUseTokenStore<RecoveryCodeRecord> store =
      new InMemorySingleUseTokenStore<>();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), kit.audit, kit.clock);
  private final InMemoryRoleAssignmentStore roles = new InMemoryRoleAssignmentStore();
  private final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
      SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(OFFICE, Set.of(NITROKEY)),
          RoleSecurityKeyRule.requiredSecondFactor(FINANCE),
          RoleSecurityKeyRule.optional(EDITOR))));
  private RoleHierarchy hierarchy = NoopRoleHierarchy.INSTANCE;
  private final SignInPathPolicies paths;

  DefaultRecoveryCodeServiceTest() {
    kit.register("alice", "correct horse battery", CredentialStatus.ACTIVE);
    kit.register("bob", "correct horse battery", CredentialStatus.ACTIVE);
    paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy(
            LoginAttemptConfiguration.defaults(), kit.clock, kit.audit))
        .clock(kit.clock)
        .auditService(kit.audit)
        .signInGate(new CredentialStatusSignInGate(kit.credentials, kit.lifecycle()))
        .build();
    roles.setRoles(new RoleAssignmentKey(TENANT, ALICE), Set.of(EDITOR));
    roles.setRoles(new RoleAssignmentKey(TENANT, BOB), Set.of(FINANCE));
  }

  private RecoveryCodeEligibility eligibility() {
    return RecoveryCodeEligibility.byRoles(evaluator,
        (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
        () -> hierarchy);
  }

  private DefaultRecoveryCodeService service(KdfExecutionLimiter limiter, Duration floor) {
    return new DefaultRecoveryCodeService(store, RecoveryFixture.hashing(limiter, floor),
        eligibility(), stepUp, paths)
        .withClock(kit.clock)
        .withAudit(kit.audit);
  }

  private DefaultRecoveryCodeService service() {
    return service(kdf, Duration.ofMillis(1));
  }

  private void freshTotp(SubjectId subject) {
    assertTrue(stepUp.recordProof(SESSION, TENANT, subject,
        AuthenticationProof.totp(kit.clock.instant())).isSuccess());
  }

  private SessionId sessionWithProof(SubjectId subject) {
    SessionId session = SessionId.of(SessionRef.of("session-of-" + subject.value()));
    assertTrue(stepUp.recordProof(session, TENANT, subject,
        AuthenticationProof.totp(kit.clock.instant())).isSuccess());
    return session;
  }

  private static LoginAttemptContext attempt(SubjectId subject) {
    return new LoginAttemptContext(subject.value(), "198.51.100.7", "session-cookie-2",
        CredentialTestKit.T0);
  }

  private IssuedRecoveryCodes regenerate(DefaultRecoveryCodeService service, SubjectId subject) {
    freshTotp(subject);
    return service.regenerate(TENANT, subject, SESSION).getOrThrow();
  }

  private static RecoveryCodeError error(Result<?, RecoveryCodeError> result) {
    assertTrue(result.isFailure(), "expected a refusal, was " + result);
    return result.fold(ignored -> null, failure -> failure);
  }

  private <E extends AuditEvent> List<E> events(Class<E> type) {
    return kit.audit.events.stream().filter(type::isInstance).map(type::cast).toList();
  }

  private RecoveryCodeRejected.Reason lastRejection() {
    return events(RecoveryCodeRejected.class).getLast().reason();
  }

  /** The lookup keys of a generation, derived from the codes as the format derives them. */
  private static Set<String> lookupKeysOf(SubjectId subject, IssuedRecoveryCodes generation) {
    Set<String> keys = new HashSet<>();
    for (SecretValue code : generation.codes()) {
      String plain = new String(code.asChars()).replace("-", "");
      keys.add(RecoveryCodeFormat.lookupKeyOf(DefaultRecoveryCodeService.ownerOf(TENANT, subject),
          plain.substring(0, RecoveryCodeFormat.SELECTOR_LENGTH)));
    }
    return keys;
  }

  @Nested
  @DisplayName("issuing a generation")
  class Issuing {

    @Test
    @DisplayName("a new generation needs a fresh second-factor proof of the session")
    void needsAFreshProof() {
      DefaultRecoveryCodeService service = service();

      RecoveryCodeError.FreshProofRequired required = assertInstanceOf(
          RecoveryCodeError.FreshProofRequired.class,
          error(service.regenerate(TENANT, ALICE, SESSION)));
      assertEquals(StepUpRequirement.DEFAULT_MAX_AGE, required.maxAge());
      assertEquals(RecoveryCodeError.FRESH_PROOF_REQUIRED, required.code());

      assertTrue(stepUp.recordProof(SESSION, TENANT, ALICE,
          AuthenticationProof.password(kit.clock.instant())).isSuccess());
      assertInstanceOf(RecoveryCodeError.FreshProofRequired.class,
          error(service.regenerate(TENANT, ALICE, SESSION)), "a password is not enough");

      assertTrue(stepUp.recordProof(SESSION, TENANT, ALICE,
          AuthenticationProof.recoveryCode(kit.clock.instant())).isSuccess());
      assertInstanceOf(RecoveryCodeError.FreshProofRequired.class,
          error(service.regenerate(TENANT, ALICE, SESSION)),
          "a code does not issue new codes by default");

      freshTotp(ALICE);
      kit.clock.advance(StepUpRequirement.DEFAULT_MAX_AGE.plusSeconds(1));
      assertInstanceOf(RecoveryCodeError.FreshProofRequired.class,
          error(service.regenerate(TENANT, ALICE, SESSION)), "too old");
      assertEquals(0, service.remaining(TENANT, ALICE));
    }

    @Test
    @DisplayName("ten codes, shown once: the store keeps hashes only; the audit counts them")
    void tenCodesShownOnce() {
      DefaultRecoveryCodeService service = service();

      IssuedRecoveryCodes issued = regenerate(service, ALICE);

      assertEquals(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT, issued.codes().size());
      assertEquals(1, issued.generation());
      assertEquals(10, service.remaining(TENANT, ALICE));
      Set<String> distinct = new HashSet<>();
      issued.codes().forEach(code -> distinct.add(new String(code.asChars())));
      assertEquals(10, distinct.size());
      for (RecoveryCodeRecord record : store.openFor(
          DefaultRecoveryCodeService.ownerOf(TENANT, ALICE), TokenPurpose.RECOVERY_CODE,
          kit.clock.instant())) {
        for (String code : distinct) {
          assertFalse(record.encodedHash().contains(code.replace("-", "")));
          assertFalse(record.toString().contains(code));
        }
      }
      assertFalse(issued.toString().contains(distinct.iterator().next()));
      RecoveryCodesGenerated generated = events(RecoveryCodesGenerated.class).getFirst();
      assertEquals("alice", generated.subjectId());
      assertEquals(10, generated.count());
      assertEquals(1, generated.generation());

      issued.destroy();
      assertTrue(issued.codes().stream().allMatch(SecretValue::isDestroyed));
    }

    @Test
    @DisplayName("the number of codes is configurable within the policy's bounds")
    void configurableCount() {
      DefaultRecoveryCodeService five = service().withCodeCount(5);
      assertEquals(5, regenerate(five, ALICE).codes().size());
      assertThrows(IllegalArgumentException.class, () -> service().withCodeCount(0));
      assertThrows(IllegalArgumentException.class,
          () -> service().withCodeCount(SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT + 1));
      assertThrows(IllegalArgumentException.class, () -> service().withValidity(Duration.ZERO));
    }
  }

  @Nested
  @DisplayName("generations (acceptance: a new generation retires the old one)")
  class Generations {

    @Test
    @DisplayName("every code of the old generation is retired and refused; the new ones work")
    void newGenerationRetiresTheOld() {
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes first = regenerate(service, ALICE);

      IssuedRecoveryCodes second = regenerate(service, ALICE);

      assertEquals(2, second.generation());
      assertEquals(10, service.remaining(TENANT, ALICE));
      for (SecretValue old : first.codes()) {
        assertInstanceOf(RecoveryCodeError.Rejected.class,
            error(service.redeem(TENANT, ALICE, attempt(ALICE), old)));
        assertEquals(RecoveryCodeRejected.Reason.RETIRED, lastRejection());
        kit.clock.advance(Duration.ofHours(1)); // stay below the attempt limit of the path
      }
      RecoveryRedemption redeemed =
          service.redeem(TENANT, ALICE, attempt(ALICE), second.codes().getFirst()).getOrThrow();
      assertEquals(2, redeemed.generation());
      assertEquals(9, redeemed.remaining());
    }

    @Test
    @DisplayName("redeeming one code leaves the others of the generation valid; a replay is refused")
    void singleUseWithinTheGeneration() {
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes issued = regenerate(service, ALICE);

      RecoveryRedemption first =
          service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().get(0)).getOrThrow();

      assertEquals(ProofMethod.RECOVERY_CODE, first.proof().method());
      assertEquals(9, first.remaining());
      assertFalse(first.runningLow());
      RecoveryCodeUsed used = events(RecoveryCodeUsed.class).getFirst();
      assertEquals(9, used.remaining());
      assertEquals(1, used.generation());
      assertEquals(SessionRef.of("session-cookie-2"), used.sessionRef());

      assertInstanceOf(RecoveryCodeError.Rejected.class,
          error(service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().get(0))));
      assertEquals(RecoveryCodeRejected.Reason.ALREADY_USED, lastRejection());

      for (int i = 1; i < 8; i++) {
        assertTrue(service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().get(i))
            .isSuccess());
      }
      RecoveryRedemption low =
          service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().get(8)).getOrThrow();
      assertEquals(1, low.remaining());
      assertTrue(low.runningLow(), "fewer than three codes left");
    }

    @Test
    @DisplayName("open decision on the generation number: once a generation is used up, the next one starts again at generation 1")
    void generationNumberFollowsTheOpenCodes() {
      DefaultRecoveryCodeService service = service().withCodeCount(1);
      IssuedRecoveryCodes only = regenerate(service, ALICE);
      assertEquals(2, regenerate(service, ALICE).generation());
      IssuedRecoveryCodes third = regenerate(service, ALICE);
      assertEquals(3, third.generation());
      assertTrue(service.redeem(TENANT, ALICE, attempt(ALICE), third.codes().getFirst())
          .isSuccess());

      assertEquals(1, regenerate(service, ALICE).generation(),
          "no open code left: the number is informative only, the store retires");
      assertInstanceOf(RecoveryCodeError.Rejected.class,
          error(service.redeem(TENANT, ALICE, attempt(ALICE), only.codes().getFirst())));
    }

    @Test
    @DisplayName("concurrent new generations for one account leave exactly one open generation (ER07-B acceptance 2)")
    void concurrentRegeneration() throws Exception {
      DefaultRecoveryCodeService service = service();
      freshTotp(ALICE);
      int threads = 8;
      ExecutorService pool = Executors.newFixedThreadPool(threads);
      CountDownLatch start = new CountDownLatch(1);
      List<IssuedRecoveryCodes> generations = new java.util.ArrayList<>();
      try {
        List<Future<Result<IssuedRecoveryCodes, RecoveryCodeError>>> outcomes =
            new java.util.ArrayList<>();
        for (int i = 0; i < threads; i++) {
          outcomes.add(pool.submit(() -> {
            start.await();
            return service.regenerate(TENANT, ALICE, SESSION);
          }));
        }
        start.countDown();
        for (Future<Result<IssuedRecoveryCodes, RecoveryCodeError>> outcome : outcomes) {
          generations.add(outcome.get(60, TimeUnit.SECONDS).getOrThrow());
        }
      } finally {
        pool.shutdownNow();
      }

      List<RecoveryCodeRecord> open = store.openFor(
          DefaultRecoveryCodeService.ownerOf(TENANT, ALICE), TokenPurpose.RECOVERY_CODE,
          kit.clock.instant());
      assertEquals(SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT, open.size(),
          "exactly one generation of codes is open");
      Set<String> openKeys = new HashSet<>();
      open.forEach(record -> openKeys.add(record.lookupKey()));
      List<IssuedRecoveryCodes> survivors = generations.stream()
          .filter(generation -> lookupKeysOf(ALICE, generation).equals(openKeys))
          .toList();
      assertEquals(1, survivors.size(), "the open codes are one whole generation, not a mix");
      for (IssuedRecoveryCodes generation : generations) {
        boolean survivor = generation == survivors.getFirst();
        assertEquals(survivor, service.redeem(TENANT, ALICE, attempt(ALICE),
            generation.codes().getFirst()).isSuccess(),
            "only a code of the surviving generation is redeemable");
        kit.clock.advance(Duration.ofHours(1)); // stay below the attempt limit of the path
      }
    }

    @Test
    @DisplayName("retireAll (administrative reset) retires every open code")
    void retireAll() {
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes issued = regenerate(service, ALICE);

      assertEquals(10, service.retireAll(TENANT, ALICE));

      assertEquals(0, service.remaining(TENANT, ALICE));
      assertInstanceOf(RecoveryCodeError.Rejected.class,
          error(service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().getFirst())));
      assertEquals(RecoveryCodeRejected.Reason.RETIRED, lastRejection());
    }

    @Test
    @DisplayName("SC109: regenerate is throttled per account (the delay refuses since SC183); a refused request changes nothing")
    void regenerateIsThrottledPerAccount() {
      DefaultRecoveryCodeService service = service().withAbuseDetection(
          new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(), kit.audit));
      IssuedRecoveryCodes last = null;
      for (int i = 0; i < 3; i++) {
        last = regenerate(service, ALICE);
      }
      int stored = store.size();

      freshTotp(ALICE);
      RecoveryCodeError.Throttled throttled = assertInstanceOf(RecoveryCodeError.Throttled.class,
          error(service.regenerate(TENANT, ALICE, SESSION)),
          "the fourth generation within the hour is delayed, and a delay refuses (SC183)");

      assertTrue(throttled.retryAfter().isPositive());
      assertEquals(stored, store.size(), "a throttled request stores no code");
      assertEquals(10, service.remaining(TENANT, ALICE),
          "a throttled request leaves the open codes of the last generation open");
      assertTrue(service.redeem(TENANT, ALICE, attempt(ALICE), last.codes().getFirst())
          .isSuccess());
      assertTrue(service.regenerate(TENANT, BOB, sessionWithProof(BOB)).isSuccess(),
          "another account is served in the same window");
      assertEquals(3, events(RecoveryCodesGenerated.class).stream()
          .filter(event -> event.subjectId().equals(ALICE.value())).count());
    }

    @Test
    @DisplayName("SC109: without a throttle the service keeps its behaviour")
    void regenerateWithoutThrottle() {
      DefaultRecoveryCodeService service = service();
      for (int i = 0; i < 7; i++) {
        regenerate(service, ALICE);
      }
      assertEquals(10, service.remaining(TENANT, ALICE));
    }

    @Test
    @DisplayName("32 concurrent redemptions of one code: exactly one succeeds")
    void concurrentRedemption() throws Exception {
      DefaultRecoveryCodeService service = service();
      SecretValue code = regenerate(service, ALICE).codes().getFirst();
      int threads = 32;
      ExecutorService pool = Executors.newFixedThreadPool(threads);
      CountDownLatch start = new CountDownLatch(1);
      try {
        List<Future<Boolean>> outcomes = new java.util.ArrayList<>();
        for (int i = 0; i < threads; i++) {
          String address = "198.51.100." + (i + 1);
          outcomes.add(pool.submit(() -> {
            start.await();
            return service.redeem(TENANT, ALICE,
                new LoginAttemptContext("alice-" + address, address, null,
                    CredentialTestKit.T0), code).isSuccess();
          }));
        }
        start.countDown();
        int succeeded = 0;
        for (Future<Boolean> outcome : outcomes) {
          if (outcome.get(30, TimeUnit.SECONDS)) {
            succeeded++;
          }
        }
        assertEquals(1, succeeded);
      } finally {
        pool.shutdownNow();
      }
      assertEquals(9, service.remaining(TENANT, ALICE));
    }
  }

  @Nested
  @DisplayName("hardware requirement (acceptance: not for a hardware requirement)")
  class HardwareRequirement {

    @Test
    @DisplayName("an account with a hardware requirement gets no codes, even with a fresh proof")
    void noCodesForAHardwareRequirement() {
      roles.setRoles(new RoleAssignmentKey(TENANT, ALICE), Set.of(EDITOR, OFFICE));
      DefaultRecoveryCodeService service = service();
      freshTotp(ALICE);
      assertTrue(stepUp.recordProof(SESSION, TENANT, ALICE,
          AuthenticationProof.deviceBoundKey(kit.clock.instant(), true)).isSuccess());

      RecoveryCodeError refused = error(service.regenerate(TENANT, ALICE, SESSION));

      assertInstanceOf(RecoveryCodeError.NotAllowedForAccount.class, refused);
      assertEquals(RecoveryCodeError.NOT_ALLOWED, refused.code());
      assertEquals(0, service.remaining(TENANT, ALICE));
    }

    @Test
    @DisplayName("a requirement reached only through the role hierarchy counts as well")
    void requirementThroughTheHierarchy() {
      hierarchy = StaticRoleHierarchy.builder().role(ADMIN).inheritsFrom(OFFICE).build();
      roles.setRoles(new RoleAssignmentKey(TENANT, ALICE), Set.of(ADMIN));
      DefaultRecoveryCodeService service = service();

      assertInstanceOf(RecoveryCodeError.NotAllowedForAccount.class,
          error(service.regenerate(TENANT, ALICE, SESSION)));
    }

    @Test
    @DisplayName("codes issued before a hardware requirement was granted stop working at once")
    void codesStopWorkingWhenTheRequirementArrives() {
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes issued = regenerate(service, ALICE);
      roles.setRoles(new RoleAssignmentKey(TENANT, ALICE), Set.of(EDITOR, OFFICE));

      int before = kdf.leases.get();
      RecoveryCodeError refused =
          error(service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().getFirst()));

      assertInstanceOf(RecoveryCodeError.Rejected.class, refused, "the same answer as a wrong code");
      assertEquals(RecoveryCodeRejected.Reason.NOT_ALLOWED, lastRejection());
      assertEquals(before + 1, kdf.leases.get(), "the same single KDF run as a wrong code");
      assertEquals(10, service.remaining(TENANT, ALICE), "nothing was consumed");
    }

    @Test
    @DisplayName("a second-factor requirement without hardware (TOTP-1 a) keeps its codes")
    void secondFactorRequirementKeepsCodes() {
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes issued = regenerate(service, BOB);
      assertTrue(service.redeem(TENANT, BOB, attempt(BOB), issued.codes().getFirst())
          .isSuccess());
    }

    @Test
    @DisplayName("roles that cannot be read: unavailable, fail closed, nothing counted")
    void undecidableRules() {
      DefaultRecoveryCodeService service = new DefaultRecoveryCodeService(store,
          RecoveryFixture.hashing(kdf), (tenant, subject) -> {
            throw new IllegalStateException("directory down");
          }, stepUp, paths).withClock(kit.clock).withAudit(kit.audit);

      assertInstanceOf(RecoveryCodeError.Unavailable.class,
          error(service.regenerate(TENANT, ALICE, SESSION)));
      for (int i = 0; i < LoginAttemptConfiguration.defaults().failureThreshold() + 1; i++) {
        assertInstanceOf(RecoveryCodeError.Unavailable.class, error(service.redeem(TENANT,
            ALICE, attempt(ALICE), SecretValue.ofString("K7QF-3MXA-PZ9R-TW2H"))));
      }
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          paths.policy(SignInPath.RECOVERY_CODE).beforeAttempt(attempt(ALICE)),
          "an undecidable check is no failed attempt");
    }

    @Test
    @DisplayName("the eligibility refuses a hardware rule even if an evaluator says codes are allowed")
    void eligibilityIsDefensive() {
      Result<Boolean, String> office = RecoveryCodeEligibility.byRoles(evaluator,
          (tenant, subject) -> Set.of(OFFICE), () -> NoopRoleHierarchy.INSTANCE)
          .allows(TENANT, ALICE);
      assertEquals(Boolean.FALSE, office.getOrThrow());
      assertTrue(RecoveryCodeEligibility.byRoles(evaluator, (tenant, subject) -> null,
          () -> NoopRoleHierarchy.INSTANCE).allows(TENANT, ALICE).isFailure());
      assertEquals(Boolean.TRUE, RecoveryCodeEligibility.byRoles(evaluator, roles)
          .allows(TENANT, ALICE).getOrThrow());
    }
  }

  @Nested
  @DisplayName("timing (acceptance: a dummy KDF run for an unknown selector)")
  class Timing {

    private final Duration floor = Duration.ofMillis(60);

    private long millisOf(Supplier<Result<RecoveryRedemption, RecoveryCodeError>> redemption) {
      long start = System.nanoTime();
      assertTrue(redemption.get().isFailure());
      return Duration.ofNanos(System.nanoTime() - start).toMillis();
    }

    @Test
    @DisplayName("an unknown selector, a wrong code and an account without codes cost one KDF run each")
    void oneKdfRunForEveryWellFormedCode() {
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes issued = regenerate(service, ALICE);
      String known = new String(issued.codes().getFirst().asChars());
      String wrongSecret = known.substring(0, 5) + (known.charAt(5) == 'A' ? 'B' : 'A')
          + known.substring(6);
      SecretValue unknownSelector = SecretValue.ofString("ZZZZ-ZZZZ-ZZZZ-ZZZ0");

      int before = kdf.leases.get();
      error(service.redeem(TENANT, ALICE, attempt(ALICE), unknownSelector));
      assertEquals(before + 1, kdf.leases.get(), "unknown selector: one dummy KDF run");
      assertEquals(RecoveryCodeRejected.Reason.UNKNOWN_CODE, lastRejection());

      error(service.redeem(TENANT, ALICE, attempt(ALICE), SecretValue.ofString(wrongSecret)));
      assertEquals(before + 2, kdf.leases.get(), "known selector, wrong secret: one KDF run");
      assertEquals(RecoveryCodeRejected.Reason.UNKNOWN_CODE, lastRejection());

      error(service.redeem(TENANT, BOB, attempt(BOB), SecretValue.ofString(known)));
      assertEquals(before + 3, kdf.leases.get(),
          "alice's code presented for bob, who holds none: one dummy KDF run");

      error(service.redeem(TENANT, ALICE, attempt(ALICE), SecretValue.ofString("not a code")));
      assertEquals(before + 3, kdf.leases.get(), "a malformed code costs no KDF on any path");
      assertEquals(RecoveryCodeRejected.Reason.MALFORMED, lastRejection());
    }

    @Test
    @DisplayName("with a verification floor, an unknown selector takes as long as a known one")
    void unknownSelectorIsPaddedLikeAKnownOne() {
      DefaultRecoveryCodeService service = service(kdf, floor);
      IssuedRecoveryCodes issued = regenerate(service, ALICE);
      String known = new String(issued.codes().getFirst().asChars());
      String wrongSecret = known.substring(0, 5) + (known.charAt(5) == 'A' ? 'B' : 'A')
          + known.substring(6);
      // warm-up, then measure
      service.redeem(TENANT, BOB, attempt(BOB), SecretValue.ofString("ZZZZ-ZZZZ-ZZZZ-ZZZ0"));

      long unknown = millisOf(() -> service.redeem(TENANT, BOB, attempt(BOB),
          SecretValue.ofString("ZZZZ-ZZZZ-ZZZZ-ZZZ1")));
      long wrong = millisOf(() -> service.redeem(TENANT, ALICE, attempt(ALICE),
          SecretValue.ofString(wrongSecret)));

      assertTrue(unknown >= floor.toMillis(), "unknown selector padded: " + unknown + " ms");
      assertTrue(wrong >= floor.toMillis(), "wrong secret padded: " + wrong + " ms");
    }

    @Test
    @DisplayName("with a verification floor, an unknown account takes as long as a wrong code (CWE-208)")
    void unknownAccountIsPaddedLikeAWrongCode() {
      DefaultRecoveryCodeService service = service(kdf, floor);
      SubjectId mallory = SubjectId.of("mallory");
      // warm-up, then measure
      service.redeem(TENANT, mallory, attempt(mallory), SecretValue.ofString("ZZZZ-ZZZZ-ZZZZ-ZZZ0"));

      long unknownAccount = millisOf(() -> service.redeem(TENANT, mallory, attempt(mallory),
          SecretValue.ofString("ZZZZ-ZZZZ-ZZZZ-ZZZ1")));

      assertTrue(unknownAccount >= floor.toMillis(),
          "unknown account padded: " + unknownAccount + " ms");
    }
  }

  @Nested
  @DisplayName("the recovery-code path and its own counter")
  class OwnCounter {

    @Test
    @DisplayName("wrong codes lock the recovery-code path only; the password and TOTP paths stay open")
    void ownCounter() {
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes issued = regenerate(service, ALICE);
      int threshold = LoginAttemptConfiguration.defaults().failureThreshold();
      for (int i = 0; i < threshold; i++) {
        error(service.redeem(TENANT, ALICE, attempt(ALICE),
            SecretValue.ofString("ZZZZ-ZZZZ-ZZZZ-ZZZ" + i)));
      }
      int leases = kdf.leases.get();

      RecoveryCodeError.Throttled throttled = assertInstanceOf(RecoveryCodeError.Throttled.class,
          error(service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().getFirst())));

      assertTrue(throttled.retryAfter().compareTo(Duration.ZERO) > 0);
      assertEquals(leases, kdf.leases.get(), "a locked path checks nothing");
      assertEquals(RecoveryCodeRejected.Reason.THROTTLED, lastRejection());
      assertEquals(10, service.remaining(TENANT, ALICE));
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          paths.policy(SignInPath.PASSWORD).beforeAttempt(attempt(ALICE)));
      paths.policy(SignInPath.PASSWORD).abandonAttempt(attempt(ALICE));
      assertInstanceOf(LoginAttemptDecision.Allowed.class,
          paths.policy(SignInPath.TOTP).beforeAttempt(attempt(ALICE)));
      paths.policy(SignInPath.TOTP).abandonAttempt(attempt(ALICE));
    }

    @Test
    @DisplayName("an administratively locked account is refused on the recovery-code path; nothing consumed")
    void lockedAccount() {
      SubjectId carol = SubjectId.of("carol");
      kit.register("carol", "correct horse battery", CredentialStatus.LOCKED);
      DefaultRecoveryCodeService service = service();
      IssuedRecoveryCodes issued = regenerate(service, carol);
      int before = kdf.leases.get();

      assertInstanceOf(RecoveryCodeError.Rejected.class,
          error(service.redeem(TENANT, carol, attempt(carol), issued.codes().getFirst())));
      assertEquals(before + 1, kdf.leases.get(),
          "a locked account costs the same single KDF run as a wrong code (CWE-208)");
      assertEquals(RecoveryCodeRejected.Reason.ACCOUNT_REFUSED, lastRejection());
      assertEquals(10, service.remaining(TENANT, carol));
    }

    @Test
    @DisplayName("an unknown account: the same Rejected, one dummy KDF run, audited; no oracle (CWE-204)")
    void unknownAccount() {
      SubjectId mallory = SubjectId.of("mallory");
      DefaultRecoveryCodeService service = service();
      int before = kdf.leases.get();

      assertInstanceOf(RecoveryCodeError.Rejected.class, error(service.redeem(TENANT, mallory,
          attempt(mallory), SecretValue.ofString("K7QF-3MXA-PZ9R-TW2H"))));

      assertEquals(before + 1, kdf.leases.get(), "one dummy KDF run, as for a wrong code");
      RecoveryCodeRejected rejected = events(RecoveryCodeRejected.class).getLast();
      assertEquals(RecoveryCodeRejected.Reason.ACCOUNT_REFUSED, rejected.reason());
      assertEquals("mallory", rejected.subjectId());
      assertInstanceOf(RecoveryCodeError.Rejected.class, error(service.redeem(TENANT, mallory,
          attempt(mallory), SecretValue.ofString("not a code"))));
      assertEquals(before + 1, kdf.leases.get(), "a malformed code costs no KDF here either");
    }

    @Test
    @DisplayName("a counter that fails to confirm gives the attempt back: exactly one report per attempt")
    void failingConfirmationGivesTheAttemptBack() {
      InMemoryLoginAttemptPolicy real = new InMemoryLoginAttemptPolicy(
          LoginAttemptConfiguration.defaults(), kit.clock, kit.audit);
      LoginAttemptPolicy failingConfirm = (LoginAttemptPolicy) Proxy.newProxyInstance(
          LoginAttemptPolicy.class.getClassLoader(), new Class<?>[]{LoginAttemptPolicy.class},
          (proxy, method, args) -> {
            if (method.getName().equals("confirmSuccess")) {
              throw new IllegalStateException("counter store down");
            }
            try {
              return method.invoke(real, args);
            } catch (InvocationTargetException failure) {
              throw failure.getCause();
            }
          });
      SignInPathPolicies failing = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy(
              LoginAttemptConfiguration.defaults(), kit.clock, kit.audit))
          .clock(kit.clock)
          .auditService(kit.audit)
          .path(SignInPath.RECOVERY_CODE, failingConfirm)
          .build();
      DefaultRecoveryCodeService service = new DefaultRecoveryCodeService(store,
          RecoveryFixture.hashing(kdf), eligibility(), stepUp, failing)
          .withClock(kit.clock).withAudit(kit.audit);
      IssuedRecoveryCodes issued = regenerate(service, ALICE);
      int threshold = LoginAttemptConfiguration.defaults().failureThreshold();

      for (int i = 0; i <= threshold; i++) {
        assertInstanceOf(RecoveryCodeError.Unavailable.class,
            error(service.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().get(i))),
            "attempt " + i + " must be admitted: no reservation leaked");
      }
      assertInstanceOf(LoginAttemptDecision.Allowed.class, real.beforeAttempt(attempt(ALICE)),
          "every reservation was given back");
      real.abandonAttempt(attempt(ALICE));
    }

    @Test
    @DisplayName("a KDF the limiter sheds gives the attempt back: unavailable, nothing counted or consumed")
    void shedKdf() {
      DefaultRecoveryCodeService issuing = service();
      IssuedRecoveryCodes issued = regenerate(issuing, ALICE);
      KdfExecutionLimiter refusing = Optional::empty;
      DefaultRecoveryCodeService shedding = new DefaultRecoveryCodeService(store,
          PasswordHashingServices.defaults(RecoveryFixture.fastPolicy(), refusing,
              NoOpPepperService.INSTANCE, VerificationCostFloor.of(Duration.ofMillis(1))),
          eligibility(), stepUp, paths).withClock(kit.clock).withAudit(kit.audit);

      for (int i = 0; i < LoginAttemptConfiguration.defaults().failureThreshold() + 1; i++) {
        assertInstanceOf(RecoveryCodeError.Unavailable.class,
            error(shedding.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().getFirst())));
      }
      assertEquals(10, issuing.remaining(TENANT, ALICE));
      assertTrue(issuing.redeem(TENANT, ALICE, attempt(ALICE), issued.codes().getFirst())
          .isSuccess(), "the path was never locked");
    }

    @Test
    @DisplayName("a code is checked against the presenting account only; tenants are separate")
    void ownerAndTenantSeparation() {
      DefaultRecoveryCodeService service = service();
      SecretValue alices = regenerate(service, ALICE).codes().getFirst();

      assertInstanceOf(RecoveryCodeError.Rejected.class,
          error(service.redeem(TENANT, BOB, attempt(BOB), alices)));
      assertInstanceOf(RecoveryCodeError.Rejected.class,
          error(service.redeem(new TenantId("other"), ALICE, attempt(ALICE), alices)));
      assertEquals(SingleUseState.OPEN, store.openFor(
          DefaultRecoveryCodeService.ownerOf(TENANT, ALICE), TokenPurpose.RECOVERY_CODE,
          kit.clock.instant()).getFirst().state());
      assertTrue(service.redeem(TENANT, ALICE, attempt(ALICE), alices).isSuccess());
    }
  }
}
