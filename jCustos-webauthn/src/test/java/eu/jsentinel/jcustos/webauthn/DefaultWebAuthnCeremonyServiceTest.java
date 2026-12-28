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
package eu.jsentinel.jcustos.webauthn;

import com.svenruppert.functional.result.Result;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.test.TestAttestationUtil;
import com.webauthn4j.test.authenticator.webauthn.PackedAuthenticator;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistered;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistrationRejected;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.audit.SecurityKeySignCountRegressed;
import eu.jsentinel.jcustos.audit.SecurityKeySignInFailed;
import eu.jsentinel.jcustos.audit.SecurityKeySignInSucceeded;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * S4b - the operational entry point {@link DefaultWebAuthnCeremonyService} against the
 * webauthn4j-test emulators and the in-memory stores of the core: registration with a fresh
 * proof, second factor, passwordless sign-in and step-up, with the rule of the account, the
 * sign-in path and the audit trail. Real key pairs, real signatures, real stores and policies;
 * no mocks.
 */
@DisplayName("S4b - DefaultWebAuthnCeremonyService over the core stores")
class DefaultWebAuthnCeremonyServiceTest {

  private static final String RP_ID = "example.com";
  private static final String ORIGIN = "https://example.com";
  private static final UUID MODEL = UUID.fromString("6a1b2c3d-0000-4000-8000-00000000c0de");
  private static final RoleName ADMIN = new RoleName("admin");
  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final SubjectId BOB = SubjectId.of("bob");
  private static final CeremonyBinding SESSION =
      new CeremonyBinding("session-4711", ORIGIN, Optional.of("203.0.113.7"));

  private AdjustableClock clock;
  private InMemoryWebAuthnCredentialStore credentials;
  private InMemorySecurityKeyAccountStateStore accounts;
  private InMemoryRoleAssignmentStore roles;
  private InMemoryAuthenticationAssuranceStore assurances;
  private RecordingAudit audit;
  private SignInPathPolicies paths;
  private DefaultWebAuthnCeremonyService service;

  @BeforeEach
  void setUp() {
    clock = new AdjustableClock(Instant.parse("2026-12-14T10:00:00Z"));
    credentials = new InMemoryWebAuthnCredentialStore();
    accounts = new InMemorySecurityKeyAccountStateStore();
    roles = new InMemoryRoleAssignmentStore();
    assurances = new InMemoryAuthenticationAssuranceStore();
    audit = new RecordingAudit();
    paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).clock(clock).build();
    service = builder().build();
  }

  private DefaultWebAuthnCeremonyService.Builder builder() {
    return builder(credentials);
  }

  private DefaultWebAuthnCeremonyService.Builder builder(WebAuthnCredentialStore keyStore) {
    return builder(keyStore, WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN)
        .attestationTrustAnchor(TestAttestationUtil.load3tierTestRootCACertificate()).build());
  }

  private DefaultWebAuthnCeremonyService.Builder builder(WebAuthnCredentialStore keyStore,
                                                         WebAuthnConfiguration configuration) {
    SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
        SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(MODEL)))));
    return DefaultWebAuthnCeremonyService.builder(
            configuration,
            keyStore, accounts,
            SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE))
        .signInPaths(paths)
        .freshProof(FreshProofCheck.fromAssuranceStore(assurances,
            binding -> Optional.of(SessionId.of(binding.sessionRef()))),
            Duration.ofMinutes(5))
        .audit(audit)
        .clock(clock)
        .random(new SecureRandom());
  }

  private static EmulatedBrowser packedKey() {
    return new EmulatedBrowser(ORIGIN, new PackedAuthenticator(new AAGUID(MODEL)));
  }

  private void passwordProof(SubjectId subject) {
    passwordProof(subject, SESSION);
  }

  private void passwordProof(SubjectId subject, CeremonyBinding binding) {
    success(assurances.recordProof(SessionId.of(binding.sessionRef()),
        TenantId.DEFAULT, subject, AuthenticationProof.password(clock.instant()), clock.instant()));
  }

  /**
   * SC049: the first key opens with the password; a further key needs a proof of a second
   * factor - here the step-up with a registered key.
   */
  private void freshProof(SubjectId subject, CeremonyBinding binding) {
    if (credentials.listFor(TenantId.DEFAULT, subject, RP_ID).isEmpty()) {
      passwordProof(subject, binding);
    } else {
      keyProof(subject, binding);
    }
  }

  private void keyProof(SubjectId subject, CeremonyBinding binding) {
    success(assurances.recordProof(SessionId.of(binding.sessionRef()), TenantId.DEFAULT, subject,
        AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()));
  }

  private WebAuthnCredentialRecord register(SubjectId subject, EmulatedBrowser browser) {
    return register(subject, browser, SESSION);
  }

  private WebAuthnCredentialRecord register(SubjectId subject, EmulatedBrowser browser,
                                            CeremonyBinding binding) {
    freshProof(subject, binding);
    CeremonyOptions options = success(service.startRegistration(
        RegistrationRequest.forAccount(TenantId.DEFAULT, subject, subject.value(), binding)));
    return success(service.finishRegistration(options.id(), browser.create(options), binding));
  }

  private CeremonyOptions startSecondFactor(SubjectId subject) {
    return success(service.startAuthentication(
        new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, subject, SESSION)));
  }

  private CeremonyOptions startPasswordless() {
    return success(service.startAuthentication(
        new AuthenticationRequest.Passwordless(TenantId.DEFAULT, SESSION)));
  }

  private static <T, E> T success(Result<T, E> result) {
    if (result instanceof Result.Failure<T, E> failure) {
      fail("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }

  private static <T> CeremonyError failure(Result<T, CeremonyError> result) {
    if (result instanceof Result.Failure<T, CeremonyError> failure) {
      return failure.error();
    }
    return fail("expected a refusal, got " + result.getOrThrow());
  }

  @Nested
  @DisplayName("registration (Architecture 5.1)")
  class Registration {

    @Test
    @DisplayName("without a fresh proof in the session a registration is refused")
    void needsAFreshProof() {
      CeremonyError error = failure(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION)));
      assertEquals(new CeremonyError.FreshProofRequired(Duration.ofMinutes(5)), error);

      passwordProof(ALICE);
      clock.advance(Duration.ofMinutes(6));
      assertInstanceOf(CeremonyError.FreshProofRequired.class, failure(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION))));
    }

    @Test
    @DisplayName("the default fresh-proof check confirms nothing (fail closed)")
    void defaultRefusesEveryRegistration() {
      DefaultWebAuthnCeremonyService strict = DefaultWebAuthnCeremonyService.builder(
              service.configuration(), credentials, new InMemorySecurityKeyAccountStateStore(),
              (tenant, subject) -> Result.failure("unused"))
          .signInPaths(paths).audit(audit).build();
      passwordProof(ALICE);
      // the rule source fails first: no rule, no key
      assertInstanceOf(CeremonyError.AccountRefused.class, failure(strict.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION))));
    }

    @Test
    @DisplayName("a registered key is stored active, with label, owner and an audit event")
    void storesTheKey() {
      WebAuthnCredentialRecord key = register(ALICE, packedKey());

      assertEquals(ALICE, key.subject());
      assertEquals(KeyStatus.ACTIVE, key.status());
      assertEquals(DefaultWebAuthnCeremonyService.DEFAULT_LABEL, key.label());
      assertEquals(List.of(key), credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID));
      SecurityKeyRegistered event = audit.single(SecurityKeyRegistered.class);
      assertEquals("alice", event.subjectId());
      assertEquals(key.keyRef(), event.keyRef());
      assertEquals(SessionRef.of(SESSION.bindingKey()), event.sessionRef());
    }

    @Test
    @DisplayName("the options exclude the account's keys and ask for a discoverable key when passwordless is allowed")
    void optionsExcludeExistingKeys() {
      WebAuthnCredentialRecord first = register(ALICE, packedKey());
      keyProof(ALICE, SESSION);
      CeremonyOptions options = success(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION)));
      JsonNode tree = packedKey().tree(options);
      assertEquals(1, tree.get("excludeCredentials").size());
      assertEquals(first.credentialId().toBase64Url(),
          tree.get("excludeCredentials").get(0).get("id").asString());
      assertEquals("required", tree.get("authenticatorSelection").get("residentKey").asString());
    }
  }

  @Nested
  @DisplayName("SC048 - a registration that overlaps a removal of keys")
  class RegistrationAgainstReset {

    @Test
    @DisplayName("keys removed between start and finish: keys-reset, no key, an audit event")
    void resetBetweenStartAndFinishRefusesTheKey() {
      register(ALICE, packedKey());
      keyProof(ALICE, SESSION);
      CeremonyOptions options = success(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION)));
      // the administrative reset (or an emergency revocation) removes every key
      assertEquals(1, credentials.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID));

      CeremonyError refusal = failure(service.finishRegistration(options.id(),
          packedKey().create(options), SESSION));

      assertEquals(new CeremonyError.KeysReset(), refusal);
      assertEquals(List.of(), credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID),
          "the key planted after the reset is not stored");
      SecurityKeyRegistrationRejected rejected =
          audit.single(SecurityKeyRegistrationRejected.class);
      assertEquals("alice", rejected.subjectId());
      assertEquals(CeremonyError.KeysReset.CODE, rejected.failureCode());
      assertFalse(refusal.countsAsFailedFactor());
    }

    @Test
    @DisplayName("a reset of an account without keys refuses its ceremony as well")
    void resetOfAnAccountWithoutKeysRefusesTheFirstKey() {
      passwordProof(ALICE);
      CeremonyOptions options = success(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION)));
      credentials.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID);

      assertEquals(new CeremonyError.KeysReset(), failure(service.finishRegistration(
          options.id(), packedKey().create(options), SESSION)));
      assertEquals(List.of(), credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID));
    }

    @Test
    @DisplayName("the removal of a single key and a ceremony started after the reset do not refuse")
    void singleRemovalAndLaterCeremonyRegister() {
      WebAuthnCredentialRecord first = register(ALICE, packedKey());
      register(ALICE, packedKey());
      keyProof(ALICE, SESSION);
      CeremonyOptions options = success(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION)));
      success(credentials.remove(TenantId.DEFAULT, ALICE, RP_ID, first.credentialId(), 0));
      success(service.finishRegistration(options.id(), packedKey().create(options), SESSION));
      assertEquals(2, credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID).size());

      credentials.removeAllFor(TenantId.DEFAULT, ALICE, RP_ID);
      register(ALICE, packedKey());
      assertEquals(1, credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID).size(),
          "a ceremony started after the reset registers");
    }

    @Test
    @DisplayName("a key store that cannot read its epoch refuses the start as unavailable")
    void epochOutageIsUnavailable() {
      WebAuthnCredentialStore failing = (WebAuthnCredentialStore) Proxy.newProxyInstance(
          WebAuthnCredentialStore.class.getClassLoader(),
          new Class<?>[] {WebAuthnCredentialStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("removalEpoch")) {
              throw new IllegalStateException("store down");
            }
            try {
              return method.invoke(credentials, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      service = builder(failing).build();
      passwordProof(ALICE);
      assertEquals(new CeremonyError.Unavailable(), failure(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION))));
    }
  }

  @Nested
  @DisplayName("SC049 - a further key needs a proof of a second factor")
  class HeldFactorProof {

    private RegistrationRequest request() {
      return RegistrationRequest.forAccount(TenantId.DEFAULT, ALICE, "alice", SESSION);
    }

    private void proof(AuthenticationProof proof) {
      success(assurances.recordProof(SessionId.of(SESSION.sessionRef()), TenantId.DEFAULT, ALICE,
          proof, clock.instant()));
    }

    @Test
    @DisplayName("an account without a second factor registers its first key with the password")
    void firstKeyWithThePassword() {
      passwordProof(ALICE);
      success(service.startRegistration(request()));
    }

    @Test
    @DisplayName("an account with a key: the password alone is refused, a fresh key proof opens")
    void secondKeyNeedsAKeyProof() {
      register(ALICE, packedKey());
      clock.advance(Duration.ofMinutes(10));
      passwordProof(ALICE);
      assertEquals(new CeremonyError.FreshProofRequired(Duration.ofMinutes(5)),
          failure(service.startRegistration(request())),
          "a hijacked session with the password must not plant a persistent key");

      keyProof(ALICE, SESSION);
      success(service.startRegistration(request()));
    }

    @Test
    @DisplayName("TOTP and a recovery code count as the proof, a federated sign-in does not")
    void otherMethods() {
      register(ALICE, packedKey());
      clock.advance(Duration.ofMinutes(10));
      proof(AuthenticationProof.totp(clock.instant()));
      success(service.startRegistration(request()));

      clock.advance(Duration.ofMinutes(10));
      proof(AuthenticationProof.recoveryCode(clock.instant()));
      success(service.startRegistration(request()));

      clock.advance(Duration.ofMinutes(10));
      proof(AuthenticationProof.enrolmentLink(clock.instant()));
      assertInstanceOf(CeremonyError.FreshProofRequired.class,
          failure(service.startRegistration(request())));
    }

    @Test
    @DisplayName("an old key proof is not fresh")
    void staleKeyProofIsRefused() {
      register(ALICE, packedKey());
      keyProof(ALICE, SESSION);
      clock.advance(Duration.ofMinutes(6));
      passwordProof(ALICE);
      assertInstanceOf(CeremonyError.FreshProofRequired.class,
          failure(service.startRegistration(request())));
    }

    @Test
    @DisplayName("a revoked key is no held factor; a key of another account is not either")
    void revokedAndForeignKeys() {
      WebAuthnCredentialRecord only = register(ALICE, packedKey());
      register(BOB, packedKey(), new CeremonyBinding("session-bob", ORIGIN, Optional.empty()));
      success(credentials.update(only, only.withStatus(KeyStatus.REVOKED)));
      clock.advance(Duration.ofMinutes(10));
      passwordProof(ALICE);
      success(service.startRegistration(request()));
    }

    @Test
    @DisplayName("an account that holds TOTP: the password alone is refused once the source is configured")
    void otherSecondFactorsSource() {
      service = builder().otherSecondFactors((tenant, subject) ->
          Result.success(subject.equals(ALICE))).build();
      passwordProof(ALICE);
      assertInstanceOf(CeremonyError.FreshProofRequired.class,
          failure(service.startRegistration(request())));
      proof(AuthenticationProof.totp(clock.instant()));
      success(service.startRegistration(request()));
    }

    @Test
    @DisplayName("a failing source of the held factors refuses the password alone (fail closed)")
    void failingSourcesFailClosed() {
      service = builder().otherSecondFactors((tenant, subject) -> Result.failure("down"))
          .build();
      passwordProof(ALICE);
      assertInstanceOf(CeremonyError.FreshProofRequired.class,
          failure(service.startRegistration(request())));

      service = builder().otherSecondFactors((tenant, subject) -> {
        throw new IllegalStateException("down");
      }).build();
      assertInstanceOf(CeremonyError.FreshProofRequired.class,
          failure(service.startRegistration(request())));

      WebAuthnCredentialStore failing = (WebAuthnCredentialStore) Proxy.newProxyInstance(
          WebAuthnCredentialStore.class.getClassLoader(),
          new Class<?>[] {WebAuthnCredentialStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("listFor")) {
              throw new IllegalStateException("store down");
            }
            try {
              return method.invoke(credentials, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      service = builder(failing).build();
      assertInstanceOf(CeremonyError.FreshProofRequired.class,
          failure(service.startRegistration(request())));
    }

    @Test
    @DisplayName("a check that knows only the method-blind variant refuses a further key (fail closed)")
    void methodBlindCheckRefusesAFurtherKey() {
      register(ALICE, packedKey());
      FreshProofCheck blind = (tenant, subject, binding, maxAge, now) -> true;
      service = builder().freshProof(blind, Duration.ofMinutes(5)).build();
      assertInstanceOf(CeremonyError.FreshProofRequired.class,
          failure(service.startRegistration(request())));
      // the first key of another account still opens with the method-blind check
      success(service.startRegistration(RegistrationRequest.forAccount(TenantId.DEFAULT, BOB,
          "bob", new CeremonyBinding("session-bob", ORIGIN, Optional.empty()))));
    }
  }

  @Nested
  @DisplayName("sign-in")
  class SignIn {

    @Test
    @DisplayName("second factor: the account's key proves the account; counter stored, success audited")
    void secondFactor() {
      EmulatedBrowser browser = packedKey();
      WebAuthnCredentialRecord key = register(ALICE, browser);
      CeremonyOptions options = startSecondFactor(ALICE);
      JsonNode tree = browser.tree(options);
      assertEquals(1, tree.get("allowCredentials").size());

      VerifiedAssertion assertion = success(service.finishAuthentication(options.id(),
          browser.get(options), SESSION));

      assertEquals(ALICE, assertion.subject());
      assertEquals(key.credentialId(), assertion.key());
      assertEquals(CeremonyKind.SECOND_FACTOR, assertion.kind());
      WebAuthnCredentialRecord stored = credentials.find(TenantId.DEFAULT, RP_ID, key.credentialId())
          .orElseThrow();
      assertEquals(1, stored.version());
      assertTrue(stored.lastUsedAt().isPresent());
      assertEquals(1, audit.of(SecurityKeySignInSucceeded.class).size());
    }

    @Test
    @DisplayName("passwordless: the discoverable key names the account")
    void passwordless() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      CeremonyOptions options = startPasswordless();
      assertFalse(browser.tree(options).has("allowCredentials")
          && browser.tree(options).get("allowCredentials").size() > 0, "no keys for an anonymous sign-in");

      VerifiedAssertion assertion = success(service.finishAuthentication(options.id(),
          browser.get(options), SESSION));

      assertEquals(ALICE, assertion.subject());
      assertEquals(CeremonyKind.PASSWORDLESS, assertion.kind());
      assertTrue(assertion.userVerified());
    }

    @Test
    @DisplayName("passwordless is refused for an account whose rule allows the second factor only")
    void passwordlessRefusedByTheRule() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      roles.setRoles(new RoleAssignmentKey(TenantId.DEFAULT, ALICE), Set.of(ADMIN));
      CeremonyOptions options = startPasswordless();

      CeremonyError error = failure(service.finishAuthentication(options.id(), browser.get(options),
          SESSION));

      assertInstanceOf(CeremonyError.KeyClassRejected.class, error);
      assertEquals(SecurityKeyRequirementUnmet.Reason.MODE_NOT_ALLOWED,
          audit.single(SecurityKeyRequirementUnmet.class).reason());
    }

    @Test
    @DisplayName("step-up: a fresh proof with the signed-in account's key")
    void stepUp() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      CeremonyOptions options = success(service.startAuthentication(new AuthenticationRequest.StepUp(
          TenantId.DEFAULT, ALICE, SESSION, UserVerification.REQUIRED)));
      assertEquals("required", browser.tree(options).get("userVerification").asString());

      VerifiedAssertion assertion = success(service.finishAuthentication(options.id(),
          browser.get(options), SESSION));
      assertEquals(CeremonyKind.STEP_UP, assertion.kind());
    }

    @Test
    @DisplayName("an account without a key gets no options")
    void noKeyNoOptions() {
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, BOB, SESSION))));
    }

    @Test
    @DisplayName("the key of another account never completes this account's second factor")
    void foreignKeyIsRefused() {
      EmulatedBrowser alice = packedKey();
      EmulatedBrowser bob = packedKey();
      register(ALICE, alice);
      register(BOB, bob, CeremonyBinding.of("session-bob", ORIGIN));
      CeremonyOptions options = startSecondFactor(ALICE);

      // bob's authenticator answers alice's challenge with his discoverable key
      String json = bob.get(options, node -> node.remove("allowCredentials"));

      assertInstanceOf(CeremonyError.CredentialUnknown.class,
          failure(service.finishAuthentication(options.id(), json, SESSION)));
    }
  }

  @Nested
  @DisplayName("challenge, binding, origin and tenant")
  class Binding {

    @Test
    @DisplayName("a challenge is used once")
    void singleUse() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      CeremonyOptions options = startSecondFactor(ALICE);
      String json = browser.get(options);
      success(service.finishAuthentication(options.id(), json, SESSION));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class,
          failure(service.finishAuthentication(options.id(), json, SESSION)));
    }

    @Test
    @DisplayName("another session cannot finish the ceremony, and does not burn it")
    void otherBinding() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      CeremonyOptions options = startSecondFactor(ALICE);
      String json = browser.get(options);
      assertInstanceOf(CeremonyError.BindingMismatch.class, failure(service.finishAuthentication(
          options.id(), json, CeremonyBinding.of("session-other", ORIGIN))));
      success(service.finishAuthentication(options.id(), json, SESSION));
    }

    @Test
    @DisplayName("RF10: a binding origin in another spelling of a configured origin runs registration and sign-in")
    void canonicalSpellingOfAConfiguredOrigin() {
      CeremonyBinding spelt = new CeremonyBinding("session-rf10", "https://Example.com:443/",
          Optional.of("203.0.113.7"));
      EmulatedBrowser browser = packedKey();
      WebAuthnCredentialRecord key = register(ALICE, browser, spelt);

      CeremonyOptions options = success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, spelt)));
      VerifiedAssertion assertion = success(service.finishAuthentication(options.id(),
          browser.get(options), spelt));

      assertEquals(ALICE, assertion.subject());
      assertEquals(key.credentialId(), assertion.key());
    }

    @Test
    @DisplayName("RF10: an origin that does not name a configured origin is still refused")
    void unconfiguredOriginsStayRefused() {
      for (String origin : List.of("https://example.com:8443", "http://example.com",
          "https://login.example.com", "https://example.com/login", "https://example.com?x=1",
          "https://user@example.com", "ftp://example.com", "example.com", "https://example.com.",
          "https://example.com:443/x")) {
        assertInstanceOf(CeremonyError.OriginRejected.class, failure(service.startAuthentication(
            new AuthenticationRequest.Passwordless(TenantId.DEFAULT,
                CeremonyBinding.of("session-4711", origin)))), origin);
      }
    }

    @Test
    @DisplayName("an origin outside the configuration and another tenant are refused")
    void originAndTenant() {
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT,
              CeremonyBinding.of("session-4711", "https://evil.example.net")))));
      assertInstanceOf(CeremonyError.AccountRefused.class, failure(service.startAuthentication(
          new AuthenticationRequest.Passwordless(new TenantId("other"), SESSION))));
    }
  }

  @Nested
  @DisplayName("SC052: the ceremony is bound to the adapter's origin")
  class OriginOfTheCeremony {

    private static final String PORTAL = "https://portal.example.com";
    private static final String ADMIN_ORIGIN = "https://admin.example.com";
    private final CeremonyBinding portalSession =
        new CeremonyBinding("session-portal", PORTAL, Optional.of("203.0.113.7"));
    private final CeremonyBinding attackerAtAdmin =
        new CeremonyBinding("tx-attacker", ADMIN_ORIGIN, Optional.of("198.51.100.9"));

    private EmulatedBrowser portalBrowser;
    private WebAuthnCredentialRecord key;

    @BeforeEach
    void twoOrigins() {
      service = builder(credentials, WebAuthnConfiguration.builder(RP_ID, "Example")
          .origin(PORTAL).origin(ADMIN_ORIGIN)
          .attestationTrustAnchor(TestAttestationUtil.load3tierTestRootCACertificate()).build())
          .build();
      portalBrowser = new EmulatedBrowser(PORTAL, new PackedAuthenticator(new AAGUID(MODEL)));
      key = register(ALICE, portalBrowser, portalSession);
    }

    private long storedVersion() {
      return credentials.find(TenantId.DEFAULT, RP_ID, key.credentialId()).orElseThrow().version();
    }

    private String signedOn(String origin, CeremonyOptions options) {
      return portalBrowser.get(options, portalBrowser.clientData(options, origin, null, null));
    }

    @Test
    @DisplayName("(a) a passwordless assertion signed on the portal does not finish the admin ceremony")
    void passwordlessSignedOnAnotherConfiguredOrigin() {
      long before = storedVersion();
      int succeeded = audit.of(SecurityKeySignInSucceeded.class).size();
      CeremonyOptions options = success(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, attackerAtAdmin)));

      assertInstanceOf(CeremonyError.OriginRejected.class, failure(service.finishAuthentication(
          options.id(), portalBrowser.get(options), attackerAtAdmin)));

      assertEquals(succeeded, audit.of(SecurityKeySignInSucceeded.class).size(),
          "no sign-in is audited");
      assertEquals(before, storedVersion(), "the stored key, its counter included, is unchanged");
    }

    @Test
    @DisplayName("(a) a second-factor assertion signed on the portal does not finish the admin ceremony")
    void secondFactorSignedOnAnotherConfiguredOrigin() {
      long before = storedVersion();
      CeremonyBinding adminLogin = CeremonyBinding.of("login-admin", ADMIN_ORIGIN);
      CeremonyOptions options = success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, adminLogin)));

      assertInstanceOf(CeremonyError.OriginRejected.class, failure(service.finishAuthentication(
          options.id(), portalBrowser.get(options), adminLogin)));
      assertEquals(before, storedVersion());
    }

    @Test
    @DisplayName("(a) a registration signed on the admin origin does not finish a portal ceremony")
    void registrationSignedOnAnotherConfiguredOrigin() {
      EmulatedBrowser adminBrowser = new EmulatedBrowser(ADMIN_ORIGIN,
          new PackedAuthenticator(new AAGUID(MODEL)));
      CeremonyBinding bobAtPortal = CeremonyBinding.of("session-bob", PORTAL);
      freshProof(BOB, bobAtPortal);
      CeremonyOptions options = success(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, BOB, BOB.value(), bobAtPortal)));

      assertInstanceOf(CeremonyError.OriginRejected.class, failure(service.finishRegistration(
          options.id(), adminBrowser.create(options), bobAtPortal)));
      assertTrue(credentials.listFor(TenantId.DEFAULT, BOB, RP_ID).isEmpty(), "no key is stored");
    }

    @Test
    @DisplayName("(b) a ceremony started through the admin origin is not finished through the portal, and stays usable")
    void finishThroughAnotherOriginIsAnotherBinding() {
      CeremonyBinding sameKeyAtPortal = attackerAtAdmin.withOrigin(PORTAL);
      CeremonyOptions options = success(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, attackerAtAdmin)));

      assertInstanceOf(CeremonyError.BindingMismatch.class, failure(service.finishAuthentication(
          options.id(), signedOn(PORTAL, options), sameKeyAtPortal)));

      VerifiedAssertion assertion = success(service.finishAuthentication(options.id(),
          signedOn(ADMIN_ORIGIN, options), attackerAtAdmin));
      assertEquals(ALICE, assertion.subject(), "the refused finish did not consume the ceremony");
    }

    @Test
    @DisplayName("(c) start, signature and finish on one origin succeed, for each configured origin")
    void sameOriginStillSucceeds() {
      CeremonyOptions atPortal = success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, portalSession)));
      assertEquals(ALICE, success(service.finishAuthentication(atPortal.id(),
          portalBrowser.get(atPortal), portalSession)).subject());

      CeremonyBinding adminLogin = CeremonyBinding.of("login-admin", ADMIN_ORIGIN);
      CeremonyOptions atAdmin = success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, adminLogin)));
      assertEquals(ALICE, success(service.finishAuthentication(atAdmin.id(),
          signedOn(ADMIN_ORIGIN, atAdmin), adminLogin)).subject());
    }

    @Test
    @DisplayName("(c) another spelling of the binding's origin names the same binding (RF10)")
    void canonicalSpellingStillMatches() {
      CeremonyBinding spelt = CeremonyBinding.of("session-spelt", "https://Portal.Example.com:443/");
      CeremonyOptions options = success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, spelt)));
      assertEquals(ALICE, success(service.finishAuthentication(options.id(),
          portalBrowser.get(options), spelt.withOrigin(PORTAL))).subject());
    }

    @Test
    @DisplayName("(d) a foreign signed origin and a binding origin outside the set stay refused")
    void foreignOriginsStayRefused() {
      CeremonyOptions options = success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, portalSession)));
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(service.finishAuthentication(
          options.id(), signedOn("https://evil.example.com", options), portalSession)));
      assertInstanceOf(CeremonyError.OriginRejected.class, failure(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT,
              CeremonyBinding.of("tx-evil", "https://evil.example.com")))));
    }
  }

  @Nested
  @DisplayName("sign-in path, gate and counter (Architecture 5.9, 6.3, 6.6)")
  class Path {

    @Test
    @DisplayName("five rejected assertions lock the security-key path of the account")
    void failuresLockThePath() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      for (int i = 0; i < 5; i++) {
        CeremonyOptions options = startSecondFactor(ALICE);
        assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(service.finishAuthentication(
            options.id(), browser.getWithBrokenSignature(options), SESSION)));
      }
      CeremonyOptions options = startSecondFactor(ALICE);
      assertInstanceOf(CeremonyError.Throttled.class, failure(service.finishAuthentication(
          options.id(), browser.get(options), SESSION)));
      assertEquals(6, audit.of(SecurityKeySignInFailed.class).size());
      audit.of(SecurityKeySignInFailed.class).forEach(failed -> assertEquals(
          Optional.of(TenantId.DEFAULT), audit.tenantOf(failed),
          "SC022: published in the audit tenant scope of the service's tenant"));
    }

    @Test
    @DisplayName("securityKeyLockout reports the lockout right after the failure that reached the threshold, without counting")
    void lockoutIsReportedAfterTheLockingFailure() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      for (int i = 0; i < 4; i++) {
        CeremonyOptions options = startSecondFactor(ALICE);
        failure(service.finishAuthentication(options.id(), browser.getWithBrokenSignature(options),
            SESSION));
        assertTrue(success(service.securityKeyLockout(ALICE, SESSION)).isEmpty(),
            "below the threshold after failure " + (i + 1));
      }
      CeremonyOptions fifth = startSecondFactor(ALICE);
      assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(service.finishAuthentication(
          fifth.id(), browser.getWithBrokenSignature(fifth), SESSION)),
          "the locking failure is reported with its own reason, not as Throttled");

      Optional<Duration> lockout = success(service.securityKeyLockout(ALICE, SESSION));
      assertTrue(lockout.isPresent(), "the path is locked now");
      assertTrue(lockout.get().compareTo(Duration.ofSeconds(1)) >= 0);
      assertEquals(lockout, success(service.securityKeyLockout(ALICE, SESSION)),
          "asking again counts nothing");
      assertTrue(success(service.securityKeyLockout(BOB, SESSION)).isEmpty(),
          "another account is not locked");
    }

    @Test
    @DisplayName("a deferring credential-check gate answers Throttled, but securityKeyLockout reports no lockout")
    void deferredGateIsNoLockout() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      LoginAttemptLimits oneCheck = new LoginAttemptLimits(LoginAttemptConfiguration.defaults(),
          Optional.empty(), 1, Duration.ZERO, LoginAttemptLimits.DEFAULT_GATE_RETRY_AFTER);
      paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
          .path(SignInPath.SECURITY_KEY,
              new InMemoryLoginAttemptPolicy(oneCheck, clock, audit))
          .clock(clock).build();
      service = builder().build();
      CeremonyOptions options = startSecondFactor(ALICE);

      CredentialCheckGate.Admission held =
          paths.credentialCheckGate(SignInPath.SECURITY_KEY).enter();
      try (CredentialCheckGate.Admission.Entered ignored =
               (CredentialCheckGate.Admission.Entered) held) {
        assertInstanceOf(CeremonyError.Throttled.class, failure(service.finishAuthentication(
            options.id(), browser.get(options), SESSION)));
      }

      assertTrue(success(service.securityKeyLockout(ALICE, SESSION)).isEmpty(),
          "load is no lockout (JS-SEC-063)");
    }

    @Test
    @DisplayName("the default of the interface knows no lockout")
    void interfaceDefaultKnowsNoLockout() {
      WebAuthnCeremonyService plain = (WebAuthnCeremonyService) Proxy.newProxyInstance(WebAuthnCeremonyService.class.getClassLoader(),
              new Class<?>[] {WebAuthnCeremonyService.class}, (proxy, method, args) -> {
                if (method.isDefault()) {
                  return InvocationHandler.invokeDefault(proxy, method, args);
                }
                throw new UnsupportedOperationException(method.getName());
              });

      assertTrue(success(plain.securityKeyLockout(ALICE, SESSION)).isEmpty());
    }

    @Test
    @DisplayName("an account the sign-in gate refuses cannot sign in with its key")
    void gateRefuses() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      paths = SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
          .signInGate((tenant, subject) -> !subject.equals(ALICE)).build();
      service = builder().build();
      CeremonyOptions options = startPasswordless();

      assertInstanceOf(CeremonyError.AccountRefused.class, failure(service.finishAuthentication(
          options.id(), browser.get(options), SESSION)));
    }

    @Test
    @DisplayName("a counter that went back suspends the key and raises the alarm")
    void counterRegressionSuspends() {
      EmulatedBrowser browser = packedKey();
      WebAuthnCredentialRecord key = register(ALICE, browser);
      success(credentials.update(key, key.afterAssertion(1_000_000, false, clock.instant())));
      CeremonyOptions options = startSecondFactor(ALICE);

      assertInstanceOf(CeremonyError.SignCountRegressed.class, failure(service.finishAuthentication(
          options.id(), browser.get(options), SESSION)));

      assertEquals(KeyStatus.SUSPENDED_COUNTER_REGRESSION,
          credentials.find(TenantId.DEFAULT, RP_ID, key.credentialId()).orElseThrow().status());
      assertEquals(1, audit.of(SecurityKeySignCountRegressed.class).size());
      assertEquals(Optional.of(TenantId.DEFAULT),
          audit.tenantOf(audit.single(SecurityKeySignCountRegressed.class)),
          "SC022: the critical alarm is published in the audit tenant scope of the service");
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION))),
          "a suspended key is no longer offered");
    }

    @Test
    @DisplayName("a rule source that cannot decide refuses the ceremony (fail closed)")
    void undecidableRule() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      DefaultWebAuthnCeremonyService broken = DefaultWebAuthnCeremonyService.builder(
              service.configuration(), credentials, new InMemorySecurityKeyAccountStateStore(),
              (tenant, subject) -> {
                throw new IllegalStateException("role store down");
              })
          .signInPaths(paths).audit(audit).build();
      CeremonyOptions options = broken.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, SESSION)).getOrThrow();

      assertInstanceOf(CeremonyError.AccountRefused.class, failure(broken.finishAuthentication(
          options.id(), browser.get(options), SESSION)));
      assertEquals(SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT,
          audit.single(SecurityKeyRequirementUnmet.class).reason());
    }
  }

  @Nested
  @DisplayName("volume throttle of starts and passwordless finishes (Architecture 5.3, 6.6)")
  class Volume {

    private static final String THROW_AWAY = "throw-away-";

    private AbuseLimitsPolicy limit(AbuseAttemptType type, AbuseDimension dimension, int blockAt) {
      return AbuseLimitsPolicy.builder().with(type, dimension, new AbuseLimitsPolicy.Limit(
          Duration.ofHours(1), 0, 0, blockAt, Duration.ofSeconds(1), Duration.ofMinutes(10)))
          .build();
    }

    private DefaultWebAuthnCeremonyService throttledBy(AbuseLimitsPolicy policy) {
      return builder().abuseDetection(new InMemoryAbuseDetectionService(policy, audit)).build();
    }

    private Result<CeremonyOptions, CeremonyError> passwordlessIn(
        DefaultWebAuthnCeremonyService target, String session, String address) {
      return target.startAuthentication(new AuthenticationRequest.Passwordless(TenantId.DEFAULT,
          new CeremonyBinding(session, ORIGIN, Optional.ofNullable(address))));
    }

    @Test
    @DisplayName("throw-away sessions cannot open passwordless ceremonies without limit from one address")
    void startsArePerAddress() {
      service = throttledBy(limit(AbuseAttemptType.WEBAUTHN_CEREMONY_START,
          AbuseDimension.CLIENT_ADDRESS, 3));
      for (int i = 0; i < 3; i++) {
        success(passwordlessIn(service, THROW_AWAY + i, "198.51.100.1"));
      }

      assertInstanceOf(CeremonyError.Throttled.class,
          failure(passwordlessIn(service, THROW_AWAY + "next", "198.51.100.1")));
      success(passwordlessIn(service, "another-visitor", "198.51.100.2"));
    }

    @Test
    @DisplayName("every kind of start counts: a second factor from the same address is throttled too")
    void everyStartCounts() {
      register(ALICE, packedKey());
      service = throttledBy(limit(AbuseAttemptType.WEBAUTHN_CEREMONY_START,
          AbuseDimension.CLIENT_ADDRESS, 2));
      success(passwordlessIn(service, THROW_AWAY + 1, "203.0.113.7"));
      success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION)));

      assertInstanceOf(CeremonyError.Throttled.class, failure(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION))));
    }

    @Test
    @DisplayName("without a client address the global limit still bounds the starts")
    void globalLimit() {
      service = throttledBy(limit(AbuseAttemptType.WEBAUTHN_CEREMONY_START,
          AbuseDimension.GLOBAL, 2));
      success(passwordlessIn(service, THROW_AWAY + 1, null));
      success(passwordlessIn(service, THROW_AWAY + 2, null));

      assertInstanceOf(CeremonyError.Throttled.class,
          failure(passwordlessIn(service, THROW_AWAY + 3, "192.0.2.44")));
    }

    @Test
    @DisplayName("the default service throttles passwordless starts per address before the ceremony store fills")
    void defaultThrottle() {
      DefaultWebAuthnCeremonyService defaults = DefaultWebAuthnCeremonyService.builder(
              service.configuration(), credentials, new InMemorySecurityKeyAccountStateStore(),
              (tenant, subject) -> Result.failure("unused"))
          .signInPaths(paths).audit(audit).clock(clock).build();
      int opened = 0;
      CeremonyError refusal = null;
      while (refusal == null && opened < 1_000) {
        Result<CeremonyOptions, CeremonyError> started =
            passwordlessIn(defaults, THROW_AWAY + opened, "198.51.100.9");
        if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> no) {
          refusal = no.error();
        } else {
          opened++;
        }
      }

      assertInstanceOf(CeremonyError.Throttled.class, refusal, "opened " + opened);
      assertTrue(opened >= 100 && opened <= 120, "opened " + opened);
      assertTrue(opened < service.configuration().maxPendingPasswordlessCeremonies());
    }

    @Test
    @DisplayName("WA-CAP: the default throttle counts the passwordless start apart")
    void defaultCountsPasswordlessApart() {
      assertEquals(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, service.passwordlessStartType());
      assertEquals(AbuseAttemptType.WEBAUTHN_CEREMONY_START,
          throttledBy(limit(AbuseAttemptType.WEBAUTHN_CEREMONY_START,
              AbuseDimension.CLIENT_ADDRESS, 3)).passwordlessStartType(),
          "a policy without limits for the new type counts it as before");
    }

    @Test
    @DisplayName("WA-CAP: anonymous starts at the global block leave second factor and step-up open")
    void anonymousStartsDoNotTripTheGlobalLimitOfAccounts() {
      register(ALICE, packedKey());
      AbuseLimitsPolicy.Limit roomy = new AbuseLimitsPolicy.Limit(Duration.ofHours(1), 0, 0, 100,
          Duration.ofSeconds(1), Duration.ofMinutes(10));
      AbuseLimitsPolicy.Limit tight = new AbuseLimitsPolicy.Limit(Duration.ofHours(1), 0, 0, 3,
          Duration.ofSeconds(1), Duration.ofMinutes(10));
      service = throttledBy(AbuseLimitsPolicy.builder()
          .with(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.CLIENT_ADDRESS, roomy)
          .with(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.GLOBAL, tight)
          .with(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.CLIENT_ADDRESS, roomy)
          .with(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.GLOBAL, tight)
          .build());
      for (int i = 0; i < 3; i++) {
        success(passwordlessIn(service, THROW_AWAY + i, "198.51.100." + (10 + i)));
      }
      assertInstanceOf(CeremonyError.Throttled.class,
          failure(passwordlessIn(service, THROW_AWAY + "next", "198.51.100.20")),
          "the global block of the passwordless start");

      success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION)));
      success(service.startAuthentication(new AuthenticationRequest.StepUp(
          TenantId.DEFAULT, ALICE, SESSION, UserVerification.REQUIRED)));
    }

    @Test
    @DisplayName("WA-CAP: a policy that limits the passwordless start only globally keeps the shared address limit")
    void incompleteLimitsFallBack() {
      AbuseLimitsPolicy.Limit roomy = new AbuseLimitsPolicy.Limit(Duration.ofHours(1), 0, 0, 100,
          Duration.ofSeconds(1), Duration.ofMinutes(10));
      service = throttledBy(AbuseLimitsPolicy.builder()
          .with(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.GLOBAL, roomy)
          .with(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.CLIENT_ADDRESS,
              new AbuseLimitsPolicy.Limit(Duration.ofHours(1), 0, 0, 2, Duration.ofSeconds(1),
                  Duration.ofMinutes(10)))
          .build());
      assertEquals(AbuseAttemptType.WEBAUTHN_CEREMONY_START, service.passwordlessStartType());
      success(passwordlessIn(service, THROW_AWAY + 1, "203.0.113.50"));
      success(passwordlessIn(service, THROW_AWAY + 2, "203.0.113.50"));
      assertInstanceOf(CeremonyError.Throttled.class,
          failure(passwordlessIn(service, THROW_AWAY + 3, "203.0.113.50")),
          "never less throttled than before 00.87.00");
    }

    @Test
    @DisplayName("WA-CAP: a throttle that cannot name its limits counts the passwordless start as before")
    void failingLimitLookupFallsBack() {
      AbuseDetectionService defaults = new InMemoryAbuseDetectionService(
          AbuseLimitsPolicy.defaults(), audit);
      AbuseDetectionService failing = (AbuseDetectionService) Proxy.newProxyInstance(
          AbuseDetectionService.class.getClassLoader(), new Class<?>[] {AbuseDetectionService.class},
          (proxy, method, args) -> {
            if ("limitWindow".equals(method.getName())) {
              throw new IllegalStateException("throttle down");
            }
            try {
              return method.invoke(defaults, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      service = builder().abuseDetection(failing).build();
      assertEquals(AbuseAttemptType.WEBAUTHN_CEREMONY_START, service.passwordlessStartType());
      success(passwordlessIn(service, THROW_AWAY + 1, "203.0.113.51"));
    }

    @Test
    @DisplayName("refusals before the signature check of a passwordless finish count on the client address")
    void passwordlessRefusalsCountOnTheAddress() {
      EmulatedBrowser alice = packedKey();
      EmulatedBrowser stranger = packedKey();
      register(ALICE, alice);
      register(BOB, stranger, CeremonyBinding.of("session-bob", ORIGIN));
      credentials.removeAllFor(TenantId.DEFAULT, BOB, RP_ID);
      service = throttledBy(limit(AbuseAttemptType.WEBAUTHN_ASSERTION,
          AbuseDimension.CLIENT_ADDRESS, 2));
      // verified sign-ins give their admission back: they do not use up the address
      for (int i = 0; i < 3; i++) {
        CeremonyOptions options = startPasswordless();
        success(service.finishAuthentication(options.id(), alice.get(options), SESSION));
      }
      for (int i = 0; i < 2; i++) {
        CeremonyOptions options = startPasswordless();
        assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(
            service.finishAuthentication(options.id(), stranger.get(options), SESSION)));
      }

      CeremonyOptions options = startPasswordless();
      assertInstanceOf(CeremonyError.Throttled.class, failure(service.finishAuthentication(
          options.id(), alice.get(options), SESSION)), "the address has used up its refusals");
      CeremonyBinding otherAddress =
          new CeremonyBinding("session-other-address", ORIGIN, Optional.of("192.0.2.200"));
      CeremonyOptions elsewhere = success(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, otherAddress)));
      success(service.finishAuthentication(elsewhere.id(), alice.get(elsewhere), otherAddress));
    }
  }

  @Nested
  @DisplayName("WA-CAP - capacity budgets of the ceremony store (decision S4b-D3)")
  class CapacityBudgets {

    @Test
    @DisplayName("anonymous starts that fill the passwordless budget leave second factor and step-up open")
    void passwordlessBudgetIsApart() {
      WebAuthnConfiguration small = WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN)
          .attestationTrustAnchor(TestAttestationUtil.load3tierTestRootCACertificate())
          .capacity(16, 8).passwordlessCapacity(4).build();
      service = builder(credentials, small).build();
      register(ALICE, packedKey());

      int opened = 0;
      CeremonyError refusal = null;
      while (refusal == null && opened < 64) {
        Result<CeremonyOptions, CeremonyError> started = service.startAuthentication(
            new AuthenticationRequest.Passwordless(TenantId.DEFAULT, new CeremonyBinding(
                "anonymous-" + opened, ORIGIN, Optional.of("198.51.100." + (opened + 1)))));
        if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> no) {
          refusal = no.error();
        } else {
          opened++;
        }
      }
      assertEquals(4, opened, "the passwordless budget");
      assertEquals(new CeremonyError.Throttled(small.challengeTtl()), refusal);

      success(service.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION)));
      success(service.startAuthentication(new AuthenticationRequest.StepUp(
          TenantId.DEFAULT, ALICE, SESSION, UserVerification.REQUIRED)));
    }

    @Test
    @DisplayName("a passwordless ceremony in its own budget still finishes once")
    void passwordlessCeremonyFinishesOnce() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      CeremonyOptions passwordless = startPasswordless();
      success(service.finishAuthentication(passwordless.id(), browser.get(passwordless), SESSION));
      assertInstanceOf(CeremonyError.ChallengeUnknownOrUsed.class, failure(
          service.finishAuthentication(passwordless.id(), browser.get(passwordless), SESSION)));
    }

    @Test
    @DisplayName("the default throttle refuses before either default budget is full")
    void defaultGlobalLimitsFitTheBudgets() {
      WebAuthnConfiguration defaults = service.configuration();
      AbuseLimitsPolicy policy = AbuseLimitsPolicy.defaults();
      assertEquals(4_000, defaults.maxPendingPasswordlessCeremonies());
      assertEquals(6_000, defaults.maxPendingAccountCeremonies());
      assertFits(policy.limit(AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.GLOBAL)
          .orElseThrow(), defaults.challengeTtl(), defaults.maxPendingPasswordlessCeremonies());
      assertFits(policy.limit(AbuseAttemptType.WEBAUTHN_CEREMONY_START, AbuseDimension.GLOBAL)
          .orElseThrow(), defaults.challengeTtl(), defaults.maxPendingAccountCeremonies());
    }

    private static void assertFits(AbuseLimitsPolicy.Limit limit, Duration ttl, int budget) {
      long windowsPerLifetime = (ttl.toMillis() + limit.window().toMillis() - 1)
          / limit.window().toMillis();
      assertTrue((long) limit.blockAt() * windowsPerLifetime <= budget,
          () -> limit.blockAt() + " starts per " + limit.window() + " over " + ttl
              + " exceed the budget of " + budget);
    }
  }

  @Nested
  @DisplayName("RF11 - the registration volume and the assertion failures of an account are throttled")
  class AccountLimits {

    private static final CeremonyBinding OTHER_ADDRESS =
        new CeremonyBinding("session-0815", ORIGIN, Optional.of("192.0.2.200"));

    private DefaultWebAuthnCeremonyService throttledBy(AbuseAttemptType type, int blockAt) {
      return throttledBy(type, blockAt, credentials);
    }

    private DefaultWebAuthnCeremonyService throttledBy(AbuseAttemptType type, int blockAt,
                                                       WebAuthnCredentialStore keyStore) {
      AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder().with(type, AbuseDimension.USERNAME,
          new AbuseLimitsPolicy.Limit(Duration.ofHours(1), 0, 0, blockAt, Duration.ofSeconds(1),
              Duration.ofMinutes(10))).build();
      return builder(keyStore).abuseDetection(new InMemoryAbuseDetectionService(policy, audit))
          .build();
    }

    private CeremonyOptions startRegistration(SubjectId subject) {
      freshProof(subject, SESSION);
      return success(service.startRegistration(
          RegistrationRequest.forAccount(TenantId.DEFAULT, subject, subject.value(), SESSION)));
    }

    @Test
    @DisplayName("the default limit: the twenty-first registration of an account within an hour is throttled for an hour")
    void defaultRegistrationLimitPerAccount() {
      for (int i = 0; i < 20; i++) {
        register(ALICE, packedKey());
      }
      CeremonyOptions options = startRegistration(ALICE);

      CeremonyError refusal = failure(service.finishRegistration(options.id(),
          packedKey().create(options), SESSION));

      assertEquals(new CeremonyError.Throttled(Duration.ofHours(1)), refusal);
      assertEquals(20, credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID).size());
      SecurityKeyRegistrationRejected rejected = audit.single(SecurityKeyRegistrationRejected.class);
      assertEquals("alice", rejected.subjectId());
      assertEquals("webauthn/throttled", rejected.failureCode());
      // the limit is the account's: another account from the same address still registers
      register(BOB, packedKey(),
          new CeremonyBinding("session-bob", ORIGIN, SESSION.clientAddress()));

      clock.advance(Duration.ofHours(1).plusSeconds(1));
      register(ALICE, packedKey());
      assertEquals(21, credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID).size());
    }

    @Test
    @DisplayName("refused attestations count as well as accepted keys: the counter is a volume")
    void refusedRegistrationsCount() {
      service = throttledBy(AbuseAttemptType.WEBAUTHN_REGISTRATION, 2);
      CeremonyOptions first = startRegistration(ALICE);
      CeremonyOptions second = startRegistration(ALICE);
      EmulatedBrowser browser = packedKey();
      assertFalse(service.finishRegistration(first.id(), browser.create(second), SESSION)
          .isSuccess(), "a credential for another ceremony is refused");
      success(service.finishRegistration(second.id(), packedKey().create(second), SESSION));

      CeremonyOptions third = startRegistration(ALICE);
      assertInstanceOf(CeremonyError.Throttled.class, failure(service.finishRegistration(
          third.id(), packedKey().create(third), SESSION)));
      assertEquals(1, credentials.listFor(TenantId.DEFAULT, ALICE, RP_ID).size());
    }

    @Test
    @DisplayName("an outage of the key store gives the admission back")
    void storeOutageIsNotCounted() {
      AtomicBoolean down = new AtomicBoolean(true);
      // the real store; the proxy only lets it fail while it is down
      WebAuthnCredentialStore failing = (WebAuthnCredentialStore) Proxy.newProxyInstance(
          WebAuthnCredentialStore.class.getClassLoader(),
          new Class<?>[] {WebAuthnCredentialStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("addIfNotRemovedSince") && down.get()) {
              throw new IllegalStateException("store down");
            }
            try {
              return method.invoke(credentials, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      service = throttledBy(AbuseAttemptType.WEBAUTHN_REGISTRATION, 1, failing);
      CeremonyOptions during = startRegistration(ALICE);
      assertInstanceOf(CeremonyError.Unavailable.class, failure(service.finishRegistration(
          during.id(), packedKey().create(during), SESSION)));
      down.set(false);

      CeremonyOptions after = startRegistration(ALICE);
      success(service.finishRegistration(after.id(), packedKey().create(after), SESSION));
      CeremonyOptions next = startRegistration(ALICE);
      assertInstanceOf(CeremonyError.Throttled.class, failure(service.finishRegistration(
          next.id(), packedKey().create(next), SESSION)));
    }

    @Test
    @DisplayName("failed signature checks count on the account, whatever the address and the kind of sign-in")
    void assertionFailuresPerAccount() {
      EmulatedBrowser alice = packedKey();
      EmulatedBrowser bob = packedKey();
      register(ALICE, alice);
      register(BOB, bob, CeremonyBinding.of("session-bob", ORIGIN));
      service = throttledBy(AbuseAttemptType.WEBAUTHN_ASSERTION, 2);
      for (int i = 0; i < 2; i++) {
        CeremonyOptions options = startSecondFactor(ALICE);
        assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(service.finishAuthentication(
            options.id(), alice.getWithBrokenSignature(options), SESSION)));
      }

      CeremonyOptions elsewhere = success(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, OTHER_ADDRESS)));
      assertInstanceOf(CeremonyError.Throttled.class, failure(service.finishAuthentication(
          elsewhere.id(), alice.get(elsewhere), OTHER_ADDRESS)),
          "the account has used up its failures, also for a passkey from another address");
      assertTrue(success(service.securityKeyLockout(ALICE, SESSION)).isEmpty(),
          "the security-key path itself is not locked yet");
      CeremonyOptions forBob = success(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, SESSION)));
      success(service.finishAuthentication(forBob.id(), bob.get(forBob), SESSION));
    }

    @Test
    @DisplayName("a verified sign-in clears the failures of the account")
    void verifiedSignInClears() {
      EmulatedBrowser alice = packedKey();
      register(ALICE, alice);
      service = throttledBy(AbuseAttemptType.WEBAUTHN_ASSERTION, 2);
      for (int round = 0; round < 3; round++) {
        CeremonyOptions broken = startSecondFactor(ALICE);
        assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(service.finishAuthentication(
            broken.id(), alice.getWithBrokenSignature(broken), SESSION)));
        CeremonyOptions options = startSecondFactor(ALICE);
        success(service.finishAuthentication(options.id(), alice.get(options), SESSION));
      }
    }

    private DefaultWebAuthnCeremonyService limitedBy(AbuseDimension dimension,
                                                     AbuseLimitsPolicy.Limit limit,
                                                     WebAuthnCredentialStore keyStore) {
      AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
          .with(AbuseAttemptType.WEBAUTHN_ASSERTION, dimension, limit).build();
      return builder(keyStore).abuseDetection(new InMemoryAbuseDetectionService(policy, audit))
          .build();
    }

    private AbuseDecision accountCounter() {
      return service.abuseDetection().evaluate(new AbuseAttemptContext(
          AbuseAttemptType.WEBAUTHN_ASSERTION, Optional.of(ALICE.value()), Optional.empty(),
          TenantId.DEFAULT, clock.instant()));
    }

    private void brokenSignature(EmulatedBrowser browser) {
      CeremonyOptions options = startSecondFactor(ALICE);
      assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(service.finishAuthentication(
          options.id(), browser.getWithBrokenSignature(options), SESSION)));
    }

    @Test
    @DisplayName("a refusal at the step-up threshold waits for the window of the limit, not one second, and counts nothing")
    void stepUpRefusalCarriesTheWindow() {
      EmulatedBrowser alice = packedKey();
      register(ALICE, alice);
      Duration window = Duration.ofMinutes(15);
      service = limitedBy(AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(window, 0, 2, 3,
          Duration.ofSeconds(1), Duration.ofHours(2)), credentials);
      brokenSignature(alice);
      brokenSignature(alice);

      for (int i = 0; i < 3; i++) {
        CeremonyOptions options = startSecondFactor(ALICE);
        assertEquals(new CeremonyError.Throttled(window), failure(service.finishAuthentication(
            options.id(), alice.get(options), SESSION)),
            "refused at the step-up threshold, attempt " + (i + 1));
      }
      assertInstanceOf(AbuseDecision.RequireAdditionalCheck.class, accountCounter(),
          "the refusals counted nothing, so the block threshold was not reached");

      clock.advance(window.plusSeconds(1));
      CeremonyOptions options = startSecondFactor(ALICE);
      success(service.finishAuthentication(options.id(), alice.get(options), SESSION));
    }

    @Test
    @DisplayName("the default limit names its window of 15 minutes for the step-up refusal of an account")
    void defaultStepUpWindow() {
      assertEquals(Optional.of(Duration.ofMinutes(15)), service.abuseDetection().limitWindow(
          AbuseAttemptType.WEBAUTHN_ASSERTION, AbuseDimension.USERNAME));
    }

    @Test
    @DisplayName("a throttle that names no window: the step-up refusal waits an hour")
    void stepUpRefusalFallsBackWithoutAWindow() {
      EmulatedBrowser alice = packedKey();
      register(ALICE, alice);
      AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder().with(
          AbuseAttemptType.WEBAUTHN_ASSERTION, AbuseDimension.USERNAME,
          new AbuseLimitsPolicy.Limit(Duration.ofMinutes(15), 0, 1, 0, Duration.ofSeconds(1),
              Duration.ofMinutes(15))).build();
      InMemoryAbuseDetectionService counters = new InMemoryAbuseDetectionService(policy, audit);
      // a real implementation written before 00.86.00: it does not override limitWindow
      AbuseDetectionService older = new AbuseDetectionService() {
        @Override
        public AbuseDecision evaluate(AbuseAttemptContext context) {
          return counters.evaluate(context);
        }

        @Override
        public void recordOutcome(AbuseAttemptContext context, AttemptOutcome outcome) {
          counters.recordOutcome(context, outcome);
        }

        @Override
        public AbuseDecision admit(AbuseAttemptContext context) {
          return counters.admit(context);
        }

        @Override
        public void complete(AbuseAttemptContext context, AttemptOutcome outcome) {
          counters.complete(context, outcome);
        }

        @Override
        public void abandon(AbuseAttemptContext context) {
          counters.abandon(context);
        }
      };
      service = builder().abuseDetection(older).build();
      brokenSignature(alice);

      CeremonyOptions options = startSecondFactor(ALICE);
      assertEquals(new CeremonyError.Throttled(
              DefaultWebAuthnCeremonyService.STEP_UP_RETRY_AFTER_FALLBACK),
          failure(service.finishAuthentication(options.id(), alice.get(options), SESSION)));
      assertEquals(Duration.ofHours(1), DefaultWebAuthnCeremonyService.STEP_UP_RETRY_AFTER_FALLBACK);
    }

    @Test
    @DisplayName("the assertions of an account are admitted without the client address: no volume cap on a shared address")
    void accountAssertionsLeaveTheAddressCounterAlone() {
      EmulatedBrowser alice = packedKey();
      register(ALICE, alice);
      service = limitedBy(AbuseDimension.CLIENT_ADDRESS, new AbuseLimitsPolicy.Limit(
          Duration.ofHours(1), 0, 0, 2, Duration.ofSeconds(1), Duration.ofMinutes(30)),
          credentials);

      for (int i = 0; i < 3; i++) {
        CeremonyOptions options = startSecondFactor(ALICE);
        success(service.finishAuthentication(options.id(), alice.get(options), SESSION));
      }
      brokenSignature(alice);
      CeremonyOptions passwordless = startPasswordless();
      success(service.finishAuthentication(passwordless.id(), alice.get(passwordless), SESSION));

      assertInstanceOf(AbuseDecision.Allow.class, service.abuseDetection().evaluate(
          new AbuseAttemptContext(AbuseAttemptType.WEBAUTHN_ASSERTION, Optional.empty(),
              SESSION.clientAddress(), TenantId.DEFAULT, clock.instant())),
          "five assertions from one address, none of them on its counter");
    }

    @Test
    @DisplayName("a locked security-key path, a refused counter update and a store outage give the account admission back")
    void endsWithoutAVerdictAreGivenBack() {
      EmulatedBrowser alice = packedKey();
      WebAuthnCredentialRecord key = register(ALICE, alice);
      AtomicBoolean down = new AtomicBoolean();
      AtomicBoolean moveOn = new AtomicBoolean();
      // the real store; the proxy lets an update fail or lose against a parallel change
      WebAuthnCredentialStore unreliable = (WebAuthnCredentialStore) Proxy.newProxyInstance(
          WebAuthnCredentialStore.class.getClassLoader(),
          new Class<?>[] {WebAuthnCredentialStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("update")) {
              if (down.get()) {
                throw new IllegalStateException("store down");
              }
              if (moveOn.getAndSet(false)) {
                WebAuthnCredentialRecord current = credentials.find(TenantId.DEFAULT, RP_ID,
                    key.credentialId()).orElseThrow();
                success(credentials.update(current, current.withLabel("renamed meanwhile")));
              }
            }
            try {
              return method.invoke(credentials, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      // one failure of the account is enough to block it: anything counted would show
      service = limitedBy(AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
          Duration.ofHours(1), 0, 0, 1, Duration.ofSeconds(1), Duration.ofHours(1)), unreliable);

      down.set(true);
      CeremonyOptions duringOutage = startSecondFactor(ALICE);
      assertInstanceOf(CeremonyError.Unavailable.class, failure(service.finishAuthentication(
          duringOutage.id(), alice.get(duringOutage), SESSION)));
      down.set(false);
      assertInstanceOf(AbuseDecision.Allow.class, accountCounter(), "an outage is no verdict");

      moveOn.set(true);
      CeremonyOptions raced = startSecondFactor(ALICE);
      assertInstanceOf(CeremonyError.Unavailable.class, failure(service.finishAuthentication(
          raced.id(), alice.get(raced), SESSION)));
      assertFalse(moveOn.get(), "the parallel change happened");
      assertInstanceOf(AbuseDecision.Allow.class, accountCounter(),
          "a refused counter update is no verdict");

      LoginAttemptContext lockedBy = LoginAttemptContext.now(ALICE.value(),
          SESSION.clientAddress().orElseThrow(), null);
      for (int i = 0; i < 5; i++) {
        paths.recordFailure(SignInPath.SECURITY_KEY, lockedBy);
      }
      assertTrue(success(service.securityKeyLockout(ALICE, SESSION)).isPresent());
      CeremonyOptions locked = startSecondFactor(ALICE);
      assertInstanceOf(CeremonyError.Throttled.class, failure(service.finishAuthentication(
          locked.id(), alice.get(locked), SESSION)));
      assertInstanceOf(AbuseDecision.Allow.class, accountCounter(),
          "a locked security-key path is no verdict of this counter");

      clock.advance(Duration.ofHours(5));
      brokenSignature(alice);
      assertInstanceOf(AbuseDecision.Block.class, accountCounter(),
          "a failed signature check does count");
    }
  }

  @Nested
  @DisplayName("services(): the WebAuthnServices bundle from the evaluator the ceremonies decide with (S9)")
  class Bundle {

    private final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(
        SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.required(ADMIN, Set.of(MODEL)))));

    private DefaultWebAuthnCeremonyService over(SecurityKeyRules rules) {
      return DefaultWebAuthnCeremonyService.builder(
              WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN)
                  .attestationTrustAnchor(TestAttestationUtil.load3tierTestRootCACertificate())
                  .build(),
              credentials, accounts, rules)
          .signInPaths(paths)
          .build();
    }

    @Test
    @DisplayName("services() takes the evaluator and the role store of SecurityKeyRules.of(...)")
    void fromTheRules() {
      DefaultWebAuthnCeremonyService ceremonies =
          over(SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE));

      eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices bundle =
          ceremonies.services().build();

      assertTrue(bundle.evaluator() == evaluator, "the evaluator of the rules");
      assertTrue(bundle.roleStore() == roles, "the role store of the rules");
      assertTrue(bundle.ceremonies() == ceremonies);
      assertTrue(bundle.credentials() == credentials);
      assertTrue(bundle.accountStates() == accounts);
      assertTrue(bundle.signInPaths() == paths);
      assertEquals(RP_ID, bundle.rpId());
      assertEquals(Set.of(ORIGIN), bundle.origins());
      assertEquals(1, bundle.attestationTrustAnchorCount());
    }

    @Test
    @DisplayName("services(evaluator, roleStore) refuses another policy or another role store of SecurityKeyRules.of(...)")
    void divergentRefused() {
      DefaultWebAuthnCeremonyService ceremonies =
          over(SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE));
      SecurityKeyPolicyEvaluator optional = SecurityKeyPolicyEvaluator.of(
          SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.optional(ADMIN))));

      org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
          () -> ceremonies.services(optional, roles));
      org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
          () -> ceremonies.services(evaluator, new InMemoryRoleAssignmentStore()));
      // an equal policy in another evaluator and the decorated store are the same rules
      assertEquals(evaluator.policy(), ceremonies.services(
              SecurityKeyPolicyEvaluator.of(evaluator.policy()),
              new eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore(
                  roles, new eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore()))
          .build().policy());
    }

    @Test
    @DisplayName("rules of the application: services() refuses, services(evaluator, roleStore) trusts the caller")
    void applicationRules() {
      DefaultWebAuthnCeremonyService ceremonies = over((tenant, subject) ->
          evaluator.effectiveRule(Set.of()).mapError(Object::toString));

      org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
          ceremonies::services);
      assertTrue(ceremonies.services(evaluator, roles).build().evaluator() == evaluator);
    }
  }

  @Nested
  @DisplayName("session reference, dummy key and suspension (Architecture 6.3, 6.7, 6.9)")
  class Hardening {

    @Test
    @DisplayName("the audit carries the session reference of the session, whatever scope the binding has")
    void sessionReferenceWithoutScope() {
      EmulatedBrowser browser = packedKey();
      register(ALICE, browser);
      CeremonyBinding scoped = SESSION.withScope("vaadin|ui-3|passwordless");
      CeremonyOptions options = success(service.startAuthentication(
          new AuthenticationRequest.Passwordless(TenantId.DEFAULT, scoped)));

      success(service.finishAuthentication(options.id(), browser.get(options), scoped));

      assertEquals(SessionRef.of("session-4711"),
          audit.single(SecurityKeySignInSucceeded.class).sessionRef(),
          "the SessionRef of the HTTP session id, as login, rotation and logout carry it");
      assertInstanceOf(CeremonyError.BindingMismatch.class, failure(service.finishAuthentication(
              success(service.startAuthentication(
                  new AuthenticationRequest.Passwordless(TenantId.DEFAULT, scoped))).id(),
              "{}", SESSION.withScope("vaadin|ui-4|passwordless"))),
          "another scope of the same session is another binding");
    }

    @Test
    @DisplayName("an unknown credential id is checked against a dummy key up to the signature")
    void unknownKeyMeetsTheDummy() {
      EmulatedBrowser stranger = packedKey();
      register(BOB, stranger);
      credentials.removeAllFor(TenantId.DEFAULT, BOB, RP_ID);
      CeremonyOptions options = startPasswordless();
      String json = stranger.get(options);
      WebAuthnCeremonies ceremonies = new WebAuthnCeremonies(service.configuration());
      byte[] challenge = Base64.getUrlDecoder().decode(
          stranger.tree(options).get("challenge").asString());
      PendingCeremony pending = new PendingCeremony(CeremonyKind.PASSWORDLESS, challenge,
          SESSION.digest(), SESSION.origin(), options.expiresAt(), Optional.empty(), null,
          UserVerification.REQUIRED, Set.of());

      Result<eu.jsentinel.jcustos.webauthn.VerifiedAssertion, CeremonyError> dummy =
          ceremonies.verifyAgainstDummyKey(pending,
              ceremonies.parseAssertion(json).getOrThrow());

      assertInstanceOf(CeremonyError.SignatureInvalid.class, failure(dummy),
          "the dummy check ran the signature check, as for a stored key");
      assertInstanceOf(CeremonyError.CredentialUnknown.class, failure(
          service.finishAuthentication(options.id(), json, SESSION)),
          "the service still refuses the unknown key as unknown");
    }

    @Test
    @DisplayName("a suspension that loses its compare-and-set is re-read and retried (clone stays out)")
    void suspensionSurvivesALostRace() {
      EmulatedBrowser browser = packedKey();
      WebAuthnCredentialRecord key = register(ALICE, browser);
      success(credentials.update(key, key.afterAssertion(1_000_000, false, clock.instant())));
      AtomicBoolean raced = new AtomicBoolean();
      // a real store; the proxy only lets a parallel sign-in move the key on first
      WebAuthnCredentialStore racing = (WebAuthnCredentialStore) Proxy.newProxyInstance(
          WebAuthnCredentialStore.class.getClassLoader(),
          new Class<?>[] {WebAuthnCredentialStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("update")
                && ((WebAuthnCredentialRecord) args[1]).status()
                == KeyStatus.SUSPENDED_COUNTER_REGRESSION
                && raced.compareAndSet(false, true)) {
              WebAuthnCredentialRecord current = credentials.find(TenantId.DEFAULT, RP_ID,
                  key.credentialId()).orElseThrow();
              success(credentials.update(current, current.withLabel("renamed meanwhile")));
            }
            try {
              return method.invoke(credentials, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      DefaultWebAuthnCeremonyService racingService = builder(racing).build();
      CeremonyOptions options = success(racingService.startAuthentication(
          new AuthenticationRequest.SecondFactor(TenantId.DEFAULT, ALICE, SESSION)));

      assertInstanceOf(CeremonyError.SignCountRegressed.class, failure(
          racingService.finishAuthentication(options.id(), browser.get(options), SESSION)));

      assertTrue(raced.get(), "the parallel change happened");
      assertEquals(KeyStatus.SUSPENDED_COUNTER_REGRESSION,
          credentials.find(TenantId.DEFAULT, RP_ID, key.credentialId()).orElseThrow().status());
      assertEquals(1, audit.of(SecurityKeySignCountRegressed.class).size());
    }
  }

  /**
   * Records every audit event and the {@link AuditTenant} scope it was published in (SC022); a
   * real sink, not a mock.
   */
  private static final class RecordingAudit implements JCustosAuditService {
    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();
    private final Map<AuditEvent, Optional<TenantId>> tenants =
        Collections.synchronizedMap(new IdentityHashMap<>());

    @Override
    public void publish(AuditEvent event) {
      tenants.put(event, AuditTenant.current());
      events.add(event);
    }

    Optional<TenantId> tenantOf(AuditEvent event) {
      Optional<TenantId> tenant = tenants.get(event);
      assertNotNull(tenant, "not recorded: " + event);
      return tenant;
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }

    <T extends AuditEvent> List<T> of(Class<T> type) {
      return events.stream().filter(type::isInstance).map(type::cast).toList();
    }

    <T extends AuditEvent> T single(Class<T> type) {
      List<T> found = of(type);
      assertEquals(1, found.size(), "expected one " + type.getSimpleName() + ": " + events);
      return found.getFirst();
    }
  }
}
