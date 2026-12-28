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
package eu.jsentinel.jcustos.credential.webauthn.account;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.EnrolmentLinkIssued;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SecurityKeysReset;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.InMemoryRememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.CredentialTestKit;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyMode;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.recovery.DefaultRecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeEligibility;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecurityKeyRequirementTracker;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionCheck;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStatus;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S6, core (00.86.00; Architecture-WebAuthn 4.5, 5.6, 5.8): an administrator removes a key of
 * another account, resets all keys with a one-time enrolment link and issues a link on its own -
 * never for the own account (four-eyes rule), only with a fresh proof and a reason, and always
 * audited. Real in-memory stores, the real step-up service, the real recovery-code service and
 * the real enrolment-link store. No mocks; the failing stores are JDK dynamic proxies.
 */
@DisplayName("S6 - SecurityKeyAdministration")
class DefaultSecurityKeyAdministrationTest {

  static final String RP_ID = "login.example.com";
  static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final SubjectId ADMIN = SubjectId.of("admin");
  static final SubjectId ALICE = SubjectId.of("alice");
  static final SubjectId BOB = SubjectId.of("bob");
  static final SessionId ADMIN_SESSION = new SessionId("session-admin-1");
  static final SessionId ALICE_SESSION = new SessionId("session-alice-1");
  static final String REASON = "Ticket 4711: both keys lost";

  /** Hardware requirement: two attested keys of the allow list. */
  static final RoleName OFFICE = new RoleName("office");
  /** Optional rule: recovery codes allowed. */
  static final RoleName EDITOR = new RoleName("editor");
  /** Passwordless optional rule. */
  static final RoleName KIOSK = new RoleName("kiosk");
  static final UUID NITROKEY = UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a");

  final CredentialTestKit kit = new CredentialTestKit();
  final CredentialTestKit.MutableClock clock = new CredentialTestKit.MutableClock(T0);
  final CredentialTestKit.RecordingAudit audit = new CredentialTestKit.RecordingAudit();
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
      List.of(RoleSecurityKeyRule.required(OFFICE, Set.of(NITROKEY)),
          RoleSecurityKeyRule.optional(EDITOR),
          RoleSecurityKeyRule.optional(KIOSK).withMode(SecurityKeyMode.PASSWORDLESS))));
  final VersionBumpingRoleAssignmentStore roles = new VersionBumpingRoleAssignmentStore(
      new InMemoryRoleAssignmentStore(), new InMemoryJCustosVersionStore());
  final InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
  final InMemorySecurityKeyAccountStateStore accountStates =
      new InMemorySecurityKeyAccountStateStore();
  final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  final StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
      AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit, clock);
  final List<String> changes = new ArrayList<>();
  final InMemorySingleUseTokenStore<EnrolmentLinkRecord> linkStore =
      new InMemorySingleUseTokenStore<>();
  final EnrolmentLinkStore links = new EnrolmentLinkStore(
      EnrolmentLinkStore.service(linkStore, new TokenDigestService(), clock));
  final InMemorySingleUseTokenStore<RecoveryCodeRecord> codeStore =
      new InMemorySingleUseTokenStore<>();
  final DefaultRecoveryCodeService recoveryCodes = new DefaultRecoveryCodeService(codeStore,
      kit.hashing, RecoveryCodeEligibility.byRoles(evaluator,
      (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
      () -> NoopRoleHierarchy.INSTANCE), stepUp,
      SignInPathPolicies.of(new InMemoryLoginAttemptPolicy()))
      .withClock(clock).withAudit(audit);
  final DefaultSecurityKeyAccountService accounts = accountsOver(keys);
  final DefaultSecurityKeyAdministration administration =
      new DefaultSecurityKeyAdministration(accounts, stepUp, links, recoveryCodes);

  private int keyCounter;

  DefaultSecurityKeyAdministrationTest() {
    roles.addListener(new SecurityKeyRequirementTracker(evaluator, accountStates,
        new StoreSecondFactorInventorySource(keys, RP_ID), RP_ID, audit, clock,
        new SecureRandom(), NoopRoleHierarchy.INSTANCE));
  }

  // ---------------------------------------------------------------------------------------
  // fixture

  DefaultSecurityKeyAccountService accountsOver(WebAuthnCredentialStore store) {
    return withoutListener(store)
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause));
  }

  /** The account service as an integrator wires it without the "optional" listener. */
  DefaultSecurityKeyAccountService withoutListener(WebAuthnCredentialStore store) {
    return new DefaultSecurityKeyAccountService(store, accountStates, evaluator, roles, stepUp,
        RP_ID)
        .withHierarchy(NoopRoleHierarchy.INSTANCE)
        .withClock(clock)
        .withAudit(audit);
  }

  void grant(SubjectId subject, RoleName... granted) {
    roles.setRoles(new RoleAssignmentKey(TENANT, subject), Set.of(granted));
  }

  UserHandle handle(SubjectId subject) {
    return accountStates.find(TENANT, subject, RP_ID).map(SecurityKeyAccountState::userHandle)
        .orElseGet(() -> accountStates.createIfAbsent(SecurityKeyAccountState.initial(TENANT,
            subject, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow().userHandle());
  }

  WebAuthnCredentialRecord hardwareKey(SubjectId subject) {
    int number = ++keyCounter;
    byte[] id = (subject.value() + "-credential-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    WebAuthnCredentialRecord key = new WebAuthnCredentialRecord(TENANT, subject, RP_ID,
        new CredentialId(id), handle(subject), publicKey, 0, Optional.of(NITROKEY),
        Set.of(KeyTransport.USB), "packed", AttestationTrust.TRUSTED_ANCHOR, Optional.of(true),
        true, false, false, "key " + number, KeyStatus.ACTIVE, clock.instant(),
        Optional.empty(), 0L);
    clock.advance(Duration.ofSeconds(1));
    return keys.add(key).getOrThrow();
  }

  /** The administrator confirmed the session with a security key just now. */
  void adminProvesKey() {
    assurances.recordProof(ADMIN_SESSION, TENANT, ADMIN,
        AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
  }

  SecurityKeyAdminAction action() {
    return new SecurityKeyAdminAction(TENANT, ADMIN, REASON, ADMIN_SESSION);
  }

  <E extends AuditEvent> List<E> audited(Class<E> type) {
    return audit.events.stream().filter(type::isInstance).map(type::cast).toList();
  }

  static <T> T success(Result<T, KeyAdministrationError> result) {
    if (result instanceof Result.Failure<T, KeyAdministrationError> failure) {
      throw new AssertionError("expected success, got " + failure.error());
    }
    return result.getOrThrow();
  }

  static <T> KeyAdministrationError failure(Result<T, KeyAdministrationError> result) {
    if (result instanceof Result.Failure<T, KeyAdministrationError> failure) {
      return failure.error();
    }
    throw new AssertionError("expected a failure, got " + result.getOrThrow());
  }

  /** A key store that fails only on {@code removeAllFor} - a JDK dynamic proxy. */
  static WebAuthnCredentialStore failingResetOf(WebAuthnCredentialStore delegate) {
    return (WebAuthnCredentialStore) Proxy.newProxyInstance(
        WebAuthnCredentialStore.class.getClassLoader(),
        new Class<?>[]{WebAuthnCredentialStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("removeAllFor")) {
            throw new IllegalStateException("store down");
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }

  // ---------------------------------------------------------------------------------------

  @Nested
  @DisplayName("four-eyes rule")
  class FourEyes {

    @Test
    @DisplayName("an administrator resets, removes and issues nothing for the own account")
    void ownAccount_isRefused_andNothingChanges() {
      grant(ADMIN, OFFICE);
      WebAuthnCredentialRecord own = hardwareKey(ADMIN);
      hardwareKey(ADMIN);
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.SelfActionRefused.class,
          failure(administration.resetKeys(TENANT, ADMIN, action())));
      assertInstanceOf(KeyAdministrationError.SelfActionRefused.class,
          failure(administration.removeKey(TENANT, ADMIN, own.credentialId(), action())));
      assertInstanceOf(KeyAdministrationError.SelfActionRefused.class,
          failure(administration.issueEnrolmentLink(TENANT, ADMIN, action())));

      assertEquals(2, keys.listFor(TENANT, ADMIN, RP_ID).size(), "no key removed");
      assertTrue(links.openFor(TENANT, ADMIN).isEmpty(), "no link issued");
      assertTrue(audited(SecurityKeysReset.class).isEmpty());
      assertTrue(audited(SecurityKeyRemoved.class).isEmpty());
      assertTrue(audited(EnrolmentLinkIssued.class).isEmpty());
      assertTrue(changes.isEmpty());
      List<AccessDenied> denied = audited(AccessDenied.class);
      assertEquals(3, denied.size(), "every refused attempt is audited");
      assertEquals("admin", denied.getFirst().subjectId());
      assertEquals(DefaultSecurityKeyAdministration.AUDIT_ROUTE, denied.getFirst().route());
      assertEquals(KeyAdministrationError.SELF_ACTION_REFUSED, denied.getFirst().reason());
      denied.forEach(record -> assertEquals(Optional.of(TENANT), audit.tenantOf(record),
          "SC022: published in the audit tenant scope of the account"));
    }

    @Test
    @DisplayName("another spelling of the own name is the own account as well")
    void otherSpellingOfOwnName_isRefused() {
      hardwareKey(SubjectId.of("Admin"));
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.SelfActionRefused.class,
          failure(administration.resetKeys(TENANT, SubjectId.of("Admin"), action())));
      assertInstanceOf(KeyAdministrationError.SelfActionRefused.class,
          failure(administration.resetKeys(TENANT, SubjectId.of(" ADMIN "), action())));
      assertEquals(1, keys.listFor(TENANT, SubjectId.of("Admin"), RP_ID).size());
    }

    @Test
    @DisplayName("the same name in another tenant is another account")
    void sameNameInAnotherTenant_isAnotherAccount() {
      TenantId other = new TenantId("other");
      assertTrue(action().concernsOwnAccount(TENANT, ADMIN));
      assertFalse(action().concernsOwnAccount(other, ADMIN));
      assertFalse(action().concernsOwnAccount(TENANT, ALICE));
    }
  }

  @Nested
  @DisplayName("fresh proof of the administrator")
  class FreshProof {

    @Test
    @DisplayName("without a fresh security key nothing changes; the password alone is not enough")
    void withoutFreshKey_isRefused() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord key = hardwareKey(ALICE);
      assurances.recordProof(ADMIN_SESSION, TENANT, ADMIN,
          AuthenticationProof.password(clock.instant()), clock.instant()).getOrThrow();

      KeyAdministrationError.FreshProofRequired required = assertInstanceOf(
          KeyAdministrationError.FreshProofRequired.class,
          failure(administration.resetKeys(TENANT, ALICE, action())));
      assertEquals(DefaultSecurityKeyAdministration.DEFAULT_FRESH_PROOF, required.requirement());
      assertEquals(Set.of(ProofMethod.SECURITY_KEY), required.requirement().accepted());
      assertInstanceOf(KeyAdministrationError.FreshProofRequired.class,
          failure(administration.removeKey(TENANT, ALICE, key.credentialId(), action())));
      assertInstanceOf(KeyAdministrationError.FreshProofRequired.class,
          failure(administration.issueEnrolmentLink(TENANT, ALICE, action())));
      assertEquals(1, keys.listFor(TENANT, ALICE, RP_ID).size());
      assertTrue(links.openFor(TENANT, ALICE).isEmpty());
    }

    @Test
    @DisplayName("a proof older than five minutes is stale")
    void staleProof_isRefused() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      adminProvesKey();
      clock.advance(Duration.ofMinutes(6));

      assertInstanceOf(KeyAdministrationError.FreshProofRequired.class,
          failure(administration.resetKeys(TENANT, ALICE, action())));
    }

    @Test
    @DisplayName("confirmFreshProof records the administrator's key, then the reset passes")
    void confirmFreshProof_admitsTheReset() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);

      StepUpCheck check = success(administration.confirmFreshProof(ADMIN_SESSION, TENANT, ADMIN,
          AuthenticationProof.deviceBoundKey(clock.instant(), true)));

      assertInstanceOf(StepUpCheck.Satisfied.class, check);
      success(administration.resetKeys(TENANT, ALICE, action()));
    }

    @Test
    @DisplayName("a requirement that accepts the password or an enrolment link is refused")
    void weakRequirement_isRefused() {
      assertThrows(IllegalArgumentException.class, () -> administration
          .withFreshProofRequirement(new StepUpRequirement(Duration.ofMinutes(5),
              Set.of(ProofMethod.PASSWORD, ProofMethod.SECURITY_KEY), false, "weak")));
      assertThrows(IllegalArgumentException.class, () -> administration
          .withFreshProofRequirement(new StepUpRequirement(Duration.ofMinutes(5),
              Set.of(ProofMethod.ENROLMENT_LINK), false, "weak")));
      assertEquals(Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP), administration
          .withFreshProofRequirement(StepUpRequirement.secondFactor(Duration.ofMinutes(5)))
          .freshProofRequirement().accepted());
    }
  }

  @Nested
  @DisplayName("SC048 - a reset against a recovery-code generation in flight")
  class ResetAgainstInFlightIssuance {

    /** Runs once, on the first call of {@code trigger} on the code store. */
    private final AtomicReference<Runnable> beforeIssue = new AtomicReference<>();
    private final AtomicReference<Runnable> afterRetire = new AtomicReference<>();

    /** The real in-memory code store; the JDK proxy only runs the window actions. */
    @SuppressWarnings("unchecked")
    private final SingleUseTokenStore<RecoveryCodeRecord> racingStore =
        (SingleUseTokenStore<RecoveryCodeRecord>) Proxy.newProxyInstance(
            SingleUseTokenStore.class.getClassLoader(), new Class<?>[]{SingleUseTokenStore.class},
            (proxy, method, args) -> {
              if (method.getName().equals("issueReplacingOpen")) {
                Runnable window = beforeIssue.getAndSet(null);
                if (window != null) {
                  window.run();
                }
              }
              Object result;
              try {
                result = method.invoke(codeStore, args);
              } catch (InvocationTargetException e) {
                throw e.getCause();
              }
              if (method.getName().equals("retireOpen")) {
                Runnable window = afterRetire.getAndSet(null);
                if (window != null) {
                  window.run();
                }
              }
              return result;
            });
    private final DefaultRecoveryCodeService racingCodes = new DefaultRecoveryCodeService(
        racingStore, kit.hashing, RecoveryCodeEligibility.byRoles(evaluator,
        (tenant, subject) -> roles.findRoles(new RoleAssignmentKey(tenant, subject)),
        () -> NoopRoleHierarchy.INSTANCE), stepUp,
        SignInPathPolicies.of(new InMemoryLoginAttemptPolicy()))
        .withClock(clock).withAudit(audit);
    private final DefaultSecurityKeyAdministration racingAdministration =
        new DefaultSecurityKeyAdministration(accounts, stepUp, links, racingCodes);

    private void aliceWithKeyAndProof() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      assurances.recordProof(ALICE_SESSION, TENANT, ALICE,
          AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
      adminProvesKey();
    }

    @Test
    @DisplayName("a generation admitted before the reset and stored after it is retired and refused")
    void generationStoredAfterTheReset_isRefused() {
      aliceWithKeyAndProof();
      List<KeysReset> resets = new ArrayList<>();
      // the request passed its fresh-proof check; the whole reset runs before it stores codes
      beforeIssue.set(() -> resets.add(success(racingAdministration.resetKeys(TENANT, ALICE,
          action()))));

      Result<IssuedRecoveryCodes, RecoveryCodeError> regenerated =
          racingCodes.regenerate(TENANT, ALICE, ALICE_SESSION);

      assertEquals(1, resets.size(), "the reset ran inside the window");
      assertInstanceOf(RecoveryCodeError.FreshProofRequired.class,
          ((Result.Failure<IssuedRecoveryCodes, RecoveryCodeError>) regenerated).error(),
          "no code leaves the service after the reset");
      assertEquals(0, racingCodes.remaining(TENANT, ALICE),
          "the generation stored after the reset is retired");
      assertTrue(keys.listFor(TENANT, ALICE, RP_ID).isEmpty());
    }

    @Test
    @DisplayName("a generation stored between the removal of the keys and the end of the reset is retired")
    void generationStoredDuringTheReset_isRetired() {
      aliceWithKeyAndProof();
      List<IssuedRecoveryCodes> inTheWindow = new ArrayList<>();
      // the first retirement of the reset has run; the request stores and hands out codes
      // before the reset removes the keys and the assurances
      afterRetire.set(() -> inTheWindow.add(racingCodes.regenerate(TENANT, ALICE, ALICE_SESSION)
          .getOrThrow()));

      KeysReset reset = success(racingAdministration.resetKeys(TENANT, ALICE, action()));

      assertEquals(1, inTheWindow.size(), "the generation was issued during the reset");
      assertEquals(0, racingCodes.remaining(TENANT, ALICE),
          "the second retirement takes the generation of the window");
      assertEquals(inTheWindow.getFirst().codes().size(), reset.retiredRecoveryCodes());
      assertTrue(assurances.find(ALICE_SESSION).isEmpty(), "the assurance is removed");
    }
  }

  @Nested
  @DisplayName("reset with enrolment link")
  class Reset {

    @Test
    @DisplayName("removes every key, retires the codes, issues one link, audits and revokes")
    void reset_removesKeys_issuesLink_audits() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      hardwareKey(ALICE);
      WebAuthnCredentialRecord bobKey = hardwareKey(BOB);
      assurances.recordProof(ALICE_SESSION, TENANT, ALICE,
          AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
      IssuedRecoveryCodes codes = recoveryCodes.regenerate(TENANT, ALICE, ALICE_SESSION)
          .getOrThrow();
      assertEquals(codes.codes().size(), recoveryCodes.remaining(TENANT, ALICE));
      adminProvesKey();

      KeysReset reset = success(administration.resetKeys(TENANT, ALICE, action()));

      assertEquals(2, reset.removedKeys());
      assertEquals(codes.codes().size(), reset.retiredRecoveryCodes());
      assertTrue(keys.listFor(TENANT, ALICE, RP_ID).isEmpty(), "every key of alice is gone");
      assertEquals(List.of(bobKey.credentialId()), keys.listFor(TENANT, BOB, RP_ID).stream()
          .map(WebAuthnCredentialRecord::credentialId).toList(), "bob keeps his key");
      assertEquals(0, recoveryCodes.remaining(TENANT, ALICE), "the codes are retired");
      assertEquals(T0.plus(Duration.ofHours(24)).plusSeconds(3), reset.link().expiresAt(),
          "24 hours (open point 6)");
      List<EnrolmentLinkRecord> open = links.openFor(TENANT, ALICE);
      assertEquals(1, open.size());
      assertEquals(EnrolmentLinkPurpose.ADMIN_RESET, open.getFirst().reason());
      assertEquals(Optional.of(ADMIN), open.getFirst().issuedBy());
      assertEquals(RP_ID, open.getFirst().rpId());

      SecurityKeysReset audited = audited(SecurityKeysReset.class).getFirst();
      assertEquals("alice", audited.subjectId());
      assertEquals("admin", audited.actor());
      assertEquals(REASON, audited.reason());
      assertEquals(2, audited.revokedKeys());
      assertNull(audited.approver());
      assertEquals(SessionRef.of(ADMIN_SESSION.value()), audited.sessionRef());
      EnrolmentLinkIssued issued = audited(EnrolmentLinkIssued.class).getFirst();
      assertEquals("alice", issued.subjectId());
      assertEquals(EnrolmentLinkPurpose.ADMIN_RESET, issued.purpose());
      assertEquals(reset.link().selector(), issued.selector());
      assertEquals("admin", issued.actor());
      assertFalse(issued.toString().contains(new String(reset.link().token().asChars())),
          "the audit record carries no token");
      assertEquals(Optional.of(TENANT), audit.tenantOf(audited),
          "SC022: SecurityKeysReset is published in the audit tenant scope of the account");
      assertEquals(Optional.of(TENANT), audit.tenantOf(issued),
          "SC022: EnrolmentLinkIssued is published in the audit tenant scope of the account");
      assertEquals(List.of("alice:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET),
          changes, "the change listener revokes sessions and tokens");
      assertFalse(reset.toString().contains(new String(reset.link().token().asChars())),
          "the outcome masks the token");
    }

    @Test
    @DisplayName("the link is single use: redeemed once, refused as used the second time")
    void link_isSingleUse() {
      grant(ALICE, OFFICE);
      hardwareKey(ALICE);
      hardwareKey(ALICE);
      adminProvesKey();

      KeysReset reset = success(administration.resetKeys(TENANT, ALICE, action()));
      SecretValue token = reset.link().token();

      EnrolmentLinkRecord redeemed = links.redeem(TENANT, RP_ID, token).getOrThrow();
      assertEquals(ALICE, redeemed.subject());
      assertTrue(links.confirmsRedemption(redeemed, RP_ID));
      Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> again =
          links.redeem(TENANT, RP_ID, token);
      assertInstanceOf(RedeemRefusal.AlreadyUsed.class,
          ((Result.Failure<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>>) again)
              .error());
    }

    @Test
    @DisplayName("a second reset retires the first link")
    void secondReset_retiresFirstLink() {
      grant(ALICE, EDITOR);
      adminProvesKey();
      KeysReset first = success(administration.resetKeys(TENANT, ALICE, action()));
      KeysReset second = success(administration.resetKeys(TENANT, ALICE, action()));

      assertInstanceOf(RedeemRefusal.Retired.class,
          ((Result.Failure<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>>)
              links.redeem(TENANT, RP_ID, first.link().token())).error());
      assertEquals(ALICE, links.redeem(TENANT, RP_ID, second.link().token()).getOrThrow()
          .subject());
      assertEquals(0, second.removedKeys());
    }

    @Test
    @DisplayName("a full link store refuses the reset before any key is removed")
    void fullLinkStore_refusesBeforeRemoving() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      adminProvesKey();
      InMemorySingleUseTokenStore<EnrolmentLinkRecord> full = new InMemorySingleUseTokenStore<>(1);
      EnrolmentLinkStore fullLinks = new EnrolmentLinkStore(
          EnrolmentLinkStore.service(full, new TokenDigestService(), clock));
      fullLinks.issue(TENANT, BOB, RP_ID, EnrolmentLinkPurpose.ADMIN_RESET, Optional.of(ADMIN),
          Duration.ofHours(1)).getOrThrow();
      DefaultSecurityKeyAdministration refusing =
          new DefaultSecurityKeyAdministration(accounts, stepUp, fullLinks, recoveryCodes);

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(refusing.resetKeys(TENANT, ALICE, action())));
      assertEquals(1, keys.listFor(TENANT, ALICE, RP_ID).size(), "nothing removed");
      assertTrue(audited(SecurityKeysReset.class).isEmpty());
      assertTrue(changes.isEmpty());
    }

    @Test
    @DisplayName("a failing key store withdraws the new link and reports Unavailable; retired codes stay retired")
    void failingKeyStore_withdrawsTheLink() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      assurances.recordProof(ALICE_SESSION, TENANT, ALICE,
          AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
      recoveryCodes.regenerate(TENANT, ALICE, ALICE_SESSION).getOrThrow();
      assertTrue(recoveryCodes.remaining(TENANT, ALICE) > 0);
      adminProvesKey();
      DefaultSecurityKeyAdministration broken = new DefaultSecurityKeyAdministration(
          accountsOver(failingResetOf(keys)), stepUp, links, recoveryCodes);

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(broken.resetKeys(TENANT, ALICE, action())));
      assertTrue(links.openFor(TENANT, ALICE).isEmpty(), "the link of the failed reset is "
          + "withdrawn");
      assertEquals(1, keys.listFor(TENANT, ALICE, RP_ID).size());
      assertEquals(0, recoveryCodes.remaining(TENANT, ALICE),
          "no rollback: the codes retired before the failure stay retired (fail-safe)");
      assertTrue(audited(SecurityKeysReset.class).isEmpty(), "no key was removed");
      assertTrue(changes.isEmpty(), "the revocation follows the removal, which failed");
      assertTrue(assurances.find(ALICE_SESSION).isPresent());

      // repeating the reset with a working store completes it
      KeysReset retried = success(administration.resetKeys(TENANT, ALICE, action()));
      assertEquals(1, retried.removedKeys());
      assertEquals(0, retried.retiredRecoveryCodes());
      assertTrue(keys.listFor(TENANT, ALICE, RP_ID).isEmpty());
    }

    @Test
    @DisplayName("the recovery codes are an explicit choice: required by the constructor, opted out by name")
    void recoveryCodes_areExplicit() {
      assertThrows(NullPointerException.class,
          () -> new DefaultSecurityKeyAdministration(accounts, stepUp, links, null));
      assertTrue(administration.retiresRecoveryCodes());
      DefaultSecurityKeyAdministration withoutCodes =
          DefaultSecurityKeyAdministration.withoutRecoveryCodes(accounts, stepUp, links);
      assertFalse(withoutCodes.retiresRecoveryCodes());
      assertFalse(withoutCodes.withEnrolmentLinkLifetime(Duration.ofHours(1))
          .retiresRecoveryCodes(), "the copies keep the choice");
      assertTrue(administration.withFreshProofRequirement(
          StepUpRequirement.secondFactor(Duration.ofMinutes(5))).retiresRecoveryCodes());

      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      adminProvesKey();
      KeysReset reset = success(withoutCodes.resetKeys(TENANT, ALICE, action()));
      assertEquals(0, reset.retiredRecoveryCodes());
      assertEquals(1, reset.removedKeys());
    }

    @Test
    @DisplayName("a passwordless account keeps its state; the link is its way back")
    void passwordlessAccount_keepsState() {
      grant(ALICE, KIOSK);
      hardwareKey(ALICE);
      SecurityKeyAccountState state = accountStates.find(TENANT, ALICE, RP_ID).orElseThrow();
      accountStates.update(state, state.withPasswordSignInDisabled(true)).getOrThrow();
      adminProvesKey();

      KeysReset reset = success(administration.resetKeys(TENANT, ALICE, action()));

      assertEquals(1, reset.removedKeys());
      assertTrue(accountStates.find(TENANT, ALICE, RP_ID).orElseThrow().passwordSignInDisabled());
      assertEquals(1, links.openFor(TENANT, ALICE).size());
    }
  }

  @Nested
  @DisplayName("RF01 - the reset ends the account's sessions, or it does not run")
  class SessionRevocation {

    final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    final JCustosVersionKey aliceVersion = new JCustosVersionKey(TENANT, ALICE);

    /** Alice's live session: a key proof of a minute ago and the version captured at sign-in. */
    JCustosVersion aliceSignsInWithKey() {
      JCustosVersion atLogin = versions.current(aliceVersion);
      assurances.recordProof(ALICE_SESSION, TENANT, ALICE,
          AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
      clock.advance(Duration.ofMinutes(1));
      assertInstanceOf(StepUpCheck.Satisfied.class, stepUp.check(ALICE_SESSION, TENANT, ALICE,
          DefaultSecurityKeyAdministration.DEFAULT_FRESH_PROOF), "the fresh key proof holds");
      return atLogin;
    }

    /** Keys, codes, link and assurance of alice are exactly as before the refused reset. */
    void nothingChanged(int keysBefore, int codesBefore) {
      assertEquals(keysBefore, keys.listFor(TENANT, ALICE, RP_ID).size(), "no key removed");
      assertEquals(codesBefore, recoveryCodes.remaining(TENANT, ALICE), "no code retired");
      assertTrue(links.openFor(TENANT, ALICE).isEmpty(), "no link left open");
      assertTrue(audited(SecurityKeysReset.class).isEmpty());
      assertTrue(audited(EnrolmentLinkIssued.class).isEmpty());
    }

    @Test
    @DisplayName("a reset by another administrator makes the session stale and drops its key proof")
    void reset_endsTheSession_andDropsTheAssurance() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      JCustosVersion atLogin = aliceSignsInWithKey();
      DefaultSecurityKeyAdministration revoking = new DefaultSecurityKeyAdministration(
          withoutListener(keys).withChangeListener(RevokingCredentialChangeListener.builder()
              .versionStore(versions).tenant(TENANT).build()),
          stepUp, links, recoveryCodes);
      assertTrue(revoking.revokesSessions());
      adminProvesKey();

      KeysReset reset = success(revoking.resetKeys(TENANT, ALICE, action()));

      assertEquals(1, reset.removedKeys());
      assertInstanceOf(JCustosVersionStatus.Drifted.class,
          new JCustosVersionCheck(versions).check(aliceVersion, atLogin),
          "the session opened before the reset is no longer authoritative");
      assertTrue(assurances.find(ALICE_SESSION).isEmpty(),
          "the store holds no assurance of alice any more");
      assertInstanceOf(StepUpCheck.Required.class, stepUp.check(ALICE_SESSION, TENANT, ALICE,
          DefaultSecurityKeyAdministration.DEFAULT_FRESH_PROOF),
          "the earlier key proof no longer satisfies a step-up");
      assertInstanceOf(StepUpCheck.Satisfied.class, stepUp.check(ADMIN_SESSION, TENANT, ADMIN,
          DefaultSecurityKeyAdministration.DEFAULT_FRESH_PROOF),
          "the administrator's own assurance stays");
    }

    @Test
    @DisplayName("without a change listener the reset is refused and changes nothing")
    void withoutListener_isRefused_andNothingChanges() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      hardwareKey(ALICE);
      JCustosVersion atLogin = aliceSignsInWithKey();
      recoveryCodes.regenerate(TENANT, ALICE, ALICE_SESSION).getOrThrow();
      int codes = recoveryCodes.remaining(TENANT, ALICE);
      DefaultSecurityKeyAdministration unwired = new DefaultSecurityKeyAdministration(
          withoutListener(keys), stepUp, links, recoveryCodes);
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(unwired.resetKeys(TENANT, ALICE, action())));

      nothingChanged(2, codes);
      assertTrue(assurances.find(ALICE_SESSION).isPresent());
      assertEquals(atLogin, versions.current(aliceVersion));
    }

    @Test
    @DisplayName("revokesSessions tells whether a reset can run")
    void revokesSessions_followsTheListener() {
      assertTrue(administration.revokesSessions());
      assertFalse(new DefaultSecurityKeyAdministration(withoutListener(keys), stepUp, links,
          recoveryCodes).revokesSessions());
      assertFalse(withoutListener(keys).hasChangeListener());
      assertTrue(withoutListener(keys).withChangeListener(CredentialChangeListener.noop())
          .withClock(clock).hasChangeListener(), "the copies keep the listener");
    }

    @Test
    @DisplayName("a throwing listener fails the reset: link withdrawn, removal audited, repeat completes it")
    void throwingListener_isRefused_andTheRepeatCompletes() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      aliceSignsInWithKey();
      recoveryCodes.regenerate(TENANT, ALICE, ALICE_SESSION).getOrThrow();
      DefaultSecurityKeyAdministration throwing = new DefaultSecurityKeyAdministration(
          withoutListener(keys).withChangeListener((username, cause, at) -> {
            throw new IllegalStateException("session store down");
          }), stepUp, links, recoveryCodes);
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(throwing.resetKeys(TENANT, ALICE, action())));

      assertTrue(keys.listFor(TENANT, ALICE, RP_ID).isEmpty(),
          "no rollback: the keys are removed before the revocation");
      assertEquals(0, recoveryCodes.remaining(TENANT, ALICE));
      assertTrue(links.openFor(TENANT, ALICE).isEmpty(), "the link is withdrawn");
      assertTrue(audited(EnrolmentLinkIssued.class).isEmpty());
      assertEquals(List.of(1), audited(SecurityKeysReset.class).stream()
          .map(SecurityKeysReset::revokedKeys).toList(), "the removed key stays traceable");
      assertTrue(assurances.find(ALICE_SESSION).isEmpty(),
          "SC048: the assurances go with the keys, before the revocation");

      // repeating the reset with a working listener completes the revocation
      KeysReset retried = success(administration.resetKeys(TENANT, ALICE, action()));
      assertEquals(0, retried.removedKeys());
      assertEquals(List.of("alice:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET),
          changes);
      assertTrue(assurances.find(ALICE_SESSION).isEmpty());
      assertEquals(1, links.openFor(TENANT, ALICE).size());
    }

    @Test
    @DisplayName("a sign-in and a token completed with a key during its removal are revoked as well")
    void signInDuringTheReset_isRevoked() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      StoreBackedRememberMeService rememberMe = new StoreBackedRememberMeService(
          new InMemoryRememberMeTokenStore(), new Sha256TokenHasher());
      SessionId lateSession = new SessionId("session-alice-late");
      List<JCustosVersion> capturedInTheWindow = new ArrayList<>();
      List<String> tokensInTheWindow = new ArrayList<>();
      // the stolen key signs in once more while the reset is under way: the version is
      // captured, a key proof recorded and a remember-me token issued, then the key is removed
      WebAuthnCredentialStore racing = (WebAuthnCredentialStore) Proxy.newProxyInstance(
          WebAuthnCredentialStore.class.getClassLoader(),
          new Class<?>[]{WebAuthnCredentialStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("removeAllFor")) {
              capturedInTheWindow.add(versions.current(aliceVersion));
              assurances.recordProof(lateSession, TENANT, ALICE,
                  AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant())
                  .getOrThrow();
              tokensInTheWindow.add(rememberMe.issue(ALICE, Duration.ofDays(1)).plainToken());
            }
            try {
              return method.invoke(keys, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      DefaultSecurityKeyAdministration revoking = new DefaultSecurityKeyAdministration(
          withoutListener(racing).withChangeListener(RevokingCredentialChangeListener.builder()
              .versionStore(versions).rememberMe(rememberMe).tenant(TENANT).failClosed()
              .build()),
          stepUp, links, recoveryCodes);
      adminProvesKey();

      success(revoking.resetKeys(TENANT, ALICE, action()));

      assertEquals(1, capturedInTheWindow.size(), "the sign-in ran during the removal");
      assertInstanceOf(JCustosVersionStatus.Drifted.class,
          new JCustosVersionCheck(versions).check(aliceVersion, capturedInTheWindow.getFirst()),
          "the session opened during the reset is stale");
      assertTrue(rememberMe.validate(tokensInTheWindow.getFirst()).isEmpty(),
          "the token issued during the reset is revoked");
      assertTrue(assurances.find(lateSession).isEmpty(),
          "the key proof recorded during the reset is removed");
    }

    @Test
    @DisplayName("a fail-closed revoking listener over a failing version store fails the reset")
    void failClosedListener_failingVersionStore_isRefused() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      JCustosVersionStore broken = (JCustosVersionStore) Proxy.newProxyInstance(
          JCustosVersionStore.class.getClassLoader(), new Class<?>[]{JCustosVersionStore.class},
          (proxy, method, args) -> {
            if (method.getName().equals("increment")) {
              throw new IllegalStateException("version store down");
            }
            try {
              return method.invoke(versions, args);
            } catch (InvocationTargetException e) {
              throw e.getCause();
            }
          });
      DefaultSecurityKeyAdministration strict = new DefaultSecurityKeyAdministration(
          withoutListener(keys).withChangeListener(RevokingCredentialChangeListener.builder()
              .versionStore(broken).tenant(TENANT).failClosed().build()),
          stepUp, links, recoveryCodes);
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(strict.resetKeys(TENANT, ALICE, action())));
      assertTrue(links.openFor(TENANT, ALICE).isEmpty(), "the link is withdrawn");
      assertTrue(audited(EnrolmentLinkIssued.class).isEmpty());
    }

    @Test
    @DisplayName("a subject without a user name cannot be revoked: the reset is refused")
    void noUsername_isRefused() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      DefaultSecurityKeyAdministration nameless = new DefaultSecurityKeyAdministration(
          accountsOver(keys).withUsernameResolver(subject -> " "), stepUp, links, recoveryCodes);
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(nameless.resetKeys(TENANT, ALICE, action())));

      nothingChanged(1, 0);
      assertTrue(changes.isEmpty());
    }

    @Test
    @DisplayName("an assurance store that cannot remove fails the reset after the revocation")
    void failingAssuranceStore_isRefused() {
      grant(ALICE, EDITOR);
      hardwareKey(ALICE);
      StoreBackedStepUpService brokenStepUp = new StoreBackedStepUpService(
          failingRemoveAllOf(assurances), AvailableProofMethods.accepted(),
          AssuranceVocabulary.standard(), audit, clock);
      DefaultSecurityKeyAdministration broken = new DefaultSecurityKeyAdministration(
          accounts, brokenStepUp, links, recoveryCodes);
      aliceSignsInWithKey();
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(broken.resetKeys(TENANT, ALICE, action())));

      assertTrue(keys.listFor(TENANT, ALICE, RP_ID).isEmpty(), "no rollback of the removal");
      assertTrue(links.openFor(TENANT, ALICE).isEmpty(), "the link is withdrawn");
      assertTrue(audited(EnrolmentLinkIssued.class).isEmpty());
      assertEquals(1, audited(SecurityKeysReset.class).size());
      assertEquals(List.of("alice:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET),
          changes, "the sessions were revoked; that is never undone");
    }
  }

  /** An assurance store that fails only on {@code removeAllFor} - a JDK dynamic proxy. */
  static AuthenticationAssuranceStore failingRemoveAllOf(AuthenticationAssuranceStore delegate) {
    return (AuthenticationAssuranceStore) Proxy.newProxyInstance(
        AuthenticationAssuranceStore.class.getClassLoader(),
        new Class<?>[]{AuthenticationAssuranceStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("removeAllFor")) {
            throw new IllegalStateException("assurance store down");
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }

  @Nested
  @DisplayName("existence of the account")
  class Existence {

    final Set<SubjectId> known = Set.of(ALICE);
    final DefaultSecurityKeyAdministration checking = administration.withAccountExistence(
        (tenant, subject) -> Result.success(known.contains(subject)));

    @Test
    @DisplayName("an unknown subject receives neither a reset nor a link")
    void unknownSubject_isRefused() {
      adminProvesKey();
      SubjectId typo = SubjectId.of("alcie");

      assertInstanceOf(KeyAdministrationError.UnknownAccount.class,
          failure(checking.issueEnrolmentLink(TENANT, typo, action())));
      assertInstanceOf(KeyAdministrationError.UnknownAccount.class,
          failure(checking.resetKeys(TENANT, typo, action())));
      assertEquals(KeyAdministrationError.UNKNOWN_ACCOUNT,
          new KeyAdministrationError.UnknownAccount().code());
      assertTrue(links.openFor(TENANT, typo).isEmpty());
      assertTrue(audited(EnrolmentLinkIssued.class).isEmpty());
      assertTrue(audited(SecurityKeysReset.class).isEmpty());
    }

    @Test
    @DisplayName("a known subject passes; the four-eyes rule and the fresh proof still come first")
    void knownSubject_passes() {
      grant(ALICE, EDITOR);
      assertInstanceOf(KeyAdministrationError.FreshProofRequired.class,
          failure(checking.issueEnrolmentLink(TENANT, SubjectId.of("nobody"), action())),
          "the existence is not revealed before the fresh proof");
      adminProvesKey();

      success(checking.issueEnrolmentLink(TENANT, ALICE, action()));
      assertEquals(1, links.openFor(TENANT, ALICE).size());
    }

    @Test
    @DisplayName("a check that cannot answer refuses as Unavailable")
    void failingCheck_isUnavailable() {
      adminProvesKey();
      DefaultSecurityKeyAdministration failing = administration.withAccountExistence(
          (tenant, subject) -> Result.failure("user store down"));
      DefaultSecurityKeyAdministration throwing = administration.withAccountExistence(
          (tenant, subject) -> {
            throw new IllegalStateException("user store down");
          });

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(failing.issueEnrolmentLink(TENANT, ALICE, action())));
      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(throwing.resetKeys(TENANT, ALICE, action())));
      assertTrue(links.openFor(TENANT, ALICE).isEmpty());
    }
  }

  @Nested
  @DisplayName("enrolment link alone")
  class IssueLink {

    @Test
    @DisplayName("issues a link without touching the keys, and audits it")
    void issue_keepsKeys() {
      grant(ALICE, OFFICE);
      hardwareKey(ALICE);
      adminProvesKey();

      EnrolmentLink link = success(administration.issueEnrolmentLink(TENANT, ALICE, action()));

      assertEquals(1, keys.listFor(TENANT, ALICE, RP_ID).size());
      assertEquals(1, links.openFor(TENANT, ALICE).size());
      assertEquals(link.selector(), audited(EnrolmentLinkIssued.class).getFirst().selector());
      assertTrue(audited(SecurityKeysReset.class).isEmpty());
      assertTrue(changes.isEmpty(), "issuing a link revokes nothing");
      assertTrue(link.toString().contains("token=***"));
    }

    @Test
    @DisplayName("the configured lifetime is used; out-of-range lifetimes are refused")
    void lifetime() {
      grant(ALICE, EDITOR);
      adminProvesKey();
      EnrolmentLink link = success(administration.withEnrolmentLinkLifetime(Duration.ofHours(2))
          .issueEnrolmentLink(TENANT, ALICE, action()));

      assertEquals(clock.instant().plus(Duration.ofHours(2)), link.expiresAt());
      assertThrows(IllegalArgumentException.class,
          () -> administration.withEnrolmentLinkLifetime(Duration.ofDays(8)));
      assertThrows(IllegalArgumentException.class,
          () -> administration.withEnrolmentLinkLifetime(Duration.ZERO));
    }
  }

  @Nested
  @DisplayName("removal of one key")
  class RemoveKey {

    @Test
    @DisplayName("removes the key, audits the administrator and the reason, starts the period")
    void remove_auditsAdministrator() {
      grant(ALICE, OFFICE);
      WebAuthnCredentialRecord lost = hardwareKey(ALICE);
      WebAuthnCredentialRecord kept = hardwareKey(ALICE);
      adminProvesKey();

      KeyRemoved removed = success(administration.removeKey(TENANT, ALICE, lost.credentialId(),
          action()));

      assertEquals(List.of(kept.credentialId()), keys.listFor(TENANT, ALICE, RP_ID).stream()
          .map(WebAuthnCredentialRecord::credentialId).toList());
      assertTrue(removed.replacementDeadline().isPresent(), "the replacement period starts");
      SecurityKeyRemoved audited = audited(SecurityKeyRemoved.class).getFirst();
      assertEquals("alice", audited.subjectId());
      assertEquals("admin", audited.actor());
      assertEquals(REASON, audited.reason());
      assertEquals(lost.keyRef(), audited.keyRef());
      assertEquals(SessionRef.of(ADMIN_SESSION.value()), audited.sessionRef());
      assertEquals(List.of("alice:" + CredentialChangeListener.Cause.SECURITY_KEY_REMOVED),
          changes);
    }

    @Test
    @DisplayName("the last required key is refused: only the reset takes it")
    void lastRequiredKey_isRefused() {
      grant(ALICE, OFFICE);
      WebAuthnCredentialRecord only = hardwareKey(ALICE);
      adminProvesKey();

      KeyAdministrationError.LastRequiredKey last = assertInstanceOf(
          KeyAdministrationError.LastRequiredKey.class,
          failure(administration.removeKey(TENANT, ALICE, only.credentialId(), action())));
      assertEquals(1, last.compliantActive());
      assertEquals(2, last.minimum());
      assertEquals(1, keys.listFor(TENANT, ALICE, RP_ID).size());
      assertTrue(audited(SecurityKeyRemoved.class).isEmpty());
    }

    @Test
    @DisplayName("the last key of a passwordless account is refused")
    void lastPasswordlessKey_isRefused() {
      grant(ALICE, KIOSK);
      WebAuthnCredentialRecord only = hardwareKey(ALICE);
      SecurityKeyAccountState state = accountStates.find(TENANT, ALICE, RP_ID).orElseThrow();
      accountStates.update(state, state.withPasswordSignInDisabled(true)).getOrThrow();
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.LastPasswordlessKey.class,
          failure(administration.removeKey(TENANT, ALICE, only.credentialId(), action())));
    }

    @Test
    @DisplayName("a key of another account is not found")
    void foreignKey_isNotFound() {
      grant(ALICE, EDITOR);
      WebAuthnCredentialRecord bobs = hardwareKey(BOB);
      adminProvesKey();

      assertInstanceOf(KeyAdministrationError.KeyNotFound.class,
          failure(administration.removeKey(TENANT, ALICE, bobs.credentialId(), action())));
      assertEquals(1, keys.listFor(TENANT, BOB, RP_ID).size());
    }
  }

  @Nested
  @DisplayName("overview")
  class Overview {

    @Test
    @DisplayName("shows the keys, the standing and the open link")
    void overview_showsKeysAndLink() {
      grant(ALICE, OFFICE);
      hardwareKey(ALICE);
      AccountKeyOverview before = success(administration.overview(TENANT, ALICE));
      assertEquals(1, before.keys().keys().size());
      assertEquals(1, before.keys().keysStillNeeded());
      assertEquals(Optional.empty(), before.enrolmentLinkExpiresAt());

      adminProvesKey();
      EnrolmentLink link = success(administration.issueEnrolmentLink(TENANT, ALICE, action()));

      AccountKeyOverview after = success(administration.overview(TENANT, ALICE));
      assertEquals(Optional.of(link.expiresAt()), after.enrolmentLinkExpiresAt());
    }
  }

  @Nested
  @DisplayName("SecurityKeyAdminAction")
  class Action {

    @Test
    @DisplayName("a reason is mandatory, bounded and free of control characters")
    void reason_isValidated() {
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyAdminAction(TENANT, ADMIN, "   ", ADMIN_SESSION));
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyAdminAction(TENANT, ADMIN, "x".repeat(501), ADMIN_SESSION));
      assertThrows(IllegalArgumentException.class,
          () -> new SecurityKeyAdminAction(TENANT, ADMIN, "line\nbreak", ADMIN_SESSION));
      assertEquals("lost", new SecurityKeyAdminAction(TENANT, ADMIN, "  lost ", ADMIN_SESSION)
          .reason());
    }
  }

  @Nested
  @DisplayName("SC002 - one administration serves every tenant; the listener gets the tenant")
  class TenantOfTheChange {

    final TenantId beta = new TenantId("beta");
    final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    final JCustosVersionKey betaBob = new JCustosVersionKey(beta, BOB);
    final JCustosVersionKey defaultBob = new JCustosVersionKey(TENANT, BOB);
    final SessionId bobSession = new SessionId("session-bob-beta");

    DefaultSecurityKeyAdministration administrationWith(CredentialChangeListener listener) {
      return new DefaultSecurityKeyAdministration(withoutListener(keys)
          .withChangeListener(listener), stepUp, links, recoveryCodes);
    }

    WebAuthnCredentialRecord betaKey(SubjectId subject) {
      int number = ++keyCounter;
      byte[] id = ("beta-" + subject.value() + "-credential-" + number)
          .getBytes(StandardCharsets.US_ASCII);
      byte[] publicKey = new byte[77];
      Arrays.fill(publicKey, (byte) number);
      UserHandle handle = accountStates.createIfAbsent(SecurityKeyAccountState.initial(beta,
          subject, RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow().userHandle();
      WebAuthnCredentialRecord key = new WebAuthnCredentialRecord(beta, subject, RP_ID,
          new CredentialId(id), handle, publicKey, 0, Optional.of(NITROKEY),
          Set.of(KeyTransport.USB), "packed", AttestationTrust.TRUSTED_ANCHOR, Optional.of(true),
          true, false, false, "key " + number, KeyStatus.ACTIVE, clock.instant(),
          Optional.empty(), 0L);
      clock.advance(Duration.ofSeconds(1));
      return keys.add(key).getOrThrow();
    }

    SecurityKeyAdminAction betaAction() {
      assurances.recordProof(ADMIN_SESSION, beta, ADMIN,
          AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
      return new SecurityKeyAdminAction(beta, ADMIN, REASON, ADMIN_SESSION);
    }

    @Test
    @DisplayName("resetKeys in beta ends bob@beta's session, not bob's of the default tenant")
    void resetKeys_endsTheSessionOfTheResetTenant() {
      roles.setRoles(new RoleAssignmentKey(beta, BOB), Set.of(EDITOR));
      betaKey(BOB);
      assurances.recordProof(bobSession, beta, BOB,
          AuthenticationProof.deviceBoundKey(clock.instant(), true), clock.instant()).getOrThrow();
      JCustosVersion betaSnapshot = versions.current(betaBob);
      JCustosVersion defaultSnapshot = versions.current(defaultBob);
      DefaultSecurityKeyAdministration shared = administrationWith(
          RevokingCredentialChangeListener.builder().versionStore(versions).failClosed().build());

      KeysReset reset = success(shared.resetKeys(beta, BOB, betaAction()));

      assertEquals(1, reset.removedKeys());
      JCustosVersionCheck check = new JCustosVersionCheck(versions);
      assertInstanceOf(JCustosVersionStatus.Drifted.class, check.check(betaBob, betaSnapshot),
          "the session of bob@beta ends");
      assertInstanceOf(JCustosVersionStatus.Current.class, check.check(defaultBob,
          defaultSnapshot), "bob of the default tenant is not signed out");
      assertTrue(assurances.find(bobSession).isEmpty(), "the step-up of bob@beta is gone");
    }

    @Test
    @DisplayName("removeKey in beta raises version(beta,bob) only")
    void removeKey_raisesTheVersionOfTheTenant() {
      roles.setRoles(new RoleAssignmentKey(beta, BOB), Set.of(EDITOR));
      WebAuthnCredentialRecord lost = betaKey(BOB);
      betaKey(BOB);
      DefaultSecurityKeyAdministration shared = administrationWith(
          RevokingCredentialChangeListener.builder().versionStore(versions).failClosed().build());

      success(shared.removeKey(beta, BOB, lost.credentialId(), betaAction()));

      assertEquals(new JCustosVersion(1), versions.current(betaBob));
      assertEquals(new JCustosVersion(0), versions.current(defaultBob));
    }

    @Test
    @DisplayName("fail closed: no token service for beta makes the reset unavailable, audited")
    void resetKeys_withoutTokenServiceForTheTenant_isUnavailable() {
      roles.setRoles(new RoleAssignmentKey(beta, BOB), Set.of(EDITOR));
      betaKey(BOB);
      StoreBackedRememberMeService gammaOnly = new StoreBackedRememberMeService(
          new InMemoryRememberMeTokenStore(), new Sha256TokenHasher(), new TenantId("gamma"),
          clock, () -> "unused-token-source");
      DefaultSecurityKeyAdministration shared = administrationWith(
          RevokingCredentialChangeListener.builder().versionStore(versions)
              .rememberMe(new TenantId("gamma"), gammaOnly).failClosed().build());

      assertInstanceOf(KeyAdministrationError.Unavailable.class,
          failure(shared.resetKeys(beta, BOB, betaAction())));

      assertEquals(List.of(1), audited(SecurityKeysReset.class).stream()
          .map(SecurityKeysReset::revokedKeys).toList(), "the incomplete reset is audited");
      assertTrue(links.openFor(beta, BOB).isEmpty(), "the link is withdrawn");
    }

    @Test
    @DisplayName("the tenant-aware user-name resolver sees the tenant of the account")
    void usernameResolver_seesTheTenant() {
      roles.setRoles(new RoleAssignmentKey(beta, BOB), Set.of(EDITOR));
      betaKey(BOB);
      List<String> told = new ArrayList<>();
      DefaultSecurityKeyAdministration shared = new DefaultSecurityKeyAdministration(
          withoutListener(keys).withUsernameResolver(
                  (TenantId tenant, SubjectId subject) -> subject.value() + "@" + tenant.value())
              .withChangeListener(new CredentialChangeListener() {
                @Override
                public void credentialChanged(String username, Cause cause, Instant at) {
                  told.add("-:" + username);
                }

                @Override
                public void credentialChanged(TenantId tenant, String username, Cause cause,
                                              Instant at) {
                  told.add(tenant.value() + ":" + username + ":" + cause);
                }
              }), stepUp, links, recoveryCodes);

      success(shared.resetKeys(beta, BOB, betaAction()));

      assertEquals(List.of("beta:bob@beta:" + CredentialChangeListener.Cause.SECURITY_KEYS_RESET),
          told);
    }
  }
}
