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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecurityKeyRequirementTracker;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.webauthn.DefaultWebAuthnCeremonyService;
import eu.jsentinel.jcustos.webauthn.FreshProofCheck;
import eu.jsentinel.jcustos.webauthn.SecurityKeyRules;
import eu.jsentinel.jcustos.webauthn.WebAuthnConfiguration;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.ORIGIN;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.RP_ID;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.success;

/**
 * The real wiring of the S4c browserless tests: the operational ceremony service
 * {@link DefaultWebAuthnCeremonyService} whose fresh-proof check reads the session assurance of
 * the Vaadin session, the {@link DefaultSecurityKeyAccountService} over the same in-memory
 * stores, the step-up service over the same assurance store, and the requirement tracker behind
 * the version-raising role store, so that a granted role records its enrolment deadline. No
 * mocks.
 *
 * <p>Policy: {@link #OFFICE} demands two keys of any authenticator after the password (the
 * two-key guidance without an attestation trust chain); {@link #EDITOR} demands one key or
 * TOTP; everything else falls back to the optional rule.</p>
 */
final class KeyManagementFixture {

  static final RoleName OFFICE = new RoleName("OFFICE");
  static final RoleName EDITOR = new RoleName("EDITOR");

  final RecordingAuditSink audit;
  final InMemoryWebAuthnCredentialStore credentials = new InMemoryWebAuthnCredentialStore();
  final InMemorySecurityKeyAccountStateStore accounts = new InMemorySecurityKeyAccountStateStore();
  final InMemoryAuthenticationAssuranceStore assurances;
  final VersionBumpingRoleAssignmentStore roles = new VersionBumpingRoleAssignmentStore(
      new InMemoryRoleAssignmentStore(), new InMemoryJCustosVersionStore());
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
      List.of(RoleSecurityKeyRule.requiredSecondFactor(OFFICE).withMinimumKeys(2),
          RoleSecurityKeyRule.requiredSecondFactor(EDITOR))));
  final WebAuthnConfiguration configuration =
      WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN).build();
  final SignInPathPolicies paths =
      SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).build();
  final DefaultWebAuthnCeremonyService service;
  final SecurityKeyCeremonies ceremonies;
  final DefaultSecurityKeyAccountService accountService;

  KeyManagementFixture(InMemoryAuthenticationAssuranceStore assurances, RecordingAuditSink audit) {
    this.assurances = assurances;
    this.audit = audit;
    roles.addListener(new SecurityKeyRequirementTracker(evaluator, accounts,
        new StoreSecondFactorInventorySource(credentials, RP_ID), RP_ID, audit,
        Clock.systemUTC(), new SecureRandom(), NoopRoleHierarchy.INSTANCE));
    this.service = DefaultWebAuthnCeremonyService.builder(configuration, credentials, accounts,
            SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE))
        .signInPaths(paths)
        .freshProof(FreshProofCheck.fromAssuranceStore(assurances, KeyManagementFixture::sessionOf),
            DefaultWebAuthnCeremonyService.DEFAULT_FRESH_PROOF_MAX_AGE)
        .audit(audit)
        .build();
    this.ceremonies = SecurityKeyCeremonies.of(service, ORIGIN);
    this.accountService = new DefaultSecurityKeyAccountService(credentials, accounts, evaluator,
        roles, new StoreBackedStepUpService(assurances, AvailableProofMethods.accepted(),
        AssuranceVocabulary.standard(), audit, Clock.systemUTC()), RP_ID)
        .withHierarchy(NoopRoleHierarchy.INSTANCE)
        .withAudit(audit);
  }

  /** The assurance key of a ceremony's session: the reference of the HTTP session id. */
  static Optional<SessionId> sessionOf(CeremonyBinding binding) {
    return Optional.of(SessionId.of(SessionRef.of(binding.bindingKey())));
  }

  void grant(String user, RoleName role) {
    roles.setRoles(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(user)), Set.of(role));
  }

  List<WebAuthnCredentialRecord> keysOf(String user) {
    return credentials.listFor(TenantId.DEFAULT, SubjectId.of(user), RP_ID);
  }

  /**
   * Registers a key outside the panel, in a session of its own whose fresh proof the
   * registering service confirms - the keys a test starts with.
   */
  WebAuthnCredentialRecord register(String user, EmulatedBrowser browser) {
    DefaultWebAuthnCeremonyService enrolment = DefaultWebAuthnCeremonyService.builder(
            configuration, credentials, accounts,
            SecurityKeyRules.of(evaluator, roles, () -> NoopRoleHierarchy.INSTANCE))
        .signInPaths(paths)
        // SC004: confirms a proof of every method, also the method-aware check
        .freshProof(new eu.jsentinel.jcustos.webauthn.FreshProofCheck() {
              @Override
              public boolean hasFreshProof(
                  eu.jsentinel.jcustos.authorization.api.tenant.TenantId tenant,
                  eu.jsentinel.jcustos.logout.SubjectId subject,
                  eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding binding,
                  java.time.Duration maxAge, java.time.Instant now) {
                return true;
              }

              @Override
              public boolean hasFreshProof(
                  eu.jsentinel.jcustos.authorization.api.tenant.TenantId tenant,
                  eu.jsentinel.jcustos.logout.SubjectId subject,
                  eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding binding,
                  java.time.Duration maxAge, java.time.Instant now,
                  java.util.Set<
                      eu.jsentinel.jcustos.authentication.assurance.ProofMethod> accepted) {
                return true;
              }
            },
            DefaultWebAuthnCeremonyService.DEFAULT_FRESH_PROOF_MAX_AGE)
        .build();
    CeremonyBinding binding = CeremonyBinding.of("account-page-" + user, ORIGIN);
    CeremonyOptions options = success(enrolment.startRegistration(
        RegistrationRequest.forAccount(TenantId.DEFAULT, SubjectId.of(user), user, binding)));
    return success(enrolment.finishRegistration(options.id(), browser.create(options), binding));
  }

  /** The account page of the tests: the panel, nothing else. */
  @Route("test/s4c-keys")
  public static class KeysView extends com.vaadin.flow.component.orderedlayout.VerticalLayout {

    /** The wiring the view uses; set by each test before it navigates. */
    static KeyManagementFixture fixture;

    final SecurityKeyManagementPanel panel;

    public KeysView() {
      panel = new SecurityKeyManagementPanel(fixture.accountService, fixture.ceremonies);
      add(panel);
    }
  }
}
