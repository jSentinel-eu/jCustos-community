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

import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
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
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.password.VerificationCostFloor;
import eu.jsentinel.jcustos.credential.password.limiter.NoLimitKdfExecutionLimiter;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.pepper.NoOpPepperService;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentPasswordCheck;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.SecurityKeyRequirementTracker;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.webauthn.DefaultWebAuthnCeremonyService;
import eu.jsentinel.jcustos.webauthn.FreshProofCheck;
import eu.jsentinel.jcustos.webauthn.SecurityKeyRules;
import eu.jsentinel.jcustos.webauthn.WebAuthnConfiguration;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.ORIGIN;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.RP_ID;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.success;

/**
 * The real wiring of the S6 browserless tests: the operational ceremony service with the
 * enrolment-link store, the self-service and the {@link DefaultSecurityKeyAdministration} over
 * the same in-memory stores, the step-up service over the session assurance of the Vaadin
 * session, and the {@link EnrolmentLinkRedemption} with a real password store. No mocks.
 *
 * <p>Policy: {@link #OFFICE} demands two keys of any authenticator after the password; everything
 * else falls back to the optional rule. {@code carol} has a password, {@code dave} has none.</p>
 */
final class AdministrationFixture {

  static final RoleName OFFICE = new RoleName("OFFICE");
  static final String CAROL_PASSWORD = "carol's long passphrase";

  final RecordingAuditSink audit;
  final InMemoryWebAuthnCredentialStore credentials = new InMemoryWebAuthnCredentialStore();
  final InMemorySecurityKeyAccountStateStore accounts = new InMemorySecurityKeyAccountStateStore();
  final InMemoryAuthenticationAssuranceStore assurances;
  final VersionBumpingRoleAssignmentStore roles = new VersionBumpingRoleAssignmentStore(
      new InMemoryRoleAssignmentStore(), new InMemoryJCustosVersionStore());
  final SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
      List.of(RoleSecurityKeyRule.requiredSecondFactor(OFFICE).withMinimumKeys(2))));
  final WebAuthnConfiguration configuration =
      WebAuthnConfiguration.builder(RP_ID, "Example").origin(ORIGIN).build();
  final SignInPathPolicies paths =
      SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy()).build();
  final EnrolmentLinkStore links = EnrolmentLinkStore.inMemory(Clock.systemUTC());
  final InMemoryCredentialStore passwords = new InMemoryCredentialStore();
  final PasswordHashingService hashing = fastHashing();
  final List<String> changes = new ArrayList<>();
  final DefaultWebAuthnCeremonyService service;
  final SecurityKeyCeremonies ceremonies;
  final DefaultSecurityKeyAccountService accountService;
  final DefaultSecurityKeyAdministration administration;
  final EnrolmentLinkRedemption redemption;

  AdministrationFixture(InMemoryAuthenticationAssuranceStore assurances, RecordingAuditSink audit) {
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
        .enrolmentLinks(links)
        .audit(audit)
        .build();
    this.ceremonies = SecurityKeyCeremonies.of(service, ORIGIN);
    StoreBackedStepUpService stepUp = new StoreBackedStepUpService(assurances,
        AvailableProofMethods.accepted(), AssuranceVocabulary.standard(), audit,
        Clock.systemUTC());
    this.accountService = new DefaultSecurityKeyAccountService(credentials, accounts, evaluator,
        roles, stepUp, RP_ID)
        .withHierarchy(NoopRoleHierarchy.INSTANCE)
        .withAudit(audit)
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause));
    // the browserless tests issue no recovery codes; the core test covers their retirement
    this.administration = DefaultSecurityKeyAdministration.withoutRecoveryCodes(accountService,
        stepUp, links);
    this.redemption = new EnrolmentLinkRedemption(links, paths, accounts,
        EnrolmentPasswordCheck.over(passwords, hashing, SubjectId::value), RP_ID)
        .withAudit(audit)
        .withChangeListener((username, cause, at) -> changes.add(username + ":" + cause));
    passwords.register(new CredentialRecord("carol",
        hashing.hash(CAROL_PASSWORD.toCharArray()).encodedHash(), CredentialStatus.ACTIVE, 1L,
        Instant.now(), Instant.now()));
  }

  void grant(String user, RoleName role) {
    roles.setRoles(new RoleAssignmentKey(TenantId.DEFAULT, SubjectId.of(user)), Set.of(role));
  }

  List<WebAuthnCredentialRecord> keysOf(String user) {
    return credentials.listFor(TenantId.DEFAULT, SubjectId.of(user), RP_ID);
  }

  /** Registers a key outside the views, in a session whose fresh proof is confirmed. */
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

  private static PasswordHashingService fastHashing() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Pbkdf2ParameterNames.ITERATIONS, "1000");
    defaults.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Pbkdf2ParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Pbkdf2ParameterNames.ITERATIONS, "2000");
    max.put(Pbkdf2ParameterNames.KEY_LENGTH, "64");
    max.put(Pbkdf2ParameterNames.SALT_LENGTH, "64");
    return PasswordHashingServices.defaults(DefaultPasswordHashPolicy.builder()
            .policyVersion(1)
            .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
            .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
            .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, defaults)
            .minimumParameters(Pbkdf2ParameterNames.ALGORITHM, min)
            .maximumParameters(Pbkdf2ParameterNames.ALGORITHM, max)
            .build(),
        NoLimitKdfExecutionLimiter.INSTANCE, NoOpPepperService.INSTANCE,
        VerificationCostFloor.of(Duration.ofMillis(1)));
  }

  /** The administration page of the tests; the route guard is the application's. */
  @Route("test/s6-admin")
  public static class AdminView extends SecurityKeyAdministrationView {

    /** The wiring the view uses; set by each test before it navigates. */
    static AdministrationFixture fixture;
    /** The accounts the page lists; set by a test. */
    static List<SubjectId> listed = List.of();

    public AdminView() {
      super(fixture.administration, fixture.ceremonies, Requirement.none());
    }

    @Override
    protected List<SubjectId> listedAccounts() {
      return listed;
    }

    @Override
    protected java.util.Optional<String> enrolmentUrlOf(String token) {
      // SC090: the fragment form, which no request line and no Referer carries
      return java.util.Optional.of(EnrolmentLinkView.linkUrl(ENROLMENT_ROUTE_URL, token));
    }
  }

  /** The administration page with the default guard: the permission of the administration. */
  @Route("test/s6-admin-guarded")
  public static class GuardedAdminView extends SecurityKeyAdministrationView {

    public GuardedAdminView() {
      super(AdminView.fixture.administration, AdminView.fixture.ceremonies);
    }
  }

  /** The absolute URL of the page behind the link. */
  static final String ENROLMENT_ROUTE_URL = "https://example.com/test/s6-enrolment";

  /** The page behind the link. */
  @Route("test/s6-enrolment")
  public static class EnrolmentView extends EnrolmentLinkView {

    @Override
    protected EnrolmentLinkRedemption enrolmentLinkRedemption() {
      return AdminView.fixture.redemption;
    }

    @Override
    protected SecurityKeyCeremonies securityKeyCeremonies() {
      return AdminView.fixture.ceremonies;
    }

    @Override
    protected SecurityKeyAccountService securityKeyAccounts() {
      return AdminView.fixture.accountService;
    }

    @Override
    protected Class<? extends Component> loginNavigationTarget() {
      return SignInTarget.class;
    }
  }

  /** Where the enrolment page sends the holder. */
  @Route("test/s6-sign-in")
  public static class SignInTarget extends Div {
  }
}
