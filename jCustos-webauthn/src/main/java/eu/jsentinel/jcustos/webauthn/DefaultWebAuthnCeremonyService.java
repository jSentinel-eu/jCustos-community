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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistered;
import eu.jsentinel.jcustos.audit.SecurityKeyRegistrationRejected;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.audit.SecurityKeySignCountRegressed;
import eu.jsentinel.jcustos.audit.SecurityKeySignInFailed;
import eu.jsentinel.jcustos.audit.SecurityKeySignInSucceeded;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.totp.service.OtherSecondFactors;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService;
import eu.jsentinel.jcustos.credential.webauthn.WebAuthnServices;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorKind;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonySpec;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.OpenedCeremony;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * The implementation of {@link WebAuthnCeremonyService} - the operational entry point of the
 * WebAuthn ceremonies (00.86.00, S4b; Architecture 2.3, 4.1, 5.1-5.4; working name of the
 * architecture), and since RF12 the only public way to start or finish one: the webauthn4j
 * verification core it builds on ({@code WebAuthnCeremonies}) is package-private and has no
 * start or finish path of its own. The service joins that verification with the stores and rules
 * of the core:
 *
 * <ul>
 *   <li><strong>Challenges</strong> live in the {@link WebAuthnCeremonyStore} (single use,
 *       bound to tenant, binding and kind; Architecture 6.5). The default store keeps two
 *       capacity budgets (since 00.87.00, WA-CAP): the passwordless ceremonies
 *       ({@link WebAuthnConfiguration#maxPendingPasswordlessCeremonies()}) apart from those of a
 *       known account ({@link WebAuthnConfiguration#maxPendingAccountCeremonies()}), so that
 *       anonymous starts cannot use up the room of the second factor and the step-up. The binding's origin must name
 *       one of the configured origins ({@link WebAuthnConfiguration#allowsOrigin(String)}).
 *       Since 00.87.00 (SC052, CWE-346) the ceremony is bound to that origin in its canonical
 *       form ({@link WebAuthnConfiguration#configuredOrigin(String)}): it is finished only
 *       through a binding of the same origin, and only with a browser response signed on it, so
 *       with several configured origins one origin cannot finish the ceremony of another.</li>
 *   <li><strong>Keys</strong> live in the {@link WebAuthnCredentialStore}; the new signature
 *       counter is stored by compare-and-set (Architecture 6.3). A counter that went back
 *       suspends the key ({@link KeyStatus#SUSPENDED_COUNTER_REGRESSION}) and is audited.</li>
 *   <li><strong>The account</strong> keeps one fixed user handle in the
 *       {@link SecurityKeyAccountStateStore}, created with the first registration.</li>
 *   <li><strong>The rule</strong> of the account ({@link SecurityKeyRules}) decides which keys
 *       are offered and accepted (key class), the user verification, and whether a
 *       passwordless sign-in is allowed at all (Architecture 5.3, step 5). A rule that cannot
 *       be decided refuses the ceremony (fail closed).</li>
 *   <li><strong>The sign-in path</strong> {@link SignInPath#SECURITY_KEY} of the
 *       {@link SignInPathPolicies} throttles every assertion of a known account: admission
 *       (counter and {@code SubjectSignInGate}, so an administrative lock refuses the key as
 *       well) before the signature is checked, the credential-check gate around the check, and
 *       exactly one report afterwards (Architecture 5.9, 6.6). The counters are keyed on the
 *       account id and the client address of the binding. A suspicious counter suspends the
 *       key by compare-and-set, re-read and retried when a parallel sign-in moved the key on;
 *       a suspension that still fails is logged as an error.</li>
 *   <li><strong>Volume.</strong> Every ceremony start of a known account - registration,
 *       second factor, step-up - is admitted by the {@link AbuseDetectionService} as
 *       {@link AbuseAttemptType#WEBAUTHN_CEREMONY_START} per client address and globally
 *       before a challenge is stored, and reported back once (Architecture 6.6): challenges
 *       cost memory, and the ceremony store refuses rather than displaces when it is full. The
 *       unauthenticated passwordless start is admitted the same way as
 *       {@link AbuseAttemptType#WEBAUTHN_PASSWORDLESS_START} (since 00.87.00, WA-CAP), so that
 *       anonymous load cannot trip the global limit of the starts of signed-in accounts; a
 *       throttle that names no limit for that type per client address and globally counts it
 *       as {@code WEBAUTHN_CEREMONY_START}, as before. The default global limits are sized to
 *       the two budgets ({@link AbuseLimitsPolicy#defaults()}). A passwordless finish names no account until its key is
 *       found, so it is admitted as {@link AbuseAttemptType#WEBAUTHN_ASSERTION} on the client
 *       address as well; a refusal before the signature check (unreadable response, unknown or
 *       unusable key, key class, rule) counts there as a failure, and an assertion that
 *       reaches the security-key path of its account gives the admission back. Every
 *       assertion that reaches that path - second factor, step-up or passwordless - is
 *       admitted as {@link AbuseAttemptType#WEBAUTHN_ASSERTION} on its account as well (a
 *       failure counter per user name, without the client address): a failed signature check
 *       counts, a verified sign-in clears it. Every registration finish is admitted as
 *       {@link AbuseAttemptType#WEBAUTHN_REGISTRATION} per account and client address before
 *       its attestation is verified (a volume counter, accepted keys included); an outage of
 *       the key store gives the admission back. A refusal of the throttle is
 *       {@link CeremonyError.Throttled}: a block carries the time until it ends (since
 *       00.87.00, SL026: {@link AbuseDecision.Block#retryAfter()} - at least the
 *       {@code blockLen} of the limit from the moment its threshold was reached, and until the
 *       count falls below it; before 00.87.00 its block length); a refusal at the
 *       step-up threshold - which no ceremony can satisfy - counts nothing and lasts until the
 *       counted events leave the window, so it carries the window of the limit
 *       ({@link AbuseDetectionService#limitWindow}), and a block threshold above it is not
 *       reached by refused attempts. With the defaults an account is refused from its tenth
 *       failed signature check within 15 minutes, for at most 15 minutes (RF11).</li>
 *   <li><strong>Unknown keys</strong> of a passwordless sign-in are checked against a dummy
 *       key, so that the signature check runs whether or not the credential id exists
 *       (Architecture 6.7). The store lookups and the rule of a known key still take their
 *       own time; the dummy check removes the largest difference, not every one.</li>
 *   <li><strong>Registration</strong> from a session needs a fresh proof
 *       ({@link FreshProofCheck}, default: none is confirmed); an
 *       {@link CeremonyKind#ENROLMENT} needs the redeemed link confirmed by the
 *       {@link EnrolmentLinkStore}. After the enrolment period of a required rule (or without a
 *       recorded one) an account that does not meet its rule registers from a session only
 *       with a fresh proof of a second factor - a security key, or TOTP when the rule accepts
 *       it - never with the password alone: otherwise
 *       {@link CeremonyError.EnrolmentPeriodEnded}, audited as
 *       {@code SecurityKeyRequirementUnmet} with {@code ENROLMENT_OVERDUE} (SC004, since
 *       00.87.00). The enrolment link stays the way for an account without any key.</li>
 *   <li><strong>Audit</strong>: {@code SecurityKeyRegistered},
 *       {@code SecurityKeyRegistrationRejected}, {@code SecurityKeySignInSucceeded},
 *       {@code SecurityKeySignInFailed}, {@code SecurityKeySignCountRegressed} and
 *       {@code SecurityKeyRequirementUnmet}, with the session reference of the binding
 *       ({@link CeremonyBinding#sessionRef()}: the {@code SessionRef} of the HTTP session id
 *       when the adapter binds to it, the same reference as the login, rotation and
 *       invalidation events of that session) - never a credential id, a challenge or client
 *       data (Architecture 6.8, 6.9).</li>
 * </ul>
 *
 * <p><strong>One tenant per instance.</strong> The finishing calls of the SPI carry no tenant,
 * so an instance serves exactly one tenant ({@link Builder#tenant(TenantId)}, default
 * {@link TenantId#DEFAULT}) and refuses requests of another one with
 * {@link CeremonyError.AccountRefused}.</p>
 *
 * <p>The precise reason of a refusal is returned as {@link CeremonyError}; an adapter reduces
 * every failed assertion to {@link CeremonyError#ASSERTION_REJECTED} towards the user
 * (Architecture 6.7). No exception of webauthn4j or of a store leaves this class: a failing
 * store is {@link CeremonyError.Unavailable}.</p>
 *
 * <p>Thread-safe as far as the stores are.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class DefaultWebAuthnCeremonyService implements WebAuthnCeremonyService, HasLogger {

  /** The label a newly registered key receives until its holder renames it. */
  public static final String DEFAULT_LABEL = "Security key";

  /** Maximum age of the proof a registration from a session needs, unless configured. */
  public static final Duration DEFAULT_FRESH_PROOF_MAX_AGE = StepUpRequirement.DEFAULT_MAX_AGE;

  /**
   * The methods whose fresh proof opens a registration from a session when the account already
   * holds a second factor (SC049, CWE-308): a security key, TOTP or a recovery code - never the
   * password or a federated sign-in alone, as for the first TOTP enrolment of an account with a
   * key (T3-D1) and the removal of a key. {@code RECOVERY_CODE} stays, so that a holder who lost
   * the key replaces it with the password and a code (Architecture 5.6).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final Set<ProofMethod> HELD_FACTOR_PROOF_METHODS = Set.copyOf(
      EnumSet.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE));

  /** Prefix of the {@code LoginFailed} reason of a refused assertion. */
  static final String FAILURE_REASON_PREFIX = SignInPath.SECURITY_KEY.code() + ": ";

  private static final Duration MIN_RETRY_AFTER = Duration.ofSeconds(1);

  /**
   * The time to wait after a refusal at the step-up threshold of a throttle that names no window
   * for its limit ({@link AbuseDetectionService#limitWindow}): the longest window of
   * {@link AbuseLimitsPolicy#defaults()} (RF11).
   */
  static final Duration STEP_UP_RETRY_AFTER_FALLBACK = Duration.ofHours(1);

  /** How often a suspension that lost its compare-and-set is re-read and tried again. */
  static final int MAX_SUSPEND_ATTEMPTS = 3;

  private final WebAuthnConfiguration configuration;
  private final WebAuthnCeremonies ceremonies;
  private final TenantId tenant;
  private final WebAuthnCeremonyStore ceremonyStore;
  private final WebAuthnCredentialStore credentials;
  private final SecurityKeyAccountStateStore accounts;
  private final SecurityKeyRules rules;
  private final SignInPathPolicies paths;
  private final FreshProofCheck freshProof;
  private final Duration freshProofMaxAge;
  private final OtherSecondFactors otherSecondFactors;
  private final SecurityKeyPolicyEvaluator enrolmentStatus;
  private final EnrolmentLinkStore enrolmentLinks;
  private final Supplier<JCustosAuditService> audit;
  private final AbuseDetectionService abuse;
  private final Clock clock;
  private final SecureRandom random;

  private DefaultWebAuthnCeremonyService(Builder builder) {
    this.configuration = builder.configuration;
    this.clock = builder.clock;
    this.random = builder.random;
    this.ceremonies = new WebAuthnCeremonies(configuration, clock, random);
    this.tenant = builder.tenant;
    this.ceremonyStore = builder.ceremonyStore != null
        ? builder.ceremonyStore
        : new WebAuthnCeremonyStore(
            new InMemorySingleUseTokenStore<>(configuration.maxPendingAccountCeremonies(),
                configuration.maxPendingPerBinding()),
            new InMemorySingleUseTokenStore<>(configuration.maxPendingPasswordlessCeremonies(),
                configuration.maxPendingPerBinding()),
            configuration.challengeTtl(), clock, random);
    this.credentials = builder.credentials;
    this.accounts = builder.accounts;
    this.rules = builder.rules;
    this.paths = builder.paths != null
        ? builder.paths
        : SignInPathPolicies.of(JCustosServiceResolver.loginAttemptPolicy());
    this.freshProof = builder.freshProof;
    this.freshProofMaxAge = builder.freshProofMaxAge;
    this.otherSecondFactors = builder.otherSecondFactors;
    this.enrolmentStatus = builder.enrolmentStatus != null
        ? builder.enrolmentStatus
        : rules instanceof PolicySecurityKeyRules policyRules
            ? policyRules.evaluator()
            // the status does not depend on the policy: the fail-closed reading of the rule
            : SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(List.of()));
    this.enrolmentLinks = builder.enrolmentLinks;
    this.audit = builder.audit;
    this.abuse = builder.abuse != null
        ? builder.abuse
        : new InMemoryAbuseDetectionService(AbuseLimitsPolicy.defaults(),
            new DeferredAudit(builder.audit));
  }

  /**
   * A builder over the stores and the rules every deployment has to choose itself.
   *
   * @param configuration the relying-party configuration; non-null
   * @param credentials   the key store; non-null
   * @param accounts      the account-state store; non-null
   * @param rules         the effective rule of an account; non-null
   * @return the builder
   */
  public static Builder builder(WebAuthnConfiguration configuration,
                                WebAuthnCredentialStore credentials,
                                SecurityKeyAccountStateStore accounts,
                                SecurityKeyRules rules) {
    return new Builder(configuration, credentials, accounts, rules);
  }

  /** @return the relying-party configuration */
  public WebAuthnConfiguration configuration() {
    return configuration;
  }

  /** @return the tenant this instance serves */
  public TenantId tenant() {
    return tenant;
  }

  /** @return the sign-in path policies that throttle the assertions */
  public SignInPathPolicies signInPaths() {
    return paths;
  }

  /** @return the volume throttle of the ceremony starts and of the passwordless finishes */
  public AbuseDetectionService abuseDetection() {
    return abuse;
  }

  /**
   * A {@link WebAuthnServices} builder pre-filled from this service and its rules: RP ID,
   * origins and the number of attestation trust anchors of the configuration, this service as
   * ceremony service, its key store, account-state store and sign-in path policies, and the
   * evaluator and role store of its {@link SecurityKeyRules} (00.86.00, S9). The DX bootstrap
   * takes the bundle through {@code .securityKeys(...)}.
   *
   * <p><strong>One evaluator.</strong> The bootstrap checks the policy of the bundle
   * ({@code webauthn/policy-conflict}, {@code webauthn/required-role-without-allowlist}, the
   * trust anchors), and the requirement tracker and the role withholding decide with it. Taking
   * the evaluator from the rules the ceremonies decide with means {@code STRICT} approves the
   * policy that is enforced at sign-in, not a second one.</p>
   *
   * <pre>{@code
   * SecurityKeyPolicyEvaluator evaluator = SecurityKeyPolicyEvaluator.of(policy);
   * DefaultWebAuthnCeremonyService ceremonies = DefaultWebAuthnCeremonyService.builder(
   *         configuration, keys, accounts,
   *         SecurityKeyRules.of(evaluator, roleStore, JCustosServiceResolver::roleHierarchy))
   *     .signInPaths(paths)
   *     .build();
   * WebAuthnServices services = ceremonies.services().build();
   * }</pre>
   *
   * @return the pre-filled builder; assurance store, TOTP store, notification sender and
   *     metadata date are optional additions
   * @throws IllegalStateException when this service was built with {@link SecurityKeyRules} of
   *                               the application rather than
   *                               {@link SecurityKeyRules#of(SecurityKeyPolicyEvaluator,
   *                               RoleAssignmentStore, Supplier)}; use
   *                               {@link #services(SecurityKeyPolicyEvaluator, RoleAssignmentStore)}
   * @since 00.86.00
   */
  public WebAuthnServices.Builder services() {
    if (!(rules instanceof PolicySecurityKeyRules policyRules)) {
      throw new IllegalStateException("the SecurityKeyRules of this service were not built with "
          + "SecurityKeyRules.of(...); pass the evaluator and the role store they decide with to "
          + "services(evaluator, roleStore)");
    }
    return prefilled(policyRules.evaluator(), policyRules.roles());
  }

  /**
   * A {@link WebAuthnServices} builder pre-filled like {@link #services()}, with the evaluator
   * and the role store named by the caller - for a service built with {@link SecurityKeyRules}
   * of the application (00.86.00, S9).
   *
   * <p><strong>The evaluator must be the one the ceremonies decide with.</strong> The bootstrap
   * checks, tracks and withholds with the bundle's evaluator, while the ceremonies decide with
   * their {@link SecurityKeyRules}; a different evaluator lets {@code STRICT} approve a policy
   * that is not enforced at sign-in. When the rules come from
   * {@link SecurityKeyRules#of(SecurityKeyPolicyEvaluator, RoleAssignmentStore, Supplier)}, a
   * different policy or role store is refused here; rules of the application cannot be compared
   * and are the application's responsibility. Prefer {@link #services()}.</p>
   *
   * @param evaluator the evaluator this service's {@link SecurityKeyRules} decide with; non-null
   * @param roleStore the role store the rules read; non-null
   * @return the pre-filled builder
   * @throws IllegalArgumentException when the rules of this service come from
   *                                  {@code SecurityKeyRules.of(...)} and decide with another
   *                                  policy or read another role store
   * @since 00.86.00
   */
  public WebAuthnServices.Builder services(SecurityKeyPolicyEvaluator evaluator,
                                           RoleAssignmentStore roleStore) {
    Objects.requireNonNull(evaluator, "evaluator must not be null");
    Objects.requireNonNull(roleStore, "roleStore must not be null");
    if (rules instanceof PolicySecurityKeyRules policyRules) {
      if (policyRules.evaluator() != evaluator
          && !policyRules.evaluator().policy().equals(evaluator.policy())) {
        throw new IllegalArgumentException("the evaluator decides with another policy than the "
            + "SecurityKeyRules of this ceremony service; use services() to take theirs");
      }
      if (!sameStore(policyRules.roles(), roleStore)) {
        throw new IllegalArgumentException("the role store is not the one the SecurityKeyRules "
            + "of this ceremony service read; use services() to take theirs");
      }
    }
    return prefilled(evaluator, roleStore);
  }

  private WebAuthnServices.Builder prefilled(SecurityKeyPolicyEvaluator evaluator,
                                             RoleAssignmentStore roleStore) {
    return WebAuthnServices.builder(configuration.rpId(), configuration.origins())
        .attestationTrustAnchorCount(configuration.attestationTrustAnchors().size())
        .evaluator(evaluator)
        .ceremonies(this)
        .credentials(credentials)
        .accountStates(accounts)
        .roleStore(roleStore)
        .signInPaths(paths);
  }

  /** The same store, also when one side is the version-raising decorator of the other. */
  private static boolean sameStore(RoleAssignmentStore a, RoleAssignmentStore b) {
    return unwrap(a) == unwrap(b);
  }

  private static RoleAssignmentStore unwrap(RoleAssignmentStore store) {
    RoleAssignmentStore current = store;
    while (current instanceof VersionBumpingRoleAssignmentStore decorated) {
      current = decorated.delegate();
    }
    return current;
  }

  // ---------------------------------------------------------------------------------------
  // registration

  @Override
  public Result<CeremonyOptions, CeremonyError> startRegistration(RegistrationRequest request) {
    Objects.requireNonNull(request, "request must not be null");
    Optional<CeremonyError> refused = refuseRequest(request.tenant(), request.binding());
    if (refused.isPresent()) {
      return Result.failure(refused.get());
    }
    return throttledStart(AbuseAttemptType.WEBAUTHN_CEREMONY_START, request.binding(),
        request.subject(), () -> registrationStart(request));
  }

  private Result<CeremonyOptions, CeremonyError> registrationStart(RegistrationRequest request) {
    String sessionRef = sessionRefOf(request.binding());
    Result<EffectiveSecurityKeyRule, CeremonyError> ruled =
        ruleOf(request.subject(), sessionRef);
    if (ruled instanceof Result.Failure<EffectiveSecurityKeyRule, CeremonyError> failure) {
      return Result.failure(failure.error());
    }
    EffectiveSecurityKeyRule rule = ruled.getOrThrow();
    if (!rule.offersSecurityKeys()) {
      return Result.failure(new CeremonyError.KeyClassRejected());
    }
    if (request.kind() == CeremonyKind.REGISTRATION && rule.isRequired()) {
      Optional<CeremonyError> ended = refuseAfterEnrolmentPeriod(request, rule, sessionRef);
      if (ended.isPresent()) {
        return Result.failure(ended.get());
      }
    }
    Optional<CeremonyError> admission = admitRegistration(request);
    if (admission.isPresent()) {
      return Result.failure(admission.get());
    }
    SecurityKeyAccountState state;
    List<WebAuthnCredentialRecord> existing;
    long removalEpoch;
    try {
      // SC048: read after the admission, before the ceremony opens - a removal of keys after
      // this point refuses the key when the registration finishes
      removalEpoch = credentials.removalEpoch();
      Result<SecurityKeyAccountState, SecurityKeyStoreRefusal> created = accounts.createIfAbsent(
          SecurityKeyAccountState.initial(tenant, request.subject(), configuration.rpId(),
              UserHandle.random(random)));
      if (created instanceof Result.Failure<SecurityKeyAccountState, SecurityKeyStoreRefusal> no) {
        logger().warn("webauthn/account-state-refused: the account state was refused: {}",
            no.error().code());
        return Result.failure(new CeremonyError.Unavailable());
      }
      state = created.getOrThrow();
      existing = credentials.listFor(tenant, request.subject(), configuration.rpId());
    } catch (RuntimeException storeFailure) {
      return unavailable("registration start", storeFailure);
    }
    UserVerification userVerification = rule.userVerificationRequired()
        || !rule.mode().allowsSecondFactor()
        ? UserVerification.REQUIRED
        : UserVerification.PREFERRED;
    RegistrationStart start;
    try {
      start = new RegistrationStart(request.binding().bindingKey(), state.userHandle(),
          request.displayName(), request.displayName(), rule.acceptedKeys(), userVerification,
          rule.allowsPasswordless(), existing.stream().map(SecurityKeyCredentials::of).toList());
    } catch (IllegalArgumentException metadataServiceNotAvailable) {
      // a key class that asks for the FIDO Metadata Service (RegistrationStart refuses it)
      return Result.failure(new CeremonyError.AttestationRejected("mds-not-available"));
    }
    Set<CredentialId> excluded = existing.stream().map(WebAuthnCredentialRecord::credentialId)
        .collect(Collectors.toUnmodifiableSet());
    return open(CeremonySpec.registration(request.kind(), configuration.rpId(), request.subject(),
            state.userHandle(), userVerification, rule.acceptedKeys(), excluded)
            .withRemovalEpoch(removalEpoch),
        request.binding(), record -> ceremonies.creationOptionsJson(record.challenge(), start));
  }

  /**
   * SC004 (Architecture 5.1, 5.6): after the enrolment period of a required rule - or without a
   * recorded one (fail closed) - an account that does not meet its rule registers from a
   * session only with a fresh proof of a second factor: a security key, or TOTP when the rule
   * accepts it. The password alone no longer opens the first registration; an account without
   * any key is left with an enrolment link. The status comes from the evaluator of the rules
   * ({@link Builder#enrolmentStatus}); TOTP is not known here, so an account that meets its
   * rule with TOTP alone reads as overdue and passes with its fresh TOTP proof.
   */
  private Optional<CeremonyError> refuseAfterEnrolmentPeriod(RegistrationRequest request,
                                                            EffectiveSecurityKeyRule rule,
                                                            String sessionRef) {
    Instant now = clock.instant();
    AccountKeyStatus status;
    try {
      Optional<Instant> deadline = accounts.find(tenant, request.subject(), configuration.rpId())
          .flatMap(SecurityKeyAccountState::enrolmentDeadline);
      int compliant = (int) credentials.listFor(tenant, request.subject(), configuration.rpId())
          .stream()
          .filter(key -> StoreSecondFactorInventorySource.accepts(rule.acceptedKeys(), key))
          .count();
      status = enrolmentStatus.statusOf(rule, new SecondFactorInventory(compliant, false),
          deadline, now);
    } catch (RuntimeException statusFailure) {
      logger().warn("webauthn/enrolment-status-unavailable: the status of the account could not "
          + "be read; the registration is refused: {}", statusFailure.getClass().getName());
      return Optional.of(new CeremonyError.Unavailable());
    }
    if (!(status instanceof AccountKeyStatus.EnrolmentOverdue)) {
      return Optional.empty();
    }
    Set<ProofMethod> secondFactors = EnumSet.of(ProofMethod.SECURITY_KEY);
    if (rule.acceptsSecondFactor(SecondFactorKind.TOTP)) {
      secondFactors.add(ProofMethod.TOTP);
    }
    boolean proved;
    try {
      proved = freshProof.hasFreshProof(tenant, request.subject(), request.binding(),
          freshProofMaxAge, now, secondFactors);
    } catch (RuntimeException checkFailure) {
      logger().warn("webauthn/fresh-proof-unavailable: {}", checkFailure.getClass().getName());
      proved = false;
    }
    if (proved) {
      return Optional.empty();
    }
    publish(new SecurityKeyRequirementUnmet(now, request.subject().value(), null,
        SecurityKeyRequirementUnmet.Reason.ENROLMENT_OVERDUE, sessionRef));
    return Optional.of(new CeremonyError.EnrolmentPeriodEnded());
  }

  /**
   * Fresh proof for a registration from a session; a confirmed link for an enrolment. An
   * account that already holds a second factor - an active key of this RP ID, or what
   * {@link Builder#otherSecondFactors} reports - needs a fresh proof of one of
   * {@link #HELD_FACTOR_PROOF_METHODS} (SC049); the password or a federated sign-in alone opens
   * only the first registration of an account without one.
   */
  private Optional<CeremonyError> admitRegistration(RegistrationRequest request) {
    if (request.kind() == CeremonyKind.REGISTRATION) {
      Instant now = clock.instant();
      boolean fresh;
      try {
        fresh = holdsSecondFactor(request.subject())
            ? freshProof.hasFreshProof(tenant, request.subject(), request.binding(),
                freshProofMaxAge, now, HELD_FACTOR_PROOF_METHODS)
            : freshProof.hasFreshProof(tenant, request.subject(), request.binding(),
                freshProofMaxAge, now);
      } catch (RuntimeException checkFailure) {
        logger().warn("webauthn/fresh-proof-unavailable: {}", checkFailure.getClass().getName());
        fresh = false;
      }
      return fresh
          ? Optional.empty()
          : Optional.of(new CeremonyError.FreshProofRequired(freshProofMaxAge));
    }
    if (enrolmentLinks == null) {
      logger().warn("webauthn/enrolment-not-configured: an enrolment was requested, but no "
          + "enrolment-link store is configured");
      return Optional.of(new CeremonyError.Unavailable());
    }
    try {
      return enrolmentLinks.confirmsRedemption(request.enrolmentLink().orElseThrow(),
          configuration.rpId())
          ? Optional.empty()
          : Optional.of(new CeremonyError.EnrolmentLinkRejected());
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/enrolment-link-unavailable: {}", storeFailure.getClass().getName());
      return Optional.of(new CeremonyError.Unavailable());
    }
  }

  /**
   * SC049: whether the account holds a second factor. A failure of either source counts as
   * {@code true} (fail closed): the registration then needs a proof of a second factor.
   */
  private boolean holdsSecondFactor(SubjectId subject) {
    try {
      if (credentials.listFor(tenant, subject, configuration.rpId()).stream()
          .anyMatch(WebAuthnCredentialRecord::usable)) {
        return true;
      }
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/held-factors-unavailable: the keys of the account could not be "
          + "read; a registration needs a proof of a second factor: {}",
          storeFailure.getClass().getName());
      return true;
    }
    Result<Boolean, String> other;
    try {
      other = otherSecondFactors.heldBy(tenant, subject);
    } catch (RuntimeException sourceFailure) {
      other = Result.failure(sourceFailure.getClass().getName());
    }
    if (other == null) {
      other = Result.failure("the source answered null");
    }
    return other.fold(Boolean.TRUE::equals, reason -> {
      logger().warn("webauthn/held-factors-unavailable: the other second factors of the account "
          + "could not be read; a registration needs a proof of a second factor: {}",
          LogFieldScrubber.scrub(String.valueOf(reason)));
      return true;
    });
  }

  @Override
  public Result<WebAuthnCredentialRecord, CeremonyError> finishRegistration(CeremonyId id,
                                                                            String credentialJson,
                                                                            CeremonyBinding binding) {
    Objects.requireNonNull(id, "id must not be null");
    Objects.requireNonNull(credentialJson, "credentialJson must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    if (!originAllowed(binding)) {
      return Result.failure(new CeremonyError.OriginRejected());
    }
    Result<CeremonyRecord, CeremonyError> consumed =
        consume(id, binding, CeremonyKind.REGISTRATION, CeremonyKind.ENROLMENT);
    if (consumed instanceof Result.Failure<CeremonyRecord, CeremonyError> failure) {
      return Result.failure(failure.error());
    }
    CeremonyRecord record = consumed.getOrThrow();
    SubjectId subject = record.subject().orElseThrow();
    String sessionRef = sessionRefOf(binding);
    // RF11: the registration volume per account and per client address (6.6), admitted before
    // the attestation is verified and reported back exactly once
    AbuseAttemptContext attempt = abuseAttempt(AbuseAttemptType.WEBAUTHN_REGISTRATION, subject,
        binding);
    Optional<CeremonyError> throttled = admitAbuse(attempt);
    if (throttled.isPresent()) {
      logger().debug("webauthn: a registration was throttled");
      publish(new SecurityKeyRegistrationRejected(clock.instant(), subject.value(),
          throttled.get().code(), null, sessionRef));
      return Result.failure(throttled.get());
    }
    AbuseReport report = new AbuseReport();
    try {
      return registrationFinish(record, credentialJson, binding, subject, sessionRef, report);
    } finally {
      report.reportTo(this, attempt);
    }
  }

  /** Verifies the attestation and stores the key of an admitted registration. */
  private Result<WebAuthnCredentialRecord, CeremonyError> registrationFinish(
      CeremonyRecord record, String credentialJson, CeremonyBinding binding, SubjectId subject,
      String sessionRef, AbuseReport report) {
    Result<SecurityKeyCredential, CeremonyError> verified =
        ceremonies.verifyRegistration(pending(record, binding), credentialJson);
    if (verified instanceof Result.Failure<SecurityKeyCredential, CeremonyError> failure) {
      report.outcome = AttemptOutcome.FAILURE;
      publish(new SecurityKeyRegistrationRejected(clock.instant(), subject.value(),
          failure.error().code(), null, sessionRef));
      return Result.failure(failure.error());
    }
    SecurityKeyCredential key = verified.getOrThrow();
    WebAuthnCredentialRecord stored = SecurityKeyCredentials.toRecord(tenant, subject, key,
        DEFAULT_LABEL);
    Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> added;
    try {
      // SC048 (CWE-362, CWE-367): stored only while no removal of keys ran since the start
      added = credentials.addIfNotRemovedSince(stored, record.removalEpoch());
    } catch (RuntimeException storeFailure) {
      // an outage is no verdict on the registration: the admission is given back
      return unavailable("registration finish", storeFailure);
    }
    if (added instanceof Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> no) {
      // the store refused the key (duplicate, capacity): a verdict, counted
      report.outcome = AttemptOutcome.FAILURE;
      CeremonyError error = switch (no.error()) {
        case SecurityKeyStoreRefusal.Duplicate ignored -> new CeremonyError.DuplicateCredential();
        // SC048: the account's keys were removed while the registration ran
        case SecurityKeyStoreRefusal.Stale ignored -> new CeremonyError.KeysReset();
        default -> new CeremonyError.Unavailable();
      };
      if (error instanceof CeremonyError.KeysReset) {
        logger().warn("webauthn/registration-overtaken-by-reset: the keys were removed while a "
            + "registration of subject '{}' ran; the key is not stored",
            LogFieldScrubber.scrub(subject.value()));
      }
      publish(new SecurityKeyRegistrationRejected(clock.instant(), subject.value(), error.code(),
          aaguidText(key.aaguid()), sessionRef));
      return Result.failure(error);
    }
    report.outcome = AttemptOutcome.SUCCESS;
    WebAuthnCredentialRecord result = added.getOrThrow();
    publish(new SecurityKeyRegistered(clock.instant(), subject.value(), result.keyRef(),
        aaguidText(result.aaguid()), result.attestationFormat(), result.attestationTrust(),
        result.backupEligible(), result.label(), sessionRef));
    return Result.success(result);
  }

  // ---------------------------------------------------------------------------------------
  // authentication

  @Override
  public Result<CeremonyOptions, CeremonyError> startAuthentication(AuthenticationRequest request) {
    Objects.requireNonNull(request, "request must not be null");
    Optional<CeremonyError> refused = refuseRequest(request.tenant(), request.binding());
    if (refused.isPresent()) {
      return Result.failure(refused.get());
    }
    SubjectId subject = switch (request) {
      case AuthenticationRequest.SecondFactor secondFactor -> secondFactor.subject();
      case AuthenticationRequest.StepUp stepUp -> stepUp.subject();
      case AuthenticationRequest.Passwordless ignored -> null;
    };
    if (subject == null) {
      // Architecture 5.3 step 1, 6.6: nobody is signed in yet - the volume throttle per client
      // address and globally is the only bound besides the passwordless budget of the ceremony
      // store; both are kept apart from the starts of a known account (WA-CAP)
      return throttledStart(passwordlessStartType(), request.binding(), null,
          () -> open(CeremonySpec.passwordless(configuration.rpId()), request.binding(),
              record -> ceremonies.requestOptionsJson(record.challenge(), List.of(),
                  UserVerification.REQUIRED)));
    }
    return throttledStart(AbuseAttemptType.WEBAUTHN_CEREMONY_START, request.binding(), subject,
        () -> namedAuthenticationStart(request, subject));
  }

  private Result<CeremonyOptions, CeremonyError> namedAuthenticationStart(
      AuthenticationRequest request, SubjectId subject) {
    Result<EffectiveSecurityKeyRule, CeremonyError> ruled =
        ruleOf(subject, sessionRefOf(request.binding()));
    if (ruled instanceof Result.Failure<EffectiveSecurityKeyRule, CeremonyError> failure) {
      return Result.failure(failure.error());
    }
    EffectiveSecurityKeyRule rule = ruled.getOrThrow();
    UserVerification userVerification;
    if (request instanceof AuthenticationRequest.StepUp stepUp) {
      if (!rule.offersSecurityKeys()) {
        return Result.failure(new CeremonyError.KeyClassRejected());
      }
      userVerification = rule.userVerificationRequired()
          ? UserVerification.REQUIRED
          : stepUp.userVerification();
    } else {
      if (!rule.acceptsSecondFactor(SecondFactorKind.SECURITY_KEY)) {
        return Result.failure(new CeremonyError.KeyClassRejected());
      }
      userVerification = rule.userVerificationRequiredFor(false)
          ? UserVerification.REQUIRED
          : UserVerification.PREFERRED;
    }
    Optional<SecurityKeyAccountState> state;
    List<WebAuthnCredentialRecord> usable;
    try {
      state = accounts.find(tenant, subject, configuration.rpId());
      usable = credentials.listFor(tenant, subject, configuration.rpId()).stream()
          .filter(key -> StoreSecondFactorInventorySource.accepts(rule.acceptedKeys(), key))
          .toList();
    } catch (RuntimeException storeFailure) {
      return unavailable("sign-in start", storeFailure);
    }
    if (state.isEmpty() || usable.isEmpty()) {
      // allowCredentials only for an account that passed its first factor (6.7); an account
      // without a usable key has nothing to offer
      return Result.failure(new CeremonyError.CredentialUnknown());
    }
    Set<CredentialId> allowed = usable.stream().map(WebAuthnCredentialRecord::credentialId)
        .collect(Collectors.toUnmodifiableSet());
    List<SecurityKeyCredential> descriptors = usable.stream().map(SecurityKeyCredentials::of).toList();
    UserVerification requirement = userVerification;
    return open(CeremonySpec.signIn(request.kind(), configuration.rpId(), subject,
            state.get().userHandle(), requirement, allowed),
        request.binding(),
        record -> ceremonies.requestOptionsJson(record.challenge(), descriptors, requirement));
  }

  @Override
  public Result<VerifiedAssertion, CeremonyError> finishAuthentication(CeremonyId id,
                                                                       String credentialJson,
                                                                       CeremonyBinding binding) {
    Objects.requireNonNull(id, "id must not be null");
    Objects.requireNonNull(credentialJson, "credentialJson must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    if (!originAllowed(binding)) {
      return Result.failure(new CeremonyError.OriginRejected());
    }
    Result<CeremonyRecord, CeremonyError> consumed = consume(id, binding,
        CeremonyKind.SECOND_FACTOR, CeremonyKind.PASSWORDLESS, CeremonyKind.STEP_UP);
    if (consumed instanceof Result.Failure<CeremonyRecord, CeremonyError> failure) {
      return Result.failure(failure.error());
    }
    CeremonyRecord record = consumed.getOrThrow();
    ProofUse use = useOf(record.kind());
    String sessionRef = sessionRefOf(binding);
    String clientAddress = binding.clientAddress().orElse(null);
    if (record.kind() != CeremonyKind.PASSWORDLESS) {
      return beforeSignature(record, credentialJson, binding, use, sessionRef).fold(
          checked -> verifyThrottled(record, binding, checked.assertion(), checked.key(), use,
              sessionRef),
          refusal -> Result.failure(refusal.error()));
    }
    // Architecture 5.3 step 1: no account is known before the key is found, so whatever is
    // refused before the signature check counts on the client address
    AbuseAttemptContext anonymous = abuseAttempt(AbuseAttemptType.WEBAUTHN_ASSERTION, null,
        binding);
    Optional<CeremonyError> throttled = admitAbuse(anonymous);
    if (throttled.isPresent()) {
      return failed(throttled.get(), null, null, use, clientAddress, sessionRef);
    }
    Result<Checked, Refusal> checked;
    try {
      checked = beforeSignature(record, credentialJson, binding, use, sessionRef);
    } catch (RuntimeException | Error unexpected) {
      giveBackAbuse(anonymous);
      throw unexpected;
    }
    if (checked instanceof Result.Failure<Checked, Refusal> refused) {
      if (refused.error().counted()) {
        completeAbuse(anonymous, AttemptOutcome.FAILURE);
      } else {
        giveBackAbuse(anonymous);
      }
      return Result.failure(refused.error().error());
    }
    // the account is known: from here on its security-key path counts the attempt
    giveBackAbuse(anonymous);
    Checked ready = checked.getOrThrow();
    return verifyThrottled(record, binding, ready.assertion(), ready.key(), use, sessionRef);
  }

  /** An assertion whose key was found, belongs to the ceremony and fits the account's rule. */
  private record Checked(WebAuthnCeremonies.ParsedAssertion assertion,
                         WebAuthnCredentialRecord key) {
  }

  /**
   * A refusal before the signature check, already audited.
   *
   * @param error   the reason
   * @param counted whether it is a verdict on the presented assertion (counted on the client
   *                address of a passwordless sign-in), or an outage that is not
   */
  private record Refusal(CeremonyError error, boolean counted) {
  }

  /**
   * Everything before the signature check: parse the response, find the key it names, check
   * that it belongs to the ceremony, is usable, and fits the rule of its account.
   */
  private Result<Checked, Refusal> beforeSignature(CeremonyRecord record, String credentialJson,
                                                   CeremonyBinding binding, ProofUse use,
                                                   String sessionRef) {
    String clientAddress = binding.clientAddress().orElse(null);
    String named = record.subject().map(SubjectId::value).orElse(null);
    Result<WebAuthnCeremonies.ParsedAssertion, CeremonyError> parsed =
        ceremonies.parseAssertion(credentialJson);
    if (parsed instanceof Result.Failure<WebAuthnCeremonies.ParsedAssertion, CeremonyError> no) {
      return refused(no.error(), named, null, use, clientAddress, sessionRef);
    }
    WebAuthnCeremonies.ParsedAssertion assertion = parsed.getOrThrow();
    String keyRef = assertion.credentialId().reference();
    Optional<WebAuthnCredentialRecord> found;
    try {
      found = credentials.find(tenant, configuration.rpId(), assertion.credentialId());
    } catch (RuntimeException storeFailure) {
      return Result.failure(new Refusal(unavailableError("sign-in finish", storeFailure), false));
    }
    if (found == null || found.isEmpty()
        || record.subject().filter(expected -> !expected.equals(found.get().subject())).isPresent()) {
      if (record.kind() == CeremonyKind.PASSWORDLESS) {
        checkAgainstDummy(record, binding, assertion);
      }
      return refused(new CeremonyError.CredentialUnknown(), named, keyRef, use, clientAddress,
          sessionRef);
    }
    WebAuthnCredentialRecord key = found.get();
    SubjectId subject = key.subject();
    if (!key.usable()) {
      return refused(new CeremonyError.CredentialNotUsable(key.status()), subject.value(), keyRef,
          use, clientAddress, sessionRef);
    }
    Result<EffectiveSecurityKeyRule, CeremonyError> ruled = ruleOf(subject, sessionRef);
    if (ruled instanceof Result.Failure<EffectiveSecurityKeyRule, CeremonyError> no) {
      return refused(no.error(), subject.value(), keyRef, use, clientAddress, sessionRef);
    }
    EffectiveSecurityKeyRule rule = ruled.getOrThrow();
    if (record.kind() == CeremonyKind.PASSWORDLESS && !rule.allowsPasswordless()) {
      publish(new SecurityKeyRequirementUnmet(clock.instant(), subject.value(), null,
          SecurityKeyRequirementUnmet.Reason.MODE_NOT_ALLOWED, sessionRef));
      return refused(new CeremonyError.KeyClassRejected(), subject.value(), keyRef, use,
          clientAddress, sessionRef);
    }
    if (!StoreSecondFactorInventorySource.accepts(rule.acceptedKeys(), key)) {
      return refused(new CeremonyError.KeyClassRejected(), subject.value(), keyRef, use,
          clientAddress, sessionRef);
    }
    return Result.success(new Checked(assertion, key));
  }

  private Result<Checked, Refusal> refused(CeremonyError error, String subjectId, String keyRef,
                                           ProofUse use, String clientAddress,
                                           String sessionRef) {
    failed(error, subjectId, keyRef, use, clientAddress, sessionRef);
    return Result.failure(new Refusal(error, !(error instanceof CeremonyError.Unavailable)));
  }

  /**
   * Architecture 6.7: an unknown credential id of a passwordless sign-in is checked against a
   * dummy key with the same signature check as a stored one, inside the credential-check gate
   * of the security-key path. Its outcome is discarded; a deferred gate skips it.
   */
  private void checkAgainstDummy(CeremonyRecord record, CeremonyBinding binding,
                                 WebAuthnCeremonies.ParsedAssertion assertion) {
    try {
      CredentialCheckGate.Admission entry =
          paths.credentialCheckGate(SignInPath.SECURITY_KEY).enter();
      if (entry instanceof CredentialCheckGate.Admission.Entered entered) {
        try (entered) {
          ceremonies.verifyAgainstDummyKey(pending(record, binding), assertion);
        }
      }
    } catch (RuntimeException dummyFailure) {
      logger().debug("webauthn: the dummy check failed: {}", dummyFailure.getClass().getName());
    }
  }

  /**
   * Peeks at the counters of the security-key path with the key an assertion of
   * {@code subject} from the binding's client is admitted under; nothing is reserved or
   * counted. A deferring credential-check gate is no lockout and is not asked.
   */
  @Override
  public Result<Optional<Duration>, CeremonyError> securityKeyLockout(SubjectId subject,
                                                                      CeremonyBinding binding) {
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(binding, "binding must not be null");
    // SC008 (CWE-307, CWE-639): the same key as the admission - in the tenant of this service
    LoginAttemptContext attempt = LoginAttemptContext.now(tenant, subject.value(),
        binding.clientAddress().orElse(null), null);
    LoginAttemptDecision decision;
    try {
      decision = paths.peek(SignInPath.SECURITY_KEY, attempt, tenant);
    } catch (RuntimeException counterFailure) {
      return unavailable("lockout query", counterFailure);
    }
    if (decision == null) {
      logger().warn("webauthn/unavailable: the security-key counter answered nothing");
      return Result.failure(new CeremonyError.Unavailable());
    }
    return Result.success(decision instanceof LoginAttemptDecision.LockedOut lockedOut
        ? Optional.of(atLeastOneSecond(lockedOut.remaining()))
        : Optional.empty());
  }

  /**
   * The failure counter of the account ({@link AbuseAttemptType#WEBAUTHN_ASSERTION} per user
   * name, RF11) around the security-key path: admitted before the path, a failed signature
   * check counted, a verified sign-in clearing it, every other end giving the admission back.
   * The attempt names no client address, so that the volume counter per address keeps counting
   * the refusals of passwordless finishes only, not every sign-in from a shared address.
   */
  private Result<VerifiedAssertion, CeremonyError> verifyThrottled(
      CeremonyRecord record, CeremonyBinding binding, WebAuthnCeremonies.ParsedAssertion assertion,
      WebAuthnCredentialRecord key, ProofUse use, String sessionRef) {
    AbuseAttemptContext attempt = new AbuseAttemptContext(AbuseAttemptType.WEBAUTHN_ASSERTION,
        Optional.of(key.subject().value()), Optional.empty(), tenant, clock.instant());
    Optional<CeremonyError> throttled = admitAbuse(attempt);
    if (throttled.isPresent()) {
      return failed(throttled.get(), key.subject().value(), key.keyRef(), use,
          binding.clientAddress().orElse(null), sessionRef);
    }
    AbuseReport report = new AbuseReport();
    try {
      return verifyOnPath(record, binding, assertion, key, use, sessionRef, report);
    } finally {
      report.reportTo(this, attempt);
    }
  }

  /** Admission on the security-key path, the signature check inside the gate, one report. */
  private Result<VerifiedAssertion, CeremonyError> verifyOnPath(
      CeremonyRecord record, CeremonyBinding binding, WebAuthnCeremonies.ParsedAssertion assertion,
      WebAuthnCredentialRecord key, ProofUse use, String sessionRef, AbuseReport report) {
    SubjectId subject = key.subject();
    String clientAddress = binding.clientAddress().orElse(null);
    // SC008 (CWE-307, CWE-639): the counter of the path is keyed on the tenant of this service
    LoginAttemptContext attempt = LoginAttemptContext.now(tenant, subject.value(), clientAddress,
        null);
    SignInPathDecision admission;
    try {
      admission = paths.admit(SignInPath.SECURITY_KEY, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      return unavailable("sign-in admission", counterFailure);
    }
    if (!admission.admitted()) {
      return failed(refusalOf(admission), subject.value(), key.keyRef(), use, clientAddress,
          sessionRef);
    }
    CredentialCheckGate.Admission entry;
    try {
      entry = paths.credentialCheckGate(SignInPath.SECURITY_KEY).enter();
    } catch (RuntimeException gateFailure) {
      giveBack(attempt);
      return unavailable("credential-check gate", gateFailure);
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      giveBack(attempt);
      return Result.failure(new CeremonyError.Throttled(atLeastOneSecond(deferred.retryAfter())));
    }
    Result<eu.jsentinel.jcustos.webauthn.VerifiedAssertion, CeremonyError> verified;
    try (CredentialCheckGate.Admission.Entered ignored =
             (CredentialCheckGate.Admission.Entered) entry) {
      verified = ceremonies.verifyAssertion(pending(record, binding), assertion,
          SecurityKeyCredentials.of(key));
    } catch (RuntimeException checkFailure) {
      giveBack(attempt);
      return unavailable("signature check", checkFailure);
    }
    if (verified instanceof Result.Failure<eu.jsentinel.jcustos.webauthn.VerifiedAssertion, CeremonyError> no) {
      report.outcome = AttemptOutcome.FAILURE;
      CeremonyError error = no.error();
      if (error instanceof CeremonyError.SignCountRegressed) {
        suspend(key, assertion.signCount(), sessionRef);
      }
      try {
        paths.recordFailure(SignInPath.SECURITY_KEY, attempt, FAILURE_REASON_PREFIX + error.code());
      } catch (RuntimeException counterFailure) {
        logger().warn("webauthn/counter-failed: the failure could not be counted: {}",
            counterFailure.getClass().getName());
      }
      return failed(error, subject.value(), key.keyRef(), use, clientAddress, sessionRef);
    }
    eu.jsentinel.jcustos.webauthn.VerifiedAssertion ok = verified.getOrThrow();
    SecurityKeyCredential after = ok.credential();
    Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> updated;
    try {
      updated = credentials.update(key, key.afterAssertion(after.signCount(),
          after.backupState() && key.backupEligible(), ok.at()));
    } catch (RuntimeException storeFailure) {
      giveBack(attempt);
      return unavailable("counter update", storeFailure);
    }
    if (updated instanceof Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> no) {
      // a parallel sign-in moved the key on, or it was removed: fail closed, nothing counted
      logger().warn("webauthn/counter-update-refused: the key {} was not updated: {}",
          key.keyRef(), no.error().code());
      giveBack(attempt);
      return Result.failure(new CeremonyError.Unavailable());
    }
    SignInPathDecision confirmed;
    try {
      confirmed = paths.confirmSuccess(SignInPath.SECURITY_KEY, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      return unavailable("sign-in confirmation", counterFailure);
    }
    if (!confirmed.admitted()) {
      return failed(refusalOf(confirmed), subject.value(), key.keyRef(), use, clientAddress,
          sessionRef);
    }
    report.outcome = AttemptOutcome.SUCCESS;
    publish(new SecurityKeySignInSucceeded(ok.at(), subject.value(), key.keyRef(), use,
        ok.userVerified(), sessionRef));
    return Result.success(new VerifiedAssertion(tenant, subject, key.credentialId(), record.kind(),
        ok.userVerified(), key.deviceBound(), ok.at()));
  }

  /**
   * Suspends a key whose counter went back, and raises the alarm (Architecture 6.3). The
   * suspension is a compare-and-set: when it loses against a parallel change of the key - a
   * sign-in that moved the counter on, a renaming -, the key is read again and the suspension
   * tried once more, at most {@value #MAX_SUSPEND_ATTEMPTS} times. A key that is gone or no
   * longer active needs no suspension. A suspension that still fails leaves a usable key that
   * may be a clone: it is logged as an error, besides the audit event of the regression.
   */
  private void suspend(WebAuthnCredentialRecord key, long presented, String sessionRef) {
    boolean suspended = suspendWithRetry(key);
    if (!suspended) {
      logger().error("webauthn/suspend-failed: the key {} of a possibly cloned authenticator "
          + "could not be suspended after {} attempts and stays usable; suspend or remove it "
          + "by hand", key.keyRef(), MAX_SUSPEND_ATTEMPTS);
    }
    if (key.signCount() > 0 && presented <= key.signCount()) {
      publish(new SecurityKeySignCountRegressed(clock.instant(), key.subject().value(),
          key.keyRef(), key.signCount(), presented, sessionRef));
    }
  }

  /** @return {@code true} when the key is suspended, gone or no longer active */
  private boolean suspendWithRetry(WebAuthnCredentialRecord key) {
    WebAuthnCredentialRecord current = key;
    for (int attempt = 1; attempt <= MAX_SUSPEND_ATTEMPTS; attempt++) {
      if (current.status() != KeyStatus.ACTIVE) {
        return true;
      }
      try {
        Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> updated = credentials.update(
            current, current.withStatus(KeyStatus.SUSPENDED_COUNTER_REGRESSION));
        if (updated != null && updated.isSuccess()) {
          return true;
        }
        if (updated instanceof Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> no) {
          logger().warn("webauthn/suspend-refused: the suspension of the key {} was refused "
              + "(attempt {}): {}", key.keyRef(), attempt, no.error().code());
        }
        Optional<WebAuthnCredentialRecord> reread =
            credentials.find(tenant, configuration.rpId(), key.credentialId());
        if (reread == null || reread.isEmpty()) {
          return true;
        }
        current = reread.get();
      } catch (RuntimeException storeFailure) {
        logger().warn("webauthn/suspend-failed: the key {} could not be suspended (attempt {}): "
            + "{}", key.keyRef(), attempt, storeFailure.getClass().getName());
      }
    }
    return current.status() != KeyStatus.ACTIVE;
  }

  // ---------------------------------------------------------------------------------------
  // shared

  private Optional<CeremonyError> refuseRequest(TenantId requested, CeremonyBinding binding) {
    if (!tenant.equals(requested)) {
      logger().warn("webauthn/foreign-tenant: a ceremony for another tenant was refused");
      return Optional.of(new CeremonyError.AccountRefused());
    }
    if (!originAllowed(binding)) {
      return Optional.of(new CeremonyError.OriginRejected());
    }
    return Optional.empty();
  }

  /**
   * The adapter's origin must be one of the configured origins: scheme, host and port compared
   * exactly (6.1), after the canonicalisation the configured origins went through, so that
   * {@code https://Example.org:443/} names the configured {@code https://example.org}.
   */
  private boolean originAllowed(CeremonyBinding binding) {
    return configuration.allowsOrigin(binding.origin());
  }

  /**
   * SC052 (CWE-346): the binding with the canonical form of the configured origin it names, so
   * the origin enters the binding digest in one spelling. Called after {@link #originAllowed};
   * a binding whose origin names no configured origin is kept as it is and matches no ceremony
   * opened through a configured one.
   */
  private CeremonyBinding canonical(CeremonyBinding binding) {
    return configuration.configuredOrigin(binding.origin())
        .fold(binding::withOrigin, refusal -> binding);
  }

  private Result<EffectiveSecurityKeyRule, CeremonyError> ruleOf(SubjectId subject,
                                                                 String sessionRef) {
    Result<EffectiveSecurityKeyRule, String> rule;
    try {
      rule = rules.ruleOf(tenant, subject);
    } catch (RuntimeException ruleFailure) {
      rule = Result.failure("the rule source failed: " + ruleFailure.getClass().getName());
    }
    if (rule == null) {
      rule = Result.failure("the rule source answered null");
    }
    if (rule instanceof Result.Failure<EffectiveSecurityKeyRule, String> failure) {
      logger().warn("webauthn/rule-undecidable: the security-key rule of an account cannot be "
          + "decided; the ceremony is refused: {}", failure.error());
      publish(new SecurityKeyRequirementUnmet(clock.instant(), subject.value(), null,
          SecurityKeyRequirementUnmet.Reason.POLICY_CONFLICT, sessionRef));
      return Result.failure(new CeremonyError.AccountRefused());
    }
    return Result.success(rule.getOrThrow());
  }

  private Result<CeremonyOptions, CeremonyError> open(
      CeremonySpec spec, CeremonyBinding binding,
      Function<CeremonyRecord, String> optionsJson) {
    Result<OpenedCeremony, CeremonyError> opened =
        ceremonyStore.open(tenant, canonical(binding), spec);
    if (opened instanceof Result.Failure<OpenedCeremony, CeremonyError> failure) {
      return Result.failure(failure.error());
    }
    OpenedCeremony ceremony = opened.getOrThrow();
    return Result.success(new CeremonyOptions(ceremony.id(), optionsJson.apply(ceremony.record()),
        ceremony.record().expiresAt()));
  }

  /**
   * Consumes the ceremony as the first of {@code kinds} it was opened for. A presentation as
   * another kind does not consume it ({@link WebAuthnCeremonyStore#consume}), so trying the
   * kinds in turn uses the ceremony at most once.
   */
  private Result<CeremonyRecord, CeremonyError> consume(CeremonyId id, CeremonyBinding binding,
                                                        CeremonyKind... kinds) {
    Result<CeremonyRecord, CeremonyError> last =
        Result.failure(new CeremonyError.ChallengeUnknownOrUsed());
    CeremonyBinding bound = canonical(binding);
    for (CeremonyKind kind : kinds) {
      last = ceremonyStore.consume(tenant, id, bound, kind);
      if (!(last instanceof Result.Failure<CeremonyRecord, CeremonyError> failure)
          || !(failure.error() instanceof CeremonyError.ChallengeUnknownOrUsed)) {
        return last;
      }
    }
    return last;
  }

  /**
   * The spike's view of a consumed ceremony record, with the canonical origin of its binding as
   * the only origin a response may be signed on (SC052).
   */
  private PendingCeremony pending(CeremonyRecord record, CeremonyBinding binding) {
    CeremonyBinding bound = canonical(binding);
    return new PendingCeremony(record.kind().isRegistration() ? CeremonyKind.REGISTRATION : record.kind(),
        record.challenge(), bound.digest(), bound.origin(), record.expiresAt(), record.userHandle(),
        record.acceptedKeys().orElse(null), record.userVerification(), record.credentialIds());
  }

  private static ProofUse useOf(CeremonyKind kind) {
    return switch (kind) {
      case PASSWORDLESS -> ProofUse.PASSWORDLESS;
      case STEP_UP -> ProofUse.STEP_UP;
      default -> ProofUse.SECOND_FACTOR;
    };
  }

  private static CeremonyError refusalOf(SignInPathDecision decision) {
    return switch (decision) {
      case SignInPathDecision.LockedOut lockedOut ->
          new CeremonyError.Throttled(atLeastOneSecond(lockedOut.remaining()));
      default -> new CeremonyError.AccountRefused();
    };
  }

  private static Duration atLeastOneSecond(Duration duration) {
    return duration.compareTo(MIN_RETRY_AFTER) < 0 ? MIN_RETRY_AFTER : duration;
  }

  private void giveBack(LoginAttemptContext attempt) {
    try {
      paths.abandonAttempt(SignInPath.SECURITY_KEY, attempt);
    } catch (RuntimeException counterFailure) {
      logger().warn("webauthn/counter-failed: the attempt could not be given back: {}",
          counterFailure.getClass().getName());
    }
  }

  private <T> Result<T, CeremonyError> failed(CeremonyError error, String subjectId, String keyRef,
                                              ProofUse use, String clientAddress,
                                              String sessionRef) {
    logger().debug("webauthn: {} refused with {}", use, error.code());
    publish(new SecurityKeySignInFailed(clock.instant(), subjectId, keyRef, use, error.code(),
        clientAddress, sessionRef));
    return Result.failure(error);
  }

  private <T> Result<T, CeremonyError> unavailable(String step, RuntimeException failure) {
    return Result.failure(unavailableError(step, failure));
  }

  private CeremonyError unavailableError(String step, RuntimeException failure) {
    logger().warn("webauthn/unavailable: {} failed, the ceremony is refused: {}", step,
        failure.getClass().getName());
    return new CeremonyError.Unavailable();
  }

  // ---------------------------------------------------------------------------------------
  // volume throttle (Architecture 6.6)

  /**
   * Runs a ceremony start behind the volume throttle: admitted as {@code type} before anything
   * is read or stored, and reported back exactly once - completed when it produced an outcome,
   * given back when the throttle asked for a check this service cannot perform.
   */
  private Result<CeremonyOptions, CeremonyError> throttledStart(
      AbuseAttemptType type, CeremonyBinding binding, SubjectId subject,
      Supplier<Result<CeremonyOptions, CeremonyError>> start) {
    AbuseAttemptContext attempt = abuseAttempt(type, subject, binding);
    Optional<CeremonyError> throttled = admitAbuse(attempt);
    if (throttled.isPresent()) {
      logger().debug("webauthn: a ceremony start was throttled");
      return Result.failure(throttled.get());
    }
    AttemptOutcome outcome = AttemptOutcome.FAILURE;
    try {
      Result<CeremonyOptions, CeremonyError> started = start.get();
      if (started.isSuccess()) {
        outcome = AttemptOutcome.SUCCESS;
      }
      return started;
    } finally {
      completeAbuse(attempt, outcome);
    }
  }

  /**
   * The attempt type of an unauthenticated passwordless start (WA-CAP, decision WA-CAP-D2):
   * {@link AbuseAttemptType#WEBAUTHN_PASSWORDLESS_START} when the throttle names a limit for it
   * per client address and globally, so that anonymous starts are counted apart from the starts
   * of a known account; otherwise {@link AbuseAttemptType#WEBAUTHN_CEREMONY_START}, as until
   * 00.87.00, so that a throttle configured before the new type existed does not limit the
   * passwordless start less than before. A throttle that fails to answer is treated as naming
   * no limit.
   */
  AbuseAttemptType passwordlessStartType() {
    try {
      Optional<Duration> perAddress = abuse.limitWindow(
          AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.CLIENT_ADDRESS);
      Optional<Duration> global = abuse.limitWindow(
          AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START, AbuseDimension.GLOBAL);
      if (perAddress != null && perAddress.isPresent() && global != null && global.isPresent()) {
        return AbuseAttemptType.WEBAUTHN_PASSWORDLESS_START;
      }
    } catch (RuntimeException throttleFailure) {
      logger().warn("webauthn/throttle-failed: the limits of the passwordless start could not be "
          + "read; it is counted with the other starts: {}", throttleFailure.getClass().getName());
    }
    return AbuseAttemptType.WEBAUTHN_CEREMONY_START;
  }

  private AbuseAttemptContext abuseAttempt(AbuseAttemptType type, SubjectId subject,
                                           CeremonyBinding binding) {
    return new AbuseAttemptContext(type, Optional.ofNullable(subject).map(SubjectId::value),
        binding.clientAddress().filter(address -> !address.isBlank()), tenant, clock.instant());
  }

  /**
   * Admits an attempt. A block refuses it with the time until the block ends (since 00.87.00,
   * SL026: {@link AbuseDecision.Block#retryAfter()}; before 00.87.00 its block length); a demanded
   * additional check -
   * which no ceremony can perform - gives it back and refuses it; a delay lets it pass, as the
   * other admitted flows of the core do. A throttle that fails refuses (fail closed).
   *
   * <p>A refusal at the step-up threshold counts nothing, so the counter stays at the threshold
   * until its events leave the window: the refusal lasts as long as that, and a block threshold
   * above it is not reached by refused attempts. Its time to wait is therefore the window of the
   * limit, as the throttle names it, and {@link #STEP_UP_RETRY_AFTER_FALLBACK} when it names none
   * (RF11) - not the minimum of one second, which would ask the client to come back while the
   * refusal still holds.</p>
   *
   * @return the refusal, or empty when the attempt is admitted and must be reported back
   */
  private Optional<CeremonyError> admitAbuse(AbuseAttemptContext attempt) {
    AbuseDecision decision;
    try {
      decision = abuse.admit(attempt);
    } catch (RuntimeException throttleFailure) {
      return Optional.of(unavailableError("volume admission", throttleFailure));
    }
    return switch (decision) {
      case AbuseDecision.Block block ->
          Optional.of(new CeremonyError.Throttled(atLeastOneSecond(block.retryAfter())));
      case AbuseDecision.RequireAdditionalCheck check -> {
        giveBackAbuse(attempt);
        yield Optional.of(new CeremonyError.Throttled(
            stepUpRetryAfter(attempt.attemptType(), check.dimension())));
      }
      case null -> Optional.of(new CeremonyError.Unavailable());
      default -> Optional.empty();
    };
  }

  /**
   * The time to wait after a refusal at the step-up threshold: the window of the limit, or the
   * fallback when the throttle names none or fails to name one (RF11).
   */
  private Duration stepUpRetryAfter(AbuseAttemptType type, AbuseDimension dimension) {
    Optional<Duration> window;
    try {
      window = abuse.limitWindow(type, dimension);
    } catch (RuntimeException throttleFailure) {
      logger().warn("webauthn/throttle-failed: the window of a limit could not be read: {}",
          throttleFailure.getClass().getName());
      window = Optional.empty();
    }
    Duration wait = window == null ? STEP_UP_RETRY_AFTER_FALLBACK
        : window.filter(length -> !length.isNegative() && !length.isZero())
            .orElse(STEP_UP_RETRY_AFTER_FALLBACK);
    return atLeastOneSecond(wait);
  }

  private void completeAbuse(AbuseAttemptContext attempt, AttemptOutcome outcome) {
    try {
      abuse.complete(attempt, outcome);
    } catch (RuntimeException throttleFailure) {
      logger().warn("webauthn/throttle-failed: an attempt could not be reported: {}",
          throttleFailure.getClass().getName());
    }
  }

  private void giveBackAbuse(AbuseAttemptContext attempt) {
    try {
      abuse.abandon(attempt);
    } catch (RuntimeException throttleFailure) {
      logger().warn("webauthn/throttle-failed: an attempt could not be given back: {}",
          throttleFailure.getClass().getName());
    }
  }

  /**
   * The outcome of an admitted attempt, set where the flow reaches a verdict and reported once
   * when it ends: completed with the outcome, or given back when no verdict was reached (an
   * outage, a refusal of another counter, an unexpected exception).
   */
  private static final class AbuseReport {

    private AttemptOutcome outcome;

    void reportTo(DefaultWebAuthnCeremonyService service, AbuseAttemptContext attempt) {
      if (outcome == null) {
        service.giveBackAbuse(attempt);
      } else {
        service.completeAbuse(attempt, outcome);
      }
    }
  }

  private void publish(AuditEvent event) {
    try {
      // SC022: every record of this service belongs to its one tenant (S4b-D5); the scope tells
      // consumers such as a shared bus bridge
      AuditTenant.run(tenant, () -> audit.get().publish(event));
    } catch (RuntimeException auditFailure) {
      logger().warn("webauthn/audit-failed: {} could not be audited: {}",
          event.getClass().getSimpleName(), auditFailure.getClass().getName());
    }
  }

  /** Architecture 6.9: the reference of the session, without the scope within it. */
  private static String sessionRefOf(CeremonyBinding binding) {
    return binding.sessionRef();
  }

  /**
   * The audit sink of the default volume throttle: resolved on every call, as the service
   * resolves its own sink, so that a sink registered after the service was built is used.
   */
  private record DeferredAudit(Supplier<JCustosAuditService> sink)
      implements JCustosAuditService {

    @Override
    public void publish(AuditEvent event) {
      sink.get().publish(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return sink.get().query(query);
    }
  }

  private static String aaguidText(Optional<UUID> aaguid) {
    return aaguid.map(UUID::toString).orElse(null);
  }

  /**
   * Builds a {@link DefaultWebAuthnCeremonyService}. Not thread-safe; build once at start-up.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  public static final class Builder {

    private final WebAuthnConfiguration configuration;
    private final WebAuthnCredentialStore credentials;
    private final SecurityKeyAccountStateStore accounts;
    private final SecurityKeyRules rules;
    private TenantId tenant = TenantId.DEFAULT;
    private WebAuthnCeremonyStore ceremonyStore;
    private SignInPathPolicies paths;
    private FreshProofCheck freshProof = FreshProofCheck.refuseAll();
    private Duration freshProofMaxAge = DEFAULT_FRESH_PROOF_MAX_AGE;
    private OtherSecondFactors otherSecondFactors = OtherSecondFactors.none();
    private SecurityKeyPolicyEvaluator enrolmentStatus;
    private EnrolmentLinkStore enrolmentLinks;
    private Supplier<JCustosAuditService> audit = JCustosServiceResolver::securityAuditService;
    private AbuseDetectionService abuse;
    private Clock clock = Clock.systemUTC();
    private SecureRandom random = new SecureRandom();

    private Builder(WebAuthnConfiguration configuration, WebAuthnCredentialStore credentials,
                    SecurityKeyAccountStateStore accounts, SecurityKeyRules rules) {
      this.configuration = Objects.requireNonNull(configuration, "configuration must not be null");
      this.credentials = Objects.requireNonNull(credentials, "credentials must not be null");
      this.accounts = Objects.requireNonNull(accounts, "accounts must not be null");
      this.rules = Objects.requireNonNull(rules, "rules must not be null");
    }

    /**
     * @param tenant the tenant this instance serves; default {@link TenantId#DEFAULT}
     * @return this builder
     */
    public Builder tenant(TenantId tenant) {
      this.tenant = Objects.requireNonNull(tenant, "tenant must not be null");
      return this;
    }

    /**
     * @param store the challenge store - in a cluster one over a shared
     *              {@code SingleUseTokenStore}; default an in-memory store with the two
     *              capacity budgets and the lifetime of the configuration. A store of the
     *              application keeps the budgets apart when it is built with two stores
     *              ({@code WebAuthnCeremonyStore(accountStore, passwordlessStore, ...)}) or
     *              on a storage that bounds each purpose on its own
     * @return this builder
     */
    public Builder ceremonyStore(WebAuthnCeremonyStore store) {
      this.ceremonyStore = Objects.requireNonNull(store, "store must not be null");
      return this;
    }

    /**
     * The sign-in path policies. <strong>Configure them</strong> with the account gate of the
     * application: the default asks no account gate, so an administratively locked or
     * disabled account still signs in with its key unless the application refuses it
     * elsewhere (for example in the {@code SubjectLookup} of the Vaadin passkey button).
     *
     * <pre>{@code
     * .signInPaths(SignInPathPolicies.builder(JCustosServiceResolver.loginAttemptPolicy())
     *     .signInGate(new CredentialStatusSignInGate(credentialStore))
     *     .build())
     * }</pre>
     *
     * @param paths the sign-in path policies; default
     *              {@code SignInPathPolicies.of(JCustosServiceResolver.loginAttemptPolicy())},
     *              which throttles the security-key path in memory and asks no account gate
     *              ({@link SignInPathPolicies#hasAccountAwareSignInGate()} is {@code false})
     * @return this builder
     */
    public Builder signInPaths(SignInPathPolicies paths) {
      this.paths = Objects.requireNonNull(paths, "paths must not be null");
      return this;
    }

    /**
     * @param check  the fresh-proof check of a registration from a session; default
     *               {@link FreshProofCheck#refuseAll()}
     * @param maxAge the maximum age of the proof; positive; default
     *               {@link #DEFAULT_FRESH_PROOF_MAX_AGE}
     * @return this builder
     */
    public Builder freshProof(FreshProofCheck check, Duration maxAge) {
      this.freshProof = Objects.requireNonNull(check, "check must not be null");
      Objects.requireNonNull(maxAge, "maxAge must not be null");
      if (maxAge.isZero() || maxAge.isNegative()) {
        throw new IllegalArgumentException("maxAge must be positive");
      }
      this.freshProofMaxAge = maxAge;
      return this;
    }

    /**
     * The second factors of an account besides its security keys (SC049) - usually
     * {@code OtherSecondFactors.totp(totpStore)}, with
     * {@code .or(OtherSecondFactors.recoveryCodes(recoveryCodeService))} where recovery codes are
     * issued. An account that holds one of them, or an active key of this RP ID (which the
     * service reads itself), registers a further key from a session only with a fresh proof of
     * {@link #HELD_FACTOR_PROOF_METHODS}; the password or a federated sign-in alone would let a
     * hijacked session plant a persistent factor of its own (CWE-308). A failing source counts
     * as holding a factor (fail closed).
     *
     * @param source the other second factors; default {@link OtherSecondFactors#none()} - only
     *               the keys count, so an account that holds TOTP alone still registers its
     *               first key with the password until the source is configured
     * @return this builder
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public Builder otherSecondFactors(OtherSecondFactors source) {
      this.otherSecondFactors = Objects.requireNonNull(source, "source must not be null");
      return this;
    }

    /**
     * The evaluator that rates an account against its rule before a registration from a session
     * (SC004): after the enrolment period of a required rule only a fresh proof of a second
     * factor opens it ({@link CeremonyError.EnrolmentPeriodEnded} otherwise).
     *
     * @param evaluator the evaluator; default the evaluator of the rules of
     *                  {@link SecurityKeyRules#of(SecurityKeyPolicyEvaluator, RoleAssignmentStore,
     *                  Supplier)}, and for rules of the application the status of
     *                  {@link SecurityKeyPolicyEvaluator#statusOf} over an empty policy (it
     *                  depends on the rule only)
     * @return this builder
     * @since 00.87.00
     */
    public Builder enrolmentStatus(SecurityKeyPolicyEvaluator evaluator) {
      this.enrolmentStatus = Objects.requireNonNull(evaluator, "evaluator must not be null");
      return this;
    }

    /**
     * @param store the enrolment-link store that confirms the link of an
     *              {@link CeremonyKind#ENROLMENT}; without one an enrolment is refused
     * @return this builder
     */
    public Builder enrolmentLinks(EnrolmentLinkStore store) {
      this.enrolmentLinks = Objects.requireNonNull(store, "store must not be null");
      return this;
    }

    /**
     * @param auditService the audit sink; default the registered
     *                     {@link JCustosServiceResolver#securityAuditService()}
     * @return this builder
     */
    public Builder audit(JCustosAuditService auditService) {
      Objects.requireNonNull(auditService, "auditService must not be null");
      this.audit = () -> auditService;
      return this;
    }

    /**
     * The volume throttle of the ceremony starts ({@link AbuseAttemptType#WEBAUTHN_CEREMONY_START}
     * per client address and globally; the passwordless start as
     * {@link AbuseAttemptType#WEBAUTHN_PASSWORDLESS_START} when the throttle names limits for
     * it per client address and globally), of the passwordless finishes
     * ({@link AbuseAttemptType#WEBAUTHN_ASSERTION} per client address), the failure counter of
     * the assertions of an account ({@link AbuseAttemptType#WEBAUTHN_ASSERTION} per user name)
     * and the registration volume ({@link AbuseAttemptType#WEBAUTHN_REGISTRATION} per user name
     * and client address). In a cluster, or to
     * share the counters with the other flows of the application, pass the application's
     * service.
     *
     * @param abuseDetection the throttle; default an {@link InMemoryAbuseDetectionService} of
     *                       this instance with {@link AbuseLimitsPolicy#defaults()}
     * @return this builder
     */
    public Builder abuseDetection(AbuseDetectionService abuseDetection) {
      this.abuse = Objects.requireNonNull(abuseDetection, "abuseDetection must not be null");
      return this;
    }

    /**
     * @param clock the time source; default UTC system clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock must not be null");
      return this;
    }

    /**
     * @param random the source of challenges, ids and user handles
     * @return this builder
     */
    public Builder random(SecureRandom random) {
      this.random = Objects.requireNonNull(random, "random must not be null");
      return this;
    }

    /** @return the service */
    public DefaultWebAuthnCeremonyService build() {
      return new DefaultWebAuthnCeremonyService(this);
    }
  }
}
