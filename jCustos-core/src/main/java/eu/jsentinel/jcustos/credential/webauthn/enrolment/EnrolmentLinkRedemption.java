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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.EmergencyAccessRedeemed;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.PublicFailureType;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptContext;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDecision;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * Redeems the one-time enrolment links of the administrative reset and of the emergency access
 * (00.86.00, S6; Architecture-WebAuthn 5.8 step 4, open point 10). A redeemed link admits the
 * registration of new keys for its account until the link's own expiry - nothing else.
 *
 * <p><strong>Order of a redemption</strong> ({@link #redeem}):</p>
 * <ol>
 *   <li>The link is checked without consuming it: unknown, malformed, expired, used, displaced
 *       and other RP IDs are refused here and audited as {@link EnrolmentLinkRejected} with the
 *       precise reason; the client receives {@link EnrolmentRedemptionError.Rejected}.</li>
 *   <li>The attempt is admitted on {@link SignInPath#ENROLMENT_LINK} of the
 *       {@link SignInPathPolicies}: its own counter, keyed on the account's user name and the
 *       client address, and the sign-in gate, so that a locked, disabled or compromised account
 *       redeems no link (Architecture 5.9).</li>
 *   <li>When the account has a usable password - a password exists
 *       ({@link EnrolmentPasswordCheck#hasPassword}) and its password sign-in is not switched
 *       off ({@link SecurityKeyAccountState#passwordSignInDisabled()}) - the password is
 *       required and checked under the path's credential-check gate; a wrong one counts as a
 *       failure of the path and keeps the link open. A passwordless account redeems the link
 *       alone (open point 10).</li>
 *   <li>The link is consumed, atomically: of two concurrent redemptions exactly one succeeds,
 *       and a second presentation is refused as {@code ALREADY_USED} (replay signal).</li>
 *   <li>The success is confirmed on the path; then {@link EnrolmentLinkRedeemed} is audited and
 *       the change listener told with {@link CredentialChangeListener.Cause#SECURITY_KEYS_RESET},
 *       so that a {@code RevokingCredentialChangeListener} revokes every session and token of
 *       the account (open point 10: the redemption revokes sessions and tokens).</li>
 * </ol>
 *
 * <p><strong>Volume.</strong> The page behind the link is reachable without a session, and no
 * counter of the path applies before the link is known, so every presented token is checked and
 * every invalid one audited. Guessing a token is not feasible (256-bit verifier, compared in
 * constant time), but the audit trail can be flooded. {@link #withAbuseDetection} adds a
 * throttle keyed on the client address before the link is checked, for {@link #inspect} and
 * {@link #redeem} alike: a blocked attempt touches neither the store nor the audit trail.</p>
 *
 * <p><strong>Emergency links</strong> (purpose {@link EnrolmentLinkPurpose#EMERGENCY}, issued by
 * the host command of {@code jCustos-admin-cli}, S12): after the link is consumed the open
 * recovery codes of the account are retired ({@link #withRecoveryCodes}), every key of the
 * account is revoked through the {@link EmergencyKeyRevocation} of
 * {@link #withEmergencyRevocation}, the change listener ends the account's sessions and tokens,
 * the step-up assurances of all the account's sessions are removed ({@link #withStepUp}) - the
 * same result as the administrative reset of RF01 (SC040, since 00.87.00) - and
 * {@link EmergencyAccessRedeemed} is audited (level Alarm) beside
 * {@link EnrolmentLinkRedeemed}. Every refusal of an emergency link - an invalid, expired, used
 * or replaced link, a wrong or missing password, a throttled or refused account, an unavailable
 * store - is audited as {@link EmergencyAccessRejected} (level Alarm) as well, beside the
 * {@link EnrolmentLinkRejected} the refusal may carry. An emergency link is refused with
 * {@link EnrolmentRedemptionError.Unavailable} before it is consumed (fail closed) unless a
 * revocation ({@link #withEmergencyRevocation}), a change listener
 * ({@link #withChangeListener}), the step-up service ({@link #withStepUp}) and a decision on
 * recovery codes ({@link #withRecoveryCodes} or {@link #withoutRecoveryCodes}) are configured
 * ({@link #redeemsEmergencyLinks()}), so that a redemption never leaves old keys, codes,
 * sessions or key proofs in place. When retiring the codes, the revocation, the listener or
 * removing the assurances fails after the link was consumed, the redemption fails closed too
 * and admits no registration; the operator issues a new link.</p>
 *
 * <p>The precise reason of a refusal is only in the audit trail and the log; the client sees
 * {@link EnrolmentRedemptionError.Rejected}, {@link EnrolmentRedemptionError.PasswordRequired},
 * {@link EnrolmentRedemptionError.Throttled} or {@link EnrolmentRedemptionError.Unavailable}. No
 * plain token, password or verifier is logged or audited; the selector is.</p>
 *
 * <p><strong>Tenant of the audit</strong> (SC011, since 00.87.00). Every record goes to the
 * audit service of the tenant the link is presented in - the one {@link #withTenantAudit}
 * resolves for it, or the one service of {@link #withAudit} or the registered one - and the
 * emergency records carry that tenant in their field {@code tenant}. An application that binds
 * its audit path per tenant uses {@link #withTenantAudit}.</p>
 *
 * <p>Immutable and thread-safe as far as the stores are; the {@code with…} methods return a
 * configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class EnrolmentLinkRedemption implements HasLogger {

  /** Reason of the {@code LoginFailed} event of a wrong password presented with a link. */
  public static final String PASSWORD_REJECTED_REASON =
      SignInPath.ENROLMENT_LINK.code() + ": password rejected";

  /** Reason of the {@code LoginFailed} event of a link consumed by a concurrent redemption. */
  public static final String LINK_REJECTED_REASON =
      SignInPath.ENROLMENT_LINK.code() + ": link rejected";

  /**
   * Log code of a record whose audit service could not be resolved for its tenant (SC011).
   *
   * @since 00.87.00
   */
  public static final String AUDIT_UNRESOLVED = "webauthn/enrolment-audit-unresolved";

  private final EnrolmentLinkStore links;
  private final SignInPathPolicies paths;
  private final SecurityKeyAccountStateStore accountStates;
  private final EnrolmentPasswordCheck passwords;
  private final String rpId;
  private final Clock clock;
  /** The audit service of a tenant, resolved per record (SC011). */
  private final Function<TenantId, JCustosAuditService> audit;
  private final CredentialChangeListener changeListener;
  private final BiFunction<TenantId, SubjectId, String> usernameResolver;
  /** Throttle asked before a presented link is checked; {@code null} when none is configured. */
  private final AbuseDetectionService abuseDetection;
  private final AbuseAttemptType abuseAttemptType;
  /** Revokes the keys of an emergency link's account; {@code null} when none is configured. */
  private final EmergencyKeyRevocation emergencyRevocation;
  /** Whether {@link #withChangeListener} replaced the default listener that does nothing. */
  private final boolean changeListenerConfigured;
  /**
   * Removes the step-up assurances of an emergency link's account (SC040); {@code null} when
   * none is configured.
   */
  private final StepUpService stepUp;
  /**
   * Retires the recovery codes of an emergency link's account (SC040); {@code null} when none is
   * configured or after {@link #withoutRecoveryCodes}.
   */
  private final RecoveryCodeService recoveryCodes;
  /** Whether {@link #withRecoveryCodes} or {@link #withoutRecoveryCodes} was called (SC040). */
  private final boolean recoveryCodesDecided;

  /**
   * A redemption with no change listener, the subject id as user name, the UTC system clock and
   * the registered audit service ({@link JCustosServiceResolver#securityAuditService()}).
   *
   * @param links         the enrolment links; non-null
   * @param paths         the counters of the sign-in paths and the sign-in gate; non-null
   * @param accountStates the account states, for the switched-off password sign-in; non-null
   * @param passwords     the password check of open point 10; non-null
   * @param rpId          the RP ID of this instance; non-blank
   */
  public EnrolmentLinkRedemption(EnrolmentLinkStore links, SignInPathPolicies paths,
                                 SecurityKeyAccountStateStore accountStates,
                                 EnrolmentPasswordCheck passwords, String rpId) {
    this(links, paths, accountStates, passwords, rpId, Clock.systemUTC(),
        tenant -> JCustosServiceResolver.securityAuditService(), CredentialChangeListener.noop(),
        (tenant, subject) -> subject.value(), null, null, null, false, null, null, false);
  }

  private EnrolmentLinkRedemption(EnrolmentLinkStore links, SignInPathPolicies paths,
                                  SecurityKeyAccountStateStore accountStates,
                                  EnrolmentPasswordCheck passwords, String rpId, Clock clock,
                                  Function<TenantId, JCustosAuditService> audit,
                                  CredentialChangeListener changeListener,
                                  BiFunction<TenantId, SubjectId, String> usernameResolver,
                                  AbuseDetectionService abuseDetection,
                                  AbuseAttemptType abuseAttemptType,
                                  EmergencyKeyRevocation emergencyRevocation,
                                  boolean changeListenerConfigured, StepUpService stepUp,
                                  RecoveryCodeService recoveryCodes,
                                  boolean recoveryCodesDecided) {
    this.links = Objects.requireNonNull(links, "links must not be null");
    this.paths = Objects.requireNonNull(paths, "paths must not be null");
    this.accountStates = Objects.requireNonNull(accountStates, "accountStates must not be null");
    this.passwords = Objects.requireNonNull(passwords, "passwords must not be null");
    Objects.requireNonNull(rpId, "rpId must not be null");
    if (rpId.isBlank()) {
      throw new IllegalArgumentException("rpId must not be blank");
    }
    this.rpId = rpId;
    this.clock = Objects.requireNonNull(clock, "clock must not be null");
    this.audit = Objects.requireNonNull(audit, "audit must not be null");
    this.changeListener = Objects.requireNonNull(changeListener,
        "changeListener must not be null");
    this.usernameResolver = Objects.requireNonNull(usernameResolver,
        "usernameResolver must not be null");
    this.abuseDetection = abuseDetection;
    this.abuseAttemptType = abuseAttemptType;
    this.emergencyRevocation = emergencyRevocation;
    this.changeListenerConfigured = changeListenerConfigured;
    this.stepUp = stepUp;
    this.recoveryCodes = recoveryCodes;
    this.recoveryCodesDecided = recoveryCodesDecided;
  }

  /**
   * @param newClock the time source; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withClock(Clock newClock) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, newClock,
        audit, changeListener, usernameResolver, abuseDetection, abuseAttemptType,
        emergencyRevocation, changeListenerConfigured, stepUp, recoveryCodes,
        recoveryCodesDecided);
  }

  /**
   * One audit service for every tenant. Enough for an application with a single tenant; an
   * application that binds its audit path per tenant uses {@link #withTenantAudit} instead
   * (SC011).
   *
   * @param auditService receives the audit records of every tenant; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService must not be null");
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        tenant -> auditService, changeListener, usernameResolver, abuseDetection,
        abuseAttemptType, emergencyRevocation, changeListenerConfigured, stepUp, recoveryCodes,
        recoveryCodesDecided);
  }

  /**
   * The audit service per tenant (SC011): every record goes to the service {@code perTenant}
   * returns for the tenant the link is presented in ({@link #inspect}, {@link #redeem}) - for a
   * multi-tenant application the tenant's own audit service, audit-to-bus bridge or audit
   * chain. The function is asked once per record. When it throws or answers {@code null}, the
   * record is not audited and that is logged at {@code WARN}
   * ({@code webauthn/enrolment-audit-unresolved}, with the record type only); the outcome of
   * the redemption does not change.
   *
   * @param perTenant the audit service of a tenant; non-null
   * @return the configured copy
   * @since 00.87.00
   */
  public EnrolmentLinkRedemption withTenantAudit(
      Function<TenantId, JCustosAuditService> perTenant) {
    Objects.requireNonNull(perTenant, "perTenant must not be null");
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        perTenant, changeListener, usernameResolver, abuseDetection, abuseAttemptType,
        emergencyRevocation, changeListenerConfigured, stepUp, recoveryCodes,
        recoveryCodesDecided);
  }

  /**
   * @param listener informed of every redemption with
   *                 {@link CredentialChangeListener.Cause#SECURITY_KEYS_RESET} - usually a
   *                 {@code RevokingCredentialChangeListener}; required for emergency links
   *                 (see {@link #withEmergencyRevocation}); non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withChangeListener(CredentialChangeListener listener) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, listener, usernameResolver, abuseDetection, abuseAttemptType, emergencyRevocation,
        true, stepUp, recoveryCodes, recoveryCodesDecided);
  }

  /**
   * @param resolver the user name of a subject - for the counters of the path and the change
   *                 listener; the default is {@link SubjectId#value()}; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withUsernameResolver(Function<SubjectId, String> resolver) {
    Objects.requireNonNull(resolver, "resolver must not be null");
    return withUsernameResolver((tenant, subject) -> resolver.apply(subject));
  }

  /**
   * @param resolver the user name of a subject of a tenant - for the counters of the path and
   *                 the change listener (SC002); non-null
   * @return the configured copy
   * @since 00.87.00
   */
  public EnrolmentLinkRedemption withUsernameResolver(
      BiFunction<TenantId, SubjectId, String> resolver) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, changeListener, Objects.requireNonNull(resolver, "resolver must not be null"),
        abuseDetection, abuseAttemptType, emergencyRevocation, changeListenerConfigured, stepUp, recoveryCodes,
        recoveryCodesDecided);
  }

  /**
   * The copy that asks {@code abuseDetection} before a presented link is checked, with the
   * semantics of {@code SingleUseTokenService#withAbuseDetection}: the attempt is admitted as
   * {@code attemptType} with the client address and the tenant, without a user name (the link
   * is not known yet). {@link AbuseDecision.Block} and {@link AbuseDecision.RequireAdditionalCheck}
   * refuse with {@link EnrolmentRedemptionError.Throttled} before the store or the audit trail is
   * touched. Since 00.87.00 (SC183, CWE-799, decision SC183-D1) {@link AbuseDecision.Delay}
   * refuses as well, with {@link EnrolmentRedemptionError.Throttled} carrying the delay as the
   * time to wait, and counts as a failure: the page cannot pause, so a delay that let the attempt
   * pass left only the block threshold in force. Until 00.86.00 a delayed attempt was checked.
   * Every admitted attempt is reported back once - a refused link or a delayed attempt as a
   * failure, a known link as a success.
   *
   * <p>{@link AbuseAttemptType#RESET_CONSUME} fits: the consumption of a one-time link, limited
   * per client address by {@code AbuseLimitsPolicy.defaults()}.</p>
   *
   * @param abuseDetection the throttle; non-null
   * @param attemptType    the attempt type of a presented link; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withAbuseDetection(AbuseDetectionService abuseDetection,
                                                    AbuseAttemptType attemptType) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, changeListener, usernameResolver,
        Objects.requireNonNull(abuseDetection, "abuseDetection must not be null"),
        Objects.requireNonNull(attemptType, "attemptType must not be null"),
        emergencyRevocation, changeListenerConfigured, stepUp, recoveryCodes,
        recoveryCodesDecided);
  }

  /**
   * The copy that redeems emergency links (S12): after such a link is consumed, every key of
   * its account is revoked through {@code revocation}, the change listener is told with
   * {@link CredentialChangeListener.Cause#SECURITY_KEYS_RESET} and
   * {@link EmergencyAccessRedeemed} is audited. Emergency links are redeemed only when a change
   * listener is configured as well ({@link #withChangeListener}, usually a
   * {@code RevokingCredentialChangeListener}), because the redemption has to end the account's
   * sessions and tokens (Architecture-WebAuthn 8.2). Since 00.87.00 (SC040) the redemption also
   * needs the step-up service ({@link #withStepUp}) and a decision on recovery codes
   * ({@link #withRecoveryCodes} or {@link #withoutRecoveryCodes}), so that it ends with the
   * same result as the administrative reset (RF01): no key, no open recovery code, no step-up
   * assurance of the account. Without any of these an emergency link is refused as unavailable.
   * Links of an administrative reset are not affected.
   *
   * @param revocation the revocation, usually {@link EmergencyKeyRevocation#over}; non-null
   * @return the configured copy
   * @since 00.86.00
   */
  public EnrolmentLinkRedemption withEmergencyRevocation(EmergencyKeyRevocation revocation) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, changeListener, usernameResolver, abuseDetection, abuseAttemptType,
        Objects.requireNonNull(revocation, "revocation must not be null"),
        changeListenerConfigured, stepUp, recoveryCodes,
        recoveryCodesDecided);
  }

  /**
   * The step-up service whose assurances an emergency redemption removes (SC040,
   * {@link StepUpService#removeAllFor}), as the last step after the keys are revoked and the
   * change listener was told: no proof that a revoked key gave - in any session of the account,
   * also one that survives the raised security version - still meets a step-up requirement or
   * counts as the fresh proof of a registration. Required for emergency links.
   *
   * @param stepUpService the step-up service of the application; non-null
   * @return the configured copy
   * @since 00.87.00
   */
  public EnrolmentLinkRedemption withStepUp(StepUpService stepUpService) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, changeListener, usernameResolver, abuseDetection, abuseAttemptType,
        emergencyRevocation, changeListenerConfigured,
        Objects.requireNonNull(stepUpService, "stepUpService must not be null"), recoveryCodes,
        recoveryCodesDecided);
  }

  /**
   * The recovery codes an emergency redemption retires (SC040, Architecture-WebAuthn 5.8 step 2),
   * before the keys are revoked: a failure in between never leaves an account without keys but
   * with open codes. Either this or {@link #withoutRecoveryCodes} is required for emergency
   * links; there is deliberately no default, as for {@code DefaultSecurityKeyAdministration}.
   *
   * @param codes the recovery-code service of the application; non-null
   * @return the configured copy
   * @since 00.87.00
   */
  public EnrolmentLinkRedemption withRecoveryCodes(RecoveryCodeService codes) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, changeListener, usernameResolver, abuseDetection, abuseAttemptType,
        emergencyRevocation, changeListenerConfigured, stepUp,
        Objects.requireNonNull(codes, "codes must not be null"), true);
  }

  /**
   * States that the application issues no recovery codes, so an emergency redemption has none
   * to retire (SC040) - the explicit counterpart of {@link #withRecoveryCodes}.
   *
   * @return the configured copy
   * @since 00.87.00
   */
  public EnrolmentLinkRedemption withoutRecoveryCodes() {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, changeListener, usernameResolver, abuseDetection, abuseAttemptType,
        emergencyRevocation, changeListenerConfigured, stepUp, null, true);
  }

  /**
   * @return whether emergency links are redeemed: {@link #withEmergencyRevocation},
   *     {@link #withChangeListener}, {@link #withStepUp} and either {@link #withRecoveryCodes} or
   *     {@link #withoutRecoveryCodes} are configured (the last two since 00.87.00, SC040). An
   *     application that redeems emergency links checks this at start-up, so that a missing
   *     piece does not surface first during an incident.
   * @since 00.86.00
   */
  public boolean redeemsEmergencyLinks() {
    return emergencyRevocation != null && changeListenerConfigured && stepUp != null
        && recoveryCodesDecided;
  }

  /** @return the RP ID the links are redeemed for */
  public String rpId() {
    return rpId;
  }

  // ---------------------------------------------------------------------------------------
  // inspect

  /**
   * Checks a presented link without consuming it, without a client address for the throttle of
   * {@link #withAbuseDetection}; see {@link #inspect(TenantId, SecretValue, String, String)}.
   *
   * @param tenant    the tenant the link is presented in; non-null
   * @param presented the link token as presented; not destroyed here; non-null
   * @param sessionId the session of the page, for the audit trail; may be {@code null}
   * @return the preview; or {@link EnrolmentRedemptionError.Rejected},
   *     {@link EnrolmentRedemptionError.Throttled} or {@link EnrolmentRedemptionError.Unavailable}
   */
  public Result<EnrolmentLinkPreview, EnrolmentRedemptionError> inspect(TenantId tenant,
                                                                        SecretValue presented,
                                                                        String sessionId) {
    return inspect(tenant, presented, null, sessionId);
  }

  /**
   * Checks a presented link without consuming it - for the page that asks for the password and
   * then offers the registration. A refused link is audited as {@link EnrolmentLinkRejected}.
   *
   * @param tenant        the tenant the link is presented in; non-null
   * @param presented     the link token as presented; not destroyed here; non-null
   * @param clientAddress the client address the throttle of {@link #withAbuseDetection} is keyed
   *                      on; may be {@code null}
   * @param sessionId     the session of the page, for the audit trail; may be {@code null}
   * @return the preview; or {@link EnrolmentRedemptionError.Rejected},
   *     {@link EnrolmentRedemptionError.Throttled} or {@link EnrolmentRedemptionError.Unavailable}
   */
  public Result<EnrolmentLinkPreview, EnrolmentRedemptionError> inspect(TenantId tenant,
                                                                        SecretValue presented,
                                                                        String clientAddress,
                                                                        String sessionId) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(presented, "presented must not be null");
    Result<EnrolmentLinkRecord, EnrolmentRedemptionError> open =
        throttledValidate(tenant, presented, clientAddress, sessionId);
    if (open instanceof Result.Failure<EnrolmentLinkRecord, EnrolmentRedemptionError> refused) {
      return Result.failure(refused.error());
    }
    EnrolmentLinkRecord record = open.getOrThrow();
    if (emergencyUnsupported(tenant, record, sessionId)) {
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    Result<Boolean, String> required = passwordRequired(tenant, record.subject());
    if (required instanceof Result.Failure<Boolean, String> undecided) {
      logger().warn("webauthn/enrolment-unavailable: the password of the account cannot be "
          + "judged: {}", undecided.error());
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    return Result.success(new EnrolmentLinkPreview(tenant, record.subject(), record.reason(),
        record.expiresAt(), required.getOrThrow()));
  }

  // ---------------------------------------------------------------------------------------
  // redeem

  /**
   * Redeems a presented link; see the type description for the order of the checks.
   *
   * <p>The {@code ENROLMENT_LINK} proof of the redeeming session is only returned
   * ({@link RedeemedEnrolment#proof()}); an emergency redemption removes the assurances of the
   * account before it returns (SC040), so the adapter records that proof <em>after</em> this
   * call - never before it, or the removal would take it away as well.</p>
   *
   * @param tenant        the tenant the link is presented in; non-null
   * @param presented     the link token as presented; not destroyed here; non-null
   * @param password      the account's password, when the holder entered one; not destroyed
   *                      here; non-null
   * @param clientAddress the client address the counter is keyed on; may be {@code null}
   * @param sessionId     the session of the page, for the audit trail; may be {@code null}
   * @return the redeemed enrolment; or {@link EnrolmentRedemptionError.Rejected},
   *     {@link EnrolmentRedemptionError.PasswordRequired},
   *     {@link EnrolmentRedemptionError.Throttled} or
   *     {@link EnrolmentRedemptionError.Unavailable}
   */
  public Result<RedeemedEnrolment, EnrolmentRedemptionError> redeem(
      TenantId tenant, SecretValue presented, Optional<SecretValue> password,
      String clientAddress, String sessionId) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(presented, "presented must not be null");
    Objects.requireNonNull(password, "password must not be null");
    Result<EnrolmentLinkRecord, EnrolmentRedemptionError> open =
        throttledValidate(tenant, presented, clientAddress, sessionId);
    if (open instanceof Result.Failure<EnrolmentLinkRecord, EnrolmentRedemptionError> refused) {
      return Result.failure(refused.error());
    }
    EnrolmentLinkRecord record = open.getOrThrow();
    if (emergencyUnsupported(tenant, record, sessionId)) {
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    SubjectId subject = record.subject();
    String username;
    try {
      username = usernameResolver.apply(tenant, subject);
    } catch (RuntimeException resolverFailure) {
      username = null;
    }
    if (username == null || username.isBlank()) {
      logger().warn("webauthn/enrolment-unavailable: no user name for subject '{}'",
          LogFieldScrubber.scrub(subject.value()));
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    // SC008 (CWE-307, CWE-639): the counter of the path is keyed on the account's tenant
    LoginAttemptContext attempt =
        new LoginAttemptContext(username, clientAddress, sessionId, clock.instant(), tenant);
    SignInPathDecision admission;
    try {
      admission = paths.admit(SignInPath.ENROLMENT_LINK, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("webauthn/enrolment-unavailable: the attempt could not be admitted: {}",
          counterFailure.getClass().getName());
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    Optional<EnrolmentRedemptionError> notAdmitted = judge(tenant, admission, record, sessionId);
    if (notAdmitted.isPresent()) {
      return Result.failure(notAdmitted.get());
    }
    // admitted: from here the reservation is reported exactly once
    Result<Boolean, String> required = passwordRequired(tenant, subject);
    if (required instanceof Result.Failure<Boolean, String> undecided) {
      logger().warn("webauthn/enrolment-unavailable: the password of the account cannot be "
          + "judged: {}", undecided.error());
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    if (required.getOrThrow()) {
      if (password.isEmpty() || password.get().length() == 0) {
        paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
        emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.PASSWORD_INVALID, sessionId);
        return Result.failure(new EnrolmentRedemptionError.PasswordRequired());
      }
      Optional<EnrolmentRedemptionError> wrong =
          checkPassword(tenant, record, password.get(), attempt, sessionId);
      if (wrong.isPresent()) {
        return Result.failure(wrong.get());
      }
    }
    Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> redeemed;
    try {
      redeemed = links.redeem(tenant, rpId, presented);
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/enrolment-unavailable: the link could not be redeemed: {}",
          storeFailure.getClass().getName());
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    if (redeemed instanceof Result.Failure<EnrolmentLinkRecord,
        RedeemRefusal<EnrolmentLinkRecord>> lost) {
      // a concurrent redemption took the link between the check and the claim
      paths.recordFailure(SignInPath.ENROLMENT_LINK, attempt, LINK_REJECTED_REASON);
      reject(tenant, lost.error(), sessionId);
      return Result.failure(new EnrolmentRedemptionError.Rejected());
    }
    EnrolmentLinkRecord consumed = redeemed.getOrThrow();
    SignInPathDecision confirmed;
    try {
      confirmed = paths.confirmSuccess(SignInPath.ENROLMENT_LINK, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("webauthn/enrolment-unavailable: the redemption could not be confirmed: {}",
          counterFailure.getClass().getName());
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      emergencyRejected(tenant, consumed, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    // the link is consumed either way: a redemption refused at this point fails closed
    Optional<EnrolmentRedemptionError> refusedLate = judge(tenant, confirmed, consumed, sessionId);
    if (refusedLate.isPresent()) {
      return Result.failure(refusedLate.get());
    }
    boolean emergency = consumed.reason() == EnrolmentLinkPurpose.EMERGENCY;
    int revokedKeys = 0;
    int retiredCodes = 0;
    int removedAssurances = 0;
    Instant at = clock.instant();
    if (emergency) {
      // SC040, mirrored on RF01: codes before keys - a failure in between never leaves an
      // account without keys but with open codes
      Result<Integer, String> retired = retireEmergencyCodes(tenant, subject);
      if (retired instanceof Result.Failure<Integer, String> notRetired) {
        logger().warn("webauthn/enrolment-unavailable: the recovery codes of emergency link {} "
            + "could not be retired: {}", consumed.lookupKey(), notRetired.error());
        emergencyRejected(tenant, consumed, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
        return Result.failure(new EnrolmentRedemptionError.Unavailable());
      }
      retiredCodes = retired.getOrThrow();
      Result<Integer, String> revoked = revokeEmergencyKeys(tenant, subject);
      if (revoked instanceof Result.Failure<Integer, String> notRevoked) {
        // the link is consumed, the old keys are still there: admit no registration
        logger().warn("webauthn/enrolment-unavailable: the keys of emergency link {} could not "
            + "be revoked: {}", consumed.lookupKey(), notRevoked.error());
        emergencyRejected(tenant, consumed, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
        return Result.failure(new EnrolmentRedemptionError.Unavailable());
      }
      revokedKeys = revoked.getOrThrow();
      // the sessions and tokens of the account end before a registration is admitted
      if (!notifyListener(tenant, username, at)) {
        logger().warn("webauthn/enrolment-unavailable: the sessions of emergency link {} could "
            + "not be revoked", consumed.lookupKey());
        emergencyRejected(tenant, consumed, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
        return Result.failure(new EnrolmentRedemptionError.Unavailable());
      }
      // the assurances last (SC040, as RF01): a key proof completed while a key still existed
      // is removed here as well
      Result<Integer, String> removed = removeEmergencyAssurances(tenant, subject);
      if (removed instanceof Result.Failure<Integer, String> notRemoved) {
        logger().warn("webauthn/enrolment-unavailable: the step-up assurances of emergency link "
            + "{} could not be removed: {}", consumed.lookupKey(), notRemoved.error());
        emergencyRejected(tenant, consumed, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
        return Result.failure(new EnrolmentRedemptionError.Unavailable());
      }
      removedAssurances = removed.getOrThrow();
    }
    publish(tenant, new EnrolmentLinkRedeemed(at, subject.value(), consumed.reason(),
        consumed.lookupKey(), sessionId));
    if (emergency) {
      publish(tenant, new EmergencyAccessRedeemed(at, subject.value(), consumed.lookupKey(),
          revokedKeys, sessionId, tenant.value()));
      logger().warn("emergency/access-redeemed: emergency link {} of subject '{}' redeemed, "
              + "{} key(s) revoked, {} recovery code(s) retired, {} step-up assurance(s) removed",
          consumed.lookupKey(), LogFieldScrubber.scrub(subject.value()), revokedKeys,
          retiredCodes, removedAssurances);
    }
    logger().info("webauthn/enrolment-link-redeemed: link {} of subject '{}' ({})",
        consumed.lookupKey(), LogFieldScrubber.scrub(subject.value()), consumed.reason());
    if (!emergency) {
      notifyListener(tenant, username, at);
    }
    return Result.success(new RedeemedEnrolment(consumed, AuthenticationProof.enrolmentLink(at)));
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** {@link #validate} behind the throttle of {@link #withAbuseDetection}, when configured. */
  private Result<EnrolmentLinkRecord, EnrolmentRedemptionError> throttledValidate(
      TenantId tenant, SecretValue presented, String clientAddress, String sessionId) {
    if (abuseDetection == null) {
      return validate(tenant, presented, sessionId);
    }
    AbuseAttemptContext attempt = new AbuseAttemptContext(abuseAttemptType, Optional.empty(),
        Optional.ofNullable(clientAddress).filter(address -> !address.isBlank()), tenant,
        clock.instant());
    AbuseDecision decision;
    try {
      decision = abuseDetection.admit(attempt);
    } catch (RuntimeException throttleFailure) {
      logger().warn("webauthn/enrolment-unavailable: the throttle could not be asked: {}",
          throttleFailure.getClass().getName());
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    if (decision instanceof AbuseDecision.Block block) {
      logger().debug("webauthn/enrolment-throttled: a presented link was not checked");
      return Result.failure(new EnrolmentRedemptionError.Throttled(block.retryAfter()));
    }
    if (decision instanceof AbuseDecision.RequireAdditionalCheck) {
      // the page cannot run an additional check: fail closed
      reportToThrottle(() -> abuseDetection.abandon(attempt));
      return Result.failure(new EnrolmentRedemptionError.Throttled(Duration.ZERO));
    }
    if (decision instanceof AbuseDecision.Delay delay) {
      // SC183 (decision SC183-D1): the page cannot pause - refused, and counted, so the
      // block stays reachable
      logger().debug("webauthn/enrolment-throttled: a presented link was not checked (delay)");
      reportToThrottle(() -> abuseDetection.complete(attempt, AttemptOutcome.FAILURE));
      return Result.failure(new EnrolmentRedemptionError.Throttled(delay.delay()));
    }
    Result<EnrolmentLinkRecord, EnrolmentRedemptionError> validated;
    try {
      validated = validate(tenant, presented, sessionId);
    } catch (RuntimeException unexpected) {
      reportToThrottle(() -> abuseDetection.complete(attempt, AttemptOutcome.FAILURE));
      throw unexpected;
    }
    // every outcome but a known link is a failure, a store failure included (no free attempts)
    AttemptOutcome outcome = validated.isSuccess() ? AttemptOutcome.SUCCESS
        : AttemptOutcome.FAILURE;
    reportToThrottle(() -> abuseDetection.complete(attempt, outcome));
    return validated;
  }

  private void reportToThrottle(Runnable report) {
    try {
      report.run();
    } catch (RuntimeException throttleFailure) {
      logger().warn("webauthn/enrolment-throttle-report-failed: {}",
          throttleFailure.getClass().getName());
    }
  }

  /** Whether {@code record} is an emergency link this redemption cannot honour (audited). */
  private boolean emergencyUnsupported(TenantId tenant, EnrolmentLinkRecord record,
                                       String sessionId) {
    if (record.reason() != EnrolmentLinkPurpose.EMERGENCY || redeemsEmergencyLinks()) {
      return false;
    }
    logger().warn("webauthn/enrolment-unavailable: emergency link {} is refused because {} is "
        + "not configured", record.lookupKey(), missingEmergencyPiece());
    emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
    return true;
  }

  /** The first piece an emergency redemption lacks, for the log line of the refusal. */
  private String missingEmergencyPiece() {
    if (emergencyRevocation == null) {
      return "no EmergencyKeyRevocation (withEmergencyRevocation)";
    }
    if (!changeListenerConfigured) {
      return "no change listener (withChangeListener)";
    }
    if (stepUp == null) {
      return "no step-up service (withStepUp)";
    }
    return "no decision on recovery codes (withRecoveryCodes or withoutRecoveryCodes)";
  }

  /** Retires the recovery codes of an emergency link's account; a throwing service is a failure. */
  private Result<Integer, String> retireEmergencyCodes(TenantId tenant, SubjectId subject) {
    if (recoveryCodes == null) {
      return Result.success(0);
    }
    try {
      return Result.success(recoveryCodes.retireAll(tenant, subject));
    } catch (RuntimeException storeFailure) {
      return Result.failure(storeFailure.getClass().getName());
    }
  }

  /** Removes the step-up assurances of an emergency link's account; a throwing store is a failure. */
  private Result<Integer, String> removeEmergencyAssurances(TenantId tenant, SubjectId subject) {
    try {
      return Result.success(stepUp.removeAllFor(tenant, subject));
    } catch (RuntimeException storeFailure) {
      return Result.failure(storeFailure.getClass().getName());
    }
  }

  /**
   * Audits the refusal of an emergency link as {@link EmergencyAccessRejected} (level Alarm);
   * does nothing for a link of another purpose.
   */
  private void emergencyRejected(TenantId tenant, EnrolmentLinkRecord record,
                                 EmergencyAccessRejected.Reason reason, String sessionId) {
    if (record.reason() != EnrolmentLinkPurpose.EMERGENCY) {
      return;
    }
    logger().warn("emergency/access-rejected: emergency link {} of subject '{}' refused: {}",
        record.lookupKey(), LogFieldScrubber.scrub(record.subject().value()), reason);
    publish(tenant, new EmergencyAccessRejected(clock.instant(), record.subject().value(), reason,
        sessionId, 1, tenant.value()));
  }

  /** Revokes the keys of an emergency link's account; a throwing revocation is a failure. */
  private Result<Integer, String> revokeEmergencyKeys(TenantId tenant, SubjectId subject) {
    try {
      Result<Integer, String> revoked = emergencyRevocation.revokeAll(tenant, subject, rpId);
      if (revoked == null) {
        return Result.failure("the revocation answered null");
      }
      if (revoked.isSuccess() && revoked.getOrThrow() < 0) {
        return Result.failure("the revocation answered a negative count");
      }
      return revoked;
    } catch (RuntimeException revocationFailure) {
      return Result.failure(revocationFailure.getClass().getName());
    }
  }

  /** The open link, or the audited refusal. */
  private Result<EnrolmentLinkRecord, EnrolmentRedemptionError> validate(TenantId tenant,
                                                                         SecretValue presented,
                                                                         String sessionId) {
    Result<EnrolmentLinkRecord, RedeemRefusal<EnrolmentLinkRecord>> validated;
    try {
      validated = links.validate(tenant, rpId, presented);
    } catch (RuntimeException storeFailure) {
      logger().warn("webauthn/enrolment-unavailable: the link could not be checked: {}",
          storeFailure.getClass().getName());
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    if (validated instanceof Result.Failure<EnrolmentLinkRecord,
        RedeemRefusal<EnrolmentLinkRecord>> refused) {
      reject(tenant, refused.error(), sessionId);
      return Result.failure(new EnrolmentRedemptionError.Rejected());
    }
    return Result.success(validated.getOrThrow());
  }

  /** Whether the account redeems with its password: one exists and its sign-in is not off. */
  private Result<Boolean, String> passwordRequired(TenantId tenant, SubjectId subject) {
    Result<Boolean, String> exists;
    Optional<SecurityKeyAccountState> state;
    try {
      exists = passwords.hasPassword(tenant, subject);
      state = accountStates.find(tenant, subject, rpId);
    } catch (RuntimeException storeFailure) {
      return Result.failure(storeFailure.getClass().getName());
    }
    if (exists == null) {
      return Result.failure("the password check answered null");
    }
    if (exists instanceof Result.Failure<Boolean, String> undecided) {
      return Result.failure(undecided.error());
    }
    boolean switchedOff = state.map(SecurityKeyAccountState::passwordSignInDisabled)
        .orElse(false);
    return Result.success(exists.getOrThrow() && !switchedOff);
  }

  /** The verdict of the path; empty when admitted, the audited refusal otherwise. */
  private Optional<EnrolmentRedemptionError> judge(TenantId tenant,
                                                   SignInPathDecision decision,
                                                   EnrolmentLinkRecord record,
                                                   String sessionId) {
    return switch (decision) {
      case SignInPathDecision.Admitted ignored -> Optional.empty();
      case SignInPathDecision.LockedOut lockedOut -> {
        publish(tenant, new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
            record.lookupKey(), EnrolmentLinkRejected.Reason.THROTTLED, sessionId));
        emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.THROTTLED, sessionId);
        yield Optional.of(new EnrolmentRedemptionError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused ignored -> {
        publish(tenant, new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
            record.lookupKey(), EnrolmentLinkRejected.Reason.ACCOUNT_REFUSED, sessionId));
        emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.ACCOUNT_REFUSED, sessionId);
        yield Optional.of(new EnrolmentRedemptionError.Rejected());
      }
      case SignInPathDecision.AccountUndecidable ignored -> {
        emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
        yield Optional.of(new EnrolmentRedemptionError.Unavailable());
      }
    };
  }

  /** Checks the password of an admitted attempt; reports to the path on every outcome but success. */
  private Optional<EnrolmentRedemptionError> checkPassword(TenantId tenant,
                                                           EnrolmentLinkRecord record,
                                                           SecretValue password,
                                                           LoginAttemptContext attempt,
                                                           String sessionId) {
    CredentialCheckGate.Admission entry;
    try {
      entry = paths.credentialCheckGate(SignInPath.ENROLMENT_LINK).enter();
    } catch (RuntimeException gateFailure) {
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Optional.of(new EnrolmentRedemptionError.Unavailable());
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      publish(tenant, new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
          record.lookupKey(), EnrolmentLinkRejected.Reason.THROTTLED, sessionId));
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.THROTTLED, sessionId);
      return Optional.of(new EnrolmentRedemptionError.Throttled(deferred.retryAfter()));
    }
    CredentialVerificationResult result;
    try (CredentialCheckGate.Admission.Entered permit =
             (CredentialCheckGate.Admission.Entered) entry) {
      result = passwords.verify(tenant, record.subject(), password);
    } catch (RuntimeException checkFailure) {
      logger().warn("webauthn/enrolment-unavailable: the password could not be checked: {}",
          checkFailure.getClass().getName());
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Optional.of(new EnrolmentRedemptionError.Unavailable());
    }
    if (result instanceof CredentialVerificationResult.Verified) {
      return Optional.empty();
    }
    if (result instanceof CredentialVerificationResult.Failed failed
        && failed.publicFailureType() == PublicFailureType.TEMPORARILY_UNAVAILABLE) {
      // a shed verification is no failed attempt
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.UNAVAILABLE, sessionId);
      return Optional.of(new EnrolmentRedemptionError.Unavailable());
    }
    paths.recordFailure(SignInPath.ENROLMENT_LINK, attempt, PASSWORD_REJECTED_REASON);
    publish(tenant, new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
        record.lookupKey(), EnrolmentLinkRejected.Reason.PASSWORD_MISMATCH, sessionId));
    emergencyRejected(tenant, record, EmergencyAccessRejected.Reason.PASSWORD_INVALID, sessionId);
    return Optional.of(new EnrolmentRedemptionError.Rejected());
  }

  private void reject(TenantId tenant, RedeemRefusal<EnrolmentLinkRecord> refusal,
                      String sessionId) {
    EnrolmentLinkRejected.Reason reason = switch (refusal) {
      case RedeemRefusal.Malformed<EnrolmentLinkRecord> ignored ->
          EnrolmentLinkRejected.Reason.MALFORMED;
      case RedeemRefusal.Unknown<EnrolmentLinkRecord> ignored ->
          EnrolmentLinkRejected.Reason.UNKNOWN;
      case RedeemRefusal.Mismatch<EnrolmentLinkRecord> ignored ->
          EnrolmentLinkRejected.Reason.UNKNOWN;
      case RedeemRefusal.CheckFailed<EnrolmentLinkRecord> ignored ->
          EnrolmentLinkRejected.Reason.UNKNOWN;
      case RedeemRefusal.AlreadyUsed<EnrolmentLinkRecord> ignored ->
          EnrolmentLinkRejected.Reason.ALREADY_USED;
      case RedeemRefusal.Expired<EnrolmentLinkRecord> ignored ->
          EnrolmentLinkRejected.Reason.EXPIRED;
      case RedeemRefusal.Retired<EnrolmentLinkRecord> ignored ->
          EnrolmentLinkRejected.Reason.RETIRED;
    };
    Optional<EnrolmentLinkRecord> record = refusal.record();
    String subject = record.map(found -> found.subject().value()).orElse(null);
    String selector = record.map(EnrolmentLinkRecord::lookupKey).orElse(null);
    logger().info("webauthn/enrolment-link-rejected: {} (selector {})", reason,
        selector == null ? "-" : selector);
    publish(tenant, new EnrolmentLinkRejected(clock.instant(), subject, selector, reason, sessionId));
    record.ifPresent(found -> emergencyRejected(tenant, found, switch (reason) {
      case EXPIRED -> EmergencyAccessRejected.Reason.LINK_EXPIRED;
      case ALREADY_USED -> EmergencyAccessRejected.Reason.LINK_ALREADY_USED;
      case RETIRED -> EmergencyAccessRejected.Reason.LINK_RETIRED;
      case MALFORMED -> EmergencyAccessRejected.Reason.MALFORMED;
      default -> EmergencyAccessRejected.Reason.LINK_UNKNOWN;
    }, sessionId));
  }

  /**
   * Audits {@code event} in the audit service of {@code tenant} (SC011), inside the audit tenant
   * scope of {@code tenant} (SC022), so a shared bus bridge puts it under that tenant too.
   */
  private void publish(TenantId tenant, AuditEvent event) {
    JCustosAuditService service;
    try {
      service = audit.apply(tenant);
    } catch (RuntimeException resolutionFailure) {
      logger().warn("{}: {} could not be audited: {}", AUDIT_UNRESOLVED,
          event.getClass().getSimpleName(), resolutionFailure.getClass().getName());
      return;
    }
    if (service == null) {
      logger().warn("{}: {} could not be audited: no audit service for the tenant",
          AUDIT_UNRESOLVED, event.getClass().getSimpleName());
      return;
    }
    try {
      AuditTenant.run(tenant, () -> service.publish(event));
    } catch (RuntimeException sinkFailure) {
      logger().warn("{} could not be audited: {}", event.getClass().getSimpleName(),
          sinkFailure.getClass().getName());
    }
  }

  /**
   * Tells the change listener, with the tenant of the link (SC002); {@code false} when it
   * threw.
   */
  private boolean notifyListener(TenantId tenant, String username, Instant at) {
    try {
      changeListener.credentialChanged(tenant, username,
          CredentialChangeListener.Cause.SECURITY_KEYS_RESET, at);
      return true;
    } catch (RuntimeException listenerFailure) {
      logger().warn("webauthn/enrolment-listener-failed: {}",
          listenerFailure.getClass().getName());
      return false;
    }
  }
}
