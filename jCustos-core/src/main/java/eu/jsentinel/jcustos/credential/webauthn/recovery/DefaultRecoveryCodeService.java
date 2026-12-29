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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.RecoveryCodeRejected;
import eu.jsentinel.jcustos.audit.RecoveryCodeUsed;
import eu.jsentinel.jcustos.audit.RecoveryCodesGenerated;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDetectionService;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenFormat;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * The {@link RecoveryCodeService} over the single-use token core (ER07-B, Architecture 3.2, 4.4,
 * 5.7, 6.7 of 00.86.00).
 *
 * <p><strong>Storage.</strong> The codes are records of {@link TokenPurpose#RECOVERY_CODE} in a
 * {@link SingleUseTokenStore}, served by a {@link SingleUseTokenService} with
 * {@link SiblingRule#RETIRE_ON_ISSUE} and the {@link RecoveryCodeFormat}: a generation is stored
 * by one atomic {@link SingleUseTokenService#issueGeneration} call that retires every open code
 * of the account (a new generation retires the old one), and redeeming one code leaves the
 * others of its generation valid. A code of a retired generation is refused as
 * {@link RecoveryCodeRejected.Reason#RETIRED}, a used one as
 * {@link RecoveryCodeRejected.Reason#ALREADY_USED} (replay signal).</p>
 *
 * <p><strong>Generation number.</strong> The number of a new generation is one more than the
 * generation of the account's open codes, or {@code 1} when it holds none: after a generation
 * was used up or retired ({@link #retireAll}), numbering starts again at {@code 1}. The number
 * serves the audit and the display only; which codes are valid is decided by the store alone,
 * and the audit trail tells generations apart by the time of their
 * {@link RecoveryCodesGenerated} event. A counter that only ever rises would need a per-account
 * store that also covers TOTP-only accounts, which have no {@code SecurityKeyAccountState};
 * whether 00.86.00 gets one is an open decision.</p>
 *
 * <p><strong>A redemption</strong> ({@link #redeem}) runs on {@link SignInPath#RECOVERY_CODE}
 * with its own attempt counter: {@link SignInPathPolicies#admit} (counter of the path, then the
 * account through the sign-in gate), the path's {@link CredentialCheckGate}, the
 * {@link RecoveryCodeEligibility} of the account, exactly one KDF run - against the record of the
 * selector, or the pipeline's dummy verification for an unknown selector and for an account
 * whose rule allows no codes (Architecture 6.7, CWE-208) -, the claim, and exactly one report to
 * the path. An account the sign-in gate refuses (unknown, or locked, disabled or compromised)
 * passes the same gate and the same single dummy KDF run before it is refused, so that neither
 * the answer nor its timing reveals whether the account exists or is locked (CWE-204, CWE-208).
 * Every refusal that concerns the code or the account answers
 * {@link RecoveryCodeError.Rejected} (CWE-203); the audit event {@link RecoveryCodeRejected}
 * names the reason. A verification the KDF limiter shed, or a store or rule that fails, gives
 * the attempt back and answers {@link RecoveryCodeError.Unavailable}.</p>
 *
 * <p><strong>A new generation</strong> ({@link #regenerate}) requires an account whose rule allows
 * recovery codes and a fresh proof of the session ({@link #withFreshProofRequirement}; by default
 * {@link StepUpRequirement#secondFactor(Duration)} with
 * {@link StepUpRequirement#DEFAULT_MAX_AGE}: a security key or a TOTP code of the last five
 * minutes). The codes leave the service once, as {@link IssuedRecoveryCodes}. A fresh proof
 * covers any number of generations within its age; {@link #withAbuseDetection} limits how often
 * an account may regenerate (SC109): the request is counted as
 * {@link AbuseAttemptType#RECOVERY_CODE_GENERATION} after the fresh proof was checked, a refused
 * one is answered {@link RecoveryCodeError.Throttled} and changes nothing.</p>
 *
 * <p><strong>Audit.</strong> {@link RecoveryCodesGenerated}, {@link RecoveryCodeUsed} (with the
 * remaining count) and {@link RecoveryCodeRejected}; none carries a code or a hash. A failing
 * audit sink is logged and never fails the flow. The holder's notification about a used code
 * (Architecture 5.7) hangs off {@link RecoveryCodeUsed}, which the event bus forwards as
 * {@code RecoveryCodeUsedEvent}.</p>
 *
 * <p>Immutable; the {@code with…} methods return a configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class DefaultRecoveryCodeService implements RecoveryCodeService, HasLogger {

  /**
   * Default lifetime of a code: {@code 3660} days, about ten years. Recovery codes do not
   * expire in practice; a new generation retires them.
   */
  public static final Duration DEFAULT_VALIDITY = Duration.ofDays(3660);

  /**
   * The wait {@link RecoveryCodeError.Throttled} names for a throttled {@link #regenerate} when
   * the throttle knows no window of its own ({@link AbuseDetectionService#limitWindow}): one
   * hour, the window of the default limit (SC109).
   *
   * @since 00.87.00
   */
  public static final Duration DEFAULT_GENERATION_RETRY_AFTER = Duration.ofHours(1);

  /** Reason of the failure report to the attempt counter for a code that was refused. */
  static final String FAILURE_REASON_PREFIX = SignInPath.RECOVERY_CODE.code() + ": ";

  private final SingleUseTokenStore<RecoveryCodeRecord> store;
  private final SingleUseTokenService<RecoveryCodeRecord> tokens;
  private final RecoveryCodeFormat format;
  private final RecoveryCodeEligibility eligibility;
  private final StepUpService stepUp;
  private final SignInPathPolicies paths;
  private final Clock clock;
  private final Supplier<JCustosAuditService> audit;
  private final int codeCount;
  private final Duration validity;
  private final StepUpRequirement freshProof;
  /** The throttle of {@link #regenerate}, or {@code null} for none (SC109). */
  private final AbuseDetectionService abuseDetection;

  /**
   * A service with {@value SecurityKeyPolicy#DEFAULT_RECOVERY_CODE_COUNT} codes per generation,
   * {@link #DEFAULT_VALIDITY}, the default fresh-proof requirement, the UTC system clock and the
   * registered audit service ({@link JCustosServiceResolver#securityAuditService()}).
   *
   * @param store       the store of the codes; non-null
   * @param hashing     the password hashing pipeline that hashes and verifies the codes;
   *                    non-null
   * @param eligibility whether an account may use recovery codes; non-null
   * @param stepUp      checks the fresh proof for a new generation; non-null
   * @param paths       the attempt counters of the sign-in paths; non-null
   */
  public DefaultRecoveryCodeService(SingleUseTokenStore<RecoveryCodeRecord> store,
                                    PasswordHashingService hashing,
                                    RecoveryCodeEligibility eligibility,
                                    StepUpService stepUp,
                                    SignInPathPolicies paths) {
    this(new RecoveryCodeFormat(hashing), Objects.requireNonNull(store, "store"), eligibility,
        stepUp, paths, Clock.systemUTC(), JCustosServiceResolver::securityAuditService,
        SecurityKeyPolicy.DEFAULT_RECOVERY_CODE_COUNT, DEFAULT_VALIDITY,
        StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE), null);
  }

  private DefaultRecoveryCodeService(RecoveryCodeFormat format,
                                     SingleUseTokenStore<RecoveryCodeRecord> store,
                                     RecoveryCodeEligibility eligibility,
                                     StepUpService stepUp,
                                     SignInPathPolicies paths,
                                     Clock clock,
                                     Supplier<JCustosAuditService> audit,
                                     int codeCount,
                                     Duration validity,
                                     StepUpRequirement freshProof,
                                     AbuseDetectionService abuseDetection) {
    this.format = Objects.requireNonNull(format, "format");
    this.eligibility = Objects.requireNonNull(eligibility, "eligibility");
    this.stepUp = Objects.requireNonNull(stepUp, "stepUp");
    this.paths = Objects.requireNonNull(paths, "paths");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.audit = Objects.requireNonNull(audit, "audit");
    if (codeCount < 1 || codeCount > SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT) {
      throw new IllegalArgumentException("codeCount must be between 1 and "
          + SecurityKeyPolicy.MAX_RECOVERY_CODE_COUNT + ", was " + codeCount);
    }
    this.codeCount = codeCount;
    Objects.requireNonNull(validity, "validity");
    if (validity.isZero() || validity.isNegative()) {
      throw new IllegalArgumentException("validity must be positive");
    }
    this.validity = validity;
    this.freshProof = Objects.requireNonNull(freshProof, "freshProof");
    SingleUseTokenService<RecoveryCodeRecord> service = new SingleUseTokenService<>(
        Objects.requireNonNull(store, "store"), TokenPurpose.RECOVERY_CODE,
        SiblingRule.RETIRE_ON_ISSUE, format, clock);
    this.tokens = abuseDetection == null
        ? service
        : service.withAbuseDetection(abuseDetection, AbuseAttemptType.RECOVERY_CODE_GENERATION);
    this.abuseDetection = abuseDetection;
    this.store = store;
  }

  /**
   * The copy with another time source.
   *
   * @param clock the time source; non-null
   * @return the configured copy
   */
  public DefaultRecoveryCodeService withClock(Clock clock) {
    return new DefaultRecoveryCodeService(format, store, eligibility, stepUp, paths, clock,
        audit, codeCount, validity, freshProof, abuseDetection);
  }

  /**
   * The copy that publishes to {@code auditService} instead of the registered audit service.
   *
   * @param auditService the audit sink; non-null
   * @return the configured copy
   */
  public DefaultRecoveryCodeService withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService");
    return new DefaultRecoveryCodeService(format, store, eligibility, stepUp, paths, clock,
        () -> auditService, codeCount, validity, freshProof, abuseDetection);
  }

  /**
   * The copy with another number of codes per generation.
   *
   * @param count codes per generation; 1 to {@value SecurityKeyPolicy#MAX_RECOVERY_CODE_COUNT},
   *              usually {@link SecurityKeyPolicy#recoveryCodeCount()}
   * @return the configured copy
   */
  public DefaultRecoveryCodeService withCodeCount(int count) {
    return new DefaultRecoveryCodeService(format, store, eligibility, stepUp, paths, clock,
        audit, count, validity, freshProof, abuseDetection);
  }

  /**
   * The copy with another lifetime of the codes.
   *
   * @param validity lifetime of a code; positive
   * @return the configured copy
   */
  public DefaultRecoveryCodeService withValidity(Duration validity) {
    return new DefaultRecoveryCodeService(format, store, eligibility, stepUp, paths, clock,
        audit, codeCount, validity, freshProof, abuseDetection);
  }

  /**
   * The copy with another fresh-proof requirement for a new generation.
   *
   * @param requirement the fresh proof a new generation needs; non-null. A requirement that
   *                    accepts {@link eu.jsentinel.jcustos.authentication.assurance.ProofMethod#RECOVERY_CODE}
   *                    lets a holder who signed in with a code issue new codes without proving
   *                    another factor - deliberately not the default.
   * @return the configured copy
   */
  public DefaultRecoveryCodeService withFreshProofRequirement(StepUpRequirement requirement) {
    return new DefaultRecoveryCodeService(format, store, eligibility, stepUp, paths, clock,
        audit, codeCount, validity, requirement, abuseDetection);
  }

  /**
   * The copy that asks {@code abuseDetection} before it issues a new generation (SC109,
   * CWE-770, CWE-799), as {@link AbuseAttemptType#RECOVERY_CODE_GENERATION} with the account's
   * key as user name and its tenant. A request is counted after the account's rule and the fresh
   * proof admitted it; one the throttle blocks or delays, or for which it demands a step-up the
   * service cannot run, is answered {@link RecoveryCodeError.Throttled} before the store is
   * touched, so the account's open codes stay valid (SB17 semantics). A delay is refused because
   * the service cannot pause (SC183, decision SC183-D1).
   * {@link eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy#defaults()}
   * allows three generations per account and hour.
   *
   * @param abuseDetection the throttle; non-null
   * @return the configured copy
   * @since 00.87.00
   */
  public DefaultRecoveryCodeService withAbuseDetection(AbuseDetectionService abuseDetection) {
    Objects.requireNonNull(abuseDetection, "abuseDetection");
    return new DefaultRecoveryCodeService(format, store, eligibility, stepUp, paths, clock,
        audit, codeCount, validity, freshProof, abuseDetection);
  }

  /** @return codes per generation */
  public int codeCount() {
    return codeCount;
  }

  /** @return the fresh proof a new generation needs */
  public StepUpRequirement freshProofRequirement() {
    return freshProof;
  }

  @Override
  public Result<IssuedRecoveryCodes, RecoveryCodeError> regenerate(TenantId tenant,
                                                                   SubjectId subject,
                                                                   SessionId freshSession) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(freshSession, "freshSession");
    Result<Boolean, String> allowed = judge(tenant, subject);
    if (allowed.isFailure()) {
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    if (!allowed.getOrThrow()) {
      return Result.failure(new RecoveryCodeError.NotAllowedForAccount());
    }
    StepUpCheck check;
    try {
      check = stepUp.check(freshSession, tenant, subject, freshProof);
    } catch (RuntimeException stepUpFailure) {
      logger().warn("recovery-code/step-up-failed: the fresh proof could not be checked: {}",
          stepUpFailure.getClass().getName());
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    if (!(check instanceof StepUpCheck.Satisfied)) {
      return Result.failure(new RecoveryCodeError.FreshProofRequired(freshProof));
    }
    TokenOwner owner = ownerOf(tenant, subject);
    Result<SingleUseTokenService.IssuedGeneration<RecoveryCodeRecord>, IssueRefusal> issued;
    long generation;
    try {
      generation = nextGeneration(owner);
      issued = tokens.issueGeneration(owner, codeCount, validity, null,
          material -> RecoveryCodeRecord.of(material, generation));
    } catch (RuntimeException issueFailure) {
      logger().warn("recovery-code/issue-failed: no new generation was issued: {}",
          issueFailure.getClass().getName());
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedGeneration<RecoveryCodeRecord>,
        IssueRefusal> refused) {
      logger().warn("recovery-code/issue-refused: {}", refused.error().code());
      if (refused.error() instanceof IssueRefusal.Throttled) {
        return Result.failure(new RecoveryCodeError.Throttled(generationRetryAfter()));
      }
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    SingleUseTokenService.IssuedGeneration<RecoveryCodeRecord> codes = issued.getOrThrow();
    Optional<RecoveryCodeError> overtaken = recheckAfterIssue(tenant, subject, freshSession,
        owner);
    if (overtaken.isPresent()) {
      codes.destroyTokens();
      return Result.failure(overtaken.get());
    }
    Instant at = codes.records().getFirst().issuedAt();
    publish(tenant, new RecoveryCodesGenerated(at, subject.value(), codes.tokens().size(),
        generation, null, freshSession.value()));
    return Result.success(new IssuedRecoveryCodes(codes.tokens(), generation, at));
  }

  /**
   * The wait of a throttled {@link #regenerate}: the window of the limit per user name, an upper
   * bound on how long the refusal lasts, or {@link #DEFAULT_GENERATION_RETRY_AFTER}.
   */
  private Duration generationRetryAfter() {
    try {
      return abuseDetection.limitWindow(AbuseAttemptType.RECOVERY_CODE_GENERATION,
              AbuseDimension.USERNAME)
          .orElse(DEFAULT_GENERATION_RETRY_AFTER);
    } catch (RuntimeException windowFailure) {
      return DEFAULT_GENERATION_RETRY_AFTER;
    }
  }

  /**
   * SC048 (CWE-362, CWE-367): the fresh proof is checked once more after the generation was
   * stored, before a code leaves the service. An administrative reset of the security keys
   * removes the account's step-up assurances before it retires the open codes a second time
   * ({@code DefaultSecurityKeyAdministration.resetKeys}): a generation stored before that second
   * retirement is retired by it, and one stored after it fails this check, which then retires
   * the generation. A reset therefore never leaves a generation that a request admitted before
   * or during the reset produced.
   *
   * @return empty when the proof still holds; otherwise the error to answer, with the new
   *     generation retired
   */
  private Optional<RecoveryCodeError> recheckAfterIssue(TenantId tenant, SubjectId subject,
                                                        SessionId freshSession,
                                                        TokenOwner owner) {
    RecoveryCodeError error;
    try {
      StepUpCheck again = stepUp.check(freshSession, tenant, subject, freshProof);
      if (again instanceof StepUpCheck.Satisfied) {
        return Optional.empty();
      }
      error = new RecoveryCodeError.FreshProofRequired(freshProof);
    } catch (RuntimeException stepUpFailure) {
      logger().warn("recovery-code/step-up-failed: the fresh proof could not be checked again "
          + "after the issue: {}", stepUpFailure.getClass().getName());
      error = new RecoveryCodeError.Unavailable();
    }
    try {
      tokens.retireOpen(owner);
    } catch (RuntimeException retireFailure) {
      // the plain codes never leave the service, so a code of the generation cannot be known
      logger().error("recovery-code/overtaken-generation-not-retired: a generation issued while "
          + "the fresh proof was withdrawn could not be retired: {}",
          retireFailure.getClass().getName());
    }
    logger().warn("recovery-code/generation-overtaken: the fresh proof was withdrawn while a new "
        + "generation was issued for subject '{}'; the generation is retired",
        LogFieldScrubber.scrub(subject.value()));
    return Optional.of(error);
  }

  @Override
  public Result<RecoveryRedemption, RecoveryCodeError> redeem(TenantId tenant, SubjectId subject,
                                                              LoginAttemptContext given,
                                                              SecretValue code) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(given, "attempt");
    Objects.requireNonNull(code, "code");
    // SC008 (CWE-307, CWE-639): every count of this attempt is keyed on the account's tenant
    LoginAttemptContext attempt;
    SignInPathDecision admission;
    try {
      attempt = SignInPathPolicies.keyedContext(given, tenant);
      admission = paths.admit(SignInPath.RECOVERY_CODE, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("recovery-code/counter-failed: the attempt could not be admitted: {}",
          counterFailure.getClass().getName());
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    switch (admission) {
      case SignInPathDecision.LockedOut lockedOut -> {
        reject(tenant, subject, RecoveryCodeRejected.Reason.THROTTLED, attempt);
        return Result.failure(new RecoveryCodeError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused refused -> {
        // an unknown or locked account costs what a wrong code costs (CWE-204, CWE-208)
        return refuseAccount(tenant, subject, attempt, code);
      }
      case SignInPathDecision.AccountUndecidable undecidable -> {
        // the gate's store failed: an answer of its own, no statement about the account
        return Result.failure(new RecoveryCodeError.Unavailable());
      }
      case SignInPathDecision.Admitted admitted -> {
        // checked below
      }
    }
    CredentialCheckGate.Admission entry;
    try {
      entry = paths.credentialCheckGate(SignInPath.RECOVERY_CODE).enter();
    } catch (RuntimeException gateFailure) {
      giveBack(attempt);
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      giveBack(attempt);
      reject(tenant, subject, RecoveryCodeRejected.Reason.THROTTLED, attempt);
      return Result.failure(new RecoveryCodeError.Throttled(deferred.retryAfter()));
    }
    try (CredentialCheckGate.Admission.Entered permit =
             (CredentialCheckGate.Admission.Entered) entry) {
      return checkAdmitted(tenant, subject, attempt, code);
    }
  }

  /**
   * The answer for an account the sign-in gate refused - unknown, or locked, disabled or
   * compromised by an administrator (Architecture 5.7 step 3, 6.7). It costs what a wrong code of
   * an active account costs - the path's {@link CredentialCheckGate}, one KDF run (the pipeline's
   * dummy verification) and the cost floor - and answers the same
   * {@link RecoveryCodeError.Rejected}, so that neither the answer nor its timing tells whether
   * the account exists or is locked (CWE-204, CWE-208). {@link SignInPathPolicies#admit} gave the
   * reservation back already; nothing is reported to the path.
   */
  private Result<RecoveryRedemption, RecoveryCodeError> refuseAccount(TenantId tenant,
                                                                      SubjectId subject,
                                                                      LoginAttemptContext attempt,
                                                                      SecretValue code) {
    CredentialCheckGate.Admission entry;
    try {
      entry = paths.credentialCheckGate(SignInPath.RECOVERY_CODE).enter();
    } catch (RuntimeException gateFailure) {
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      reject(tenant, subject, RecoveryCodeRejected.Reason.THROTTLED, attempt);
      return Result.failure(new RecoveryCodeError.Throttled(deferred.retryAfter()));
    }
    try (CredentialCheckGate.Admission.Entered permit =
             (CredentialCheckGate.Admission.Entered) entry) {
      absorb(ownerOf(tenant, subject), code);
    } catch (RuntimeException checkFailure) {
      // includes CredentialVerificationUnavailableException, as for an active account
      logger().warn("recovery-code/check-failed: the code could not be checked: {}",
          checkFailure.getClass().getName());
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    reject(tenant, subject, RecoveryCodeRejected.Reason.ACCOUNT_REFUSED, attempt);
    return Result.failure(new RecoveryCodeError.Rejected());
  }

  /**
   * One dummy KDF run for a well-formed code that is not checked against a record; a malformed
   * code costs none, as on every path. The plain copy the format read is destroyed (CWE-226).
   *
   * @throws eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException
   *         when the KDF limiter shed the run
   */
  private void absorb(TokenOwner owner, SecretValue code) {
    Optional<TokenFormat.PresentedToken> presented = format.read(owner, code);
    if (presented.isEmpty()) {
      return;
    }
    try {
      format.absorbUnknown(presented.get());
    } finally {
      presented.get().secret().destroy();
    }
  }

  /** The check of an admitted attempt; reports to the path exactly once. */
  private Result<RecoveryRedemption, RecoveryCodeError> checkAdmitted(TenantId tenant,
                                                                      SubjectId subject,
                                                                      LoginAttemptContext attempt,
                                                                      SecretValue code) {
    TokenOwner owner = ownerOf(tenant, subject);
    Result<RecoveryCodeRecord, RedeemRefusal<RecoveryCodeRecord>> redeemed;
    try {
      Result<Boolean, String> allowed = judge(tenant, subject);
      if (allowed.isFailure()) {
        giveBack(attempt);
        return Result.failure(new RecoveryCodeError.Unavailable());
      }
      if (!allowed.getOrThrow()) {
        // the same single KDF run as for a code of an allowed account (CWE-208)
        absorb(owner, code);
        return refuse(tenant, subject, RecoveryCodeRejected.Reason.NOT_ALLOWED, attempt);
      }
      redeemed = tokens.redeemFor(owner, code);
    } catch (RuntimeException checkFailure) {
      // includes CredentialVerificationUnavailableException: a shed KDF is no failed attempt
      logger().warn("recovery-code/check-failed: the code could not be checked: {}",
          checkFailure.getClass().getName());
      giveBack(attempt);
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    if (redeemed instanceof Result.Failure<RecoveryCodeRecord,
        RedeemRefusal<RecoveryCodeRecord>> refused) {
      return refuse(tenant, subject, reasonOf(refused.error()), attempt);
    }
    RecoveryCodeRecord record = redeemed.getOrThrow();
    SignInPathDecision confirmed;
    try {
      confirmed = paths.confirmSuccess(SignInPath.RECOVERY_CODE, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("recovery-code/confirm-failed: the sign-in is refused: {}",
          counterFailure.getClass().getName());
      // the code is consumed; the reservation of admit still needs its one report
      giveBack(attempt);
      return Result.failure(new RecoveryCodeError.Unavailable());
    }
    // the code is consumed either way: a sign-in refused at this point fails closed
    switch (confirmed) {
      case SignInPathDecision.LockedOut lockedOut -> {
        reject(tenant, subject, RecoveryCodeRejected.Reason.THROTTLED, attempt);
        return Result.failure(new RecoveryCodeError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused refusedAccount -> {
        reject(tenant, subject, RecoveryCodeRejected.Reason.ACCOUNT_REFUSED, attempt);
        return Result.failure(new RecoveryCodeError.Rejected());
      }
      case SignInPathDecision.AccountUndecidable undecidable -> {
        return Result.failure(new RecoveryCodeError.Unavailable());
      }
      case SignInPathDecision.Admitted admitted -> {
        // the sign-in may complete
      }
    }
    Instant at = clock.instant();
    int remaining = remainingAfterRedemption(owner);
    publish(tenant, new RecoveryCodeUsed(at, subject.value(), record.generation(), remaining,
        attempt.sessionId()));
    return Result.success(new RecoveryRedemption(tenant, subject, record.generation(), remaining,
        AuthenticationProof.recoveryCode(at)));
  }

  @Override
  public int remaining(TenantId tenant, SubjectId subject) {
    return tokens.openFor(ownerOf(tenant, subject)).size();
  }

  @Override
  public int retireAll(TenantId tenant, SubjectId subject) {
    return tokens.retireOpen(ownerOf(tenant, subject));
  }

  /** The owner of an account's codes: its tenant and subject id. */
  static TokenOwner ownerOf(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    return new TokenOwner(tenant, subject.value());
  }

  private long nextGeneration(TokenOwner owner) {
    return tokens.openFor(owner).stream()
        .mapToLong(RecoveryCodeRecord::generation)
        .max()
        .orElse(0L) + 1L;
  }

  private int remainingAfterRedemption(TokenOwner owner) {
    try {
      return tokens.openFor(owner).size();
    } catch (RuntimeException storeFailure) {
      logger().warn("recovery-code/remaining-failed: {}", storeFailure.getClass().getName());
      return 0;
    }
  }

  /** The eligibility, with a failing or silent judge read as undecidable. */
  private Result<Boolean, String> judge(TenantId tenant, SubjectId subject) {
    Result<Boolean, String> verdict;
    try {
      verdict = eligibility.allows(tenant, subject);
    } catch (RuntimeException eligibilityFailure) {
      verdict = Result.failure(eligibilityFailure.getClass().getName());
    }
    if (verdict == null || (verdict.isSuccess() && verdict.getOrThrow() == null)) {
      verdict = Result.failure("the eligibility answered null");
    }
    if (verdict instanceof Result.Failure<Boolean, String> undecided) {
      logger().warn("recovery-code/eligibility-undecidable: the rule of the account could not "
          + "be decided; refused: {}", undecided.error());
    }
    return verdict;
  }

  private static RecoveryCodeRejected.Reason reasonOf(RedeemRefusal<RecoveryCodeRecord> refusal) {
    return switch (refusal) {
      case RedeemRefusal.Malformed<RecoveryCodeRecord> malformed ->
          RecoveryCodeRejected.Reason.MALFORMED;
      case RedeemRefusal.AlreadyUsed<RecoveryCodeRecord> used ->
          RecoveryCodeRejected.Reason.ALREADY_USED;
      case RedeemRefusal.Retired<RecoveryCodeRecord> retired ->
          RecoveryCodeRejected.Reason.RETIRED;
      default -> RecoveryCodeRejected.Reason.UNKNOWN_CODE;
    };
  }

  /** Counts a refused code on the path, audits it and answers {@link RecoveryCodeError.Rejected}. */
  private Result<RecoveryRedemption, RecoveryCodeError> refuse(TenantId tenant,
                                                               SubjectId subject,
                                                               RecoveryCodeRejected.Reason reason,
                                                               LoginAttemptContext attempt) {
    try {
      paths.recordFailure(SignInPath.RECOVERY_CODE, attempt,
          FAILURE_REASON_PREFIX + reason.name().toLowerCase(Locale.ROOT).replace('_', ' '));
    } catch (RuntimeException counterFailure) {
      logger().warn("recovery-code/counter-failed: the failure could not be counted: {}",
          counterFailure.getClass().getName());
    }
    reject(tenant, subject, reason, attempt);
    return Result.failure(new RecoveryCodeError.Rejected());
  }

  private void reject(TenantId tenant, SubjectId subject, RecoveryCodeRejected.Reason reason,
                      LoginAttemptContext attempt) {
    publish(tenant, new RecoveryCodeRejected(clock.instant(), subject.value(), reason,
        attempt.sessionId()));
  }

  /** Gives an admitted attempt back without counting it. */
  private void giveBack(LoginAttemptContext attempt) {
    try {
      paths.abandonAttempt(SignInPath.RECOVERY_CODE, attempt);
    } catch (RuntimeException counterFailure) {
      logger().warn("recovery-code/counter-failed: the attempt could not be given back: {}",
          counterFailure.getClass().getName());
    }
  }

  private void publish(TenantId tenant, AuditEvent event) {
    try {
      // SC022: the record carries the tenant of the account to consumers such as the bus bridge
      AuditTenant.run(tenant, () -> audit.get().publish(event));
    } catch (RuntimeException sinkFailure) {
      logger().warn("recovery-code/audit-failed: {} {}", event.getClass().getSimpleName(),
          sinkFailure.getClass().getName());
    }
  }
}
