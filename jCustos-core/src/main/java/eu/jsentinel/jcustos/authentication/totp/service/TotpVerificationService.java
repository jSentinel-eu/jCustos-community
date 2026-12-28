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
package eu.jsentinel.jcustos.authentication.totp.service;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.audit.TotpVerified;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.TotpCipherFailure;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpMatch;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.TotpRejection;
import eu.jsentinel.jcustos.authentication.totp.TotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.TotpSecrets;
import eu.jsentinel.jcustos.authentication.totp.TotpStoreRefusal;
import eu.jsentinel.jcustos.authentication.totp.TotpVerifier;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.nio.CharBuffer;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Checks TOTP codes for a sign-in and for a step-up (TOTP concept A.2, A.5 of 00.86.00; decision
 * TOTP-1 a; Architecture 5.2, 5.4, 6.6).
 *
 * <p><strong>Own failure limit.</strong> Every check runs on {@link SignInPath#TOTP} with the
 * path's own attempt counter (by default five failures within 15 minutes lock the account on the
 * path; {@link SignInPathPolicies#defaultLimits}): {@link SignInPathPolicies#admit} (counter of the
 * path, then the account through the sign-in gate, so an administrative lock refuses), the path's
 * {@link CredentialCheckGate}, the check, and exactly one report to the path. Failed TOTP codes
 * therefore lock neither the password nor the security key, and failed passwords do not lock TOTP;
 * the administrative lock ({@code CredentialStatus.LOCKED}, {@code DISABLED},
 * {@code COMPROMISED}) refuses on every path.</p>
 *
 * <p><strong>The check</strong> opens the sealed secret of the account's credential, compares the
 * code against every step of the window in constant time ({@link TotpVerifier}) and stores the
 * matched step by compare-and-set ({@link TotpCredentialStore#advanceLastStep}). Only when that
 * succeeds is the code accepted, so of two concurrent checks of the same code exactly one wins
 * and the other is a replay. A replay - the same code again, or an older code of the window after
 * a newer one - counts as a failed attempt and is audited with its own reason
 * ({@link TotpRejected.Reason#REPLAY}). A secret sealed with a retired key is sealed again with the
 * active key after a successful check.</p>
 *
 * <p><strong>Policy.</strong> The {@link TotpEligibility} is asked on every check: an account
 * whose rule does not accept TOTP - a role with a hardware requirement above all - is refused even
 * with a correct code ({@link TotpRejected.Reason#NOT_ALLOWED}), so a role granted after the
 * enrolment takes effect at once. Every refusal that concerns the code or the account answers
 * {@link TotpVerificationError.Rejected} (CWE-203); an account without a credential, one the rule
 * excludes and one the sign-in gate refuses pass the same gate and the same HMAC work over a dummy
 * secret before they are refused (CWE-208). A store, a cipher or a rule that fails gives the
 * attempt back and answers {@link TotpVerificationError.Unavailable}.</p>
 *
 * <p><strong>Assurance.</strong> A sign-in returns the {@link ProofMethod#TOTP} proof for the
 * adapter to record after binding the subject ({@code {PASSWORD, TOTP}}, level
 * {@code MULTI_FACTOR}). A step-up ({@link #stepUp}) records it through
 * {@link StepUpService#completeStepUp}; a requirement that does not accept TOTP, or asks for a
 * level above {@link AssuranceLevel#MULTI_FACTOR}, is answered with
 * {@link TotpVerificationError.NotAccepted} before the code is checked.</p>
 *
 * <p><strong>Audit.</strong> {@link TotpVerified} and {@link TotpRejected}; neither carries a
 * code. A failing audit sink is logged and never fails the flow.</p>
 *
 * <p>Immutable and thread-safe; the {@code with…} methods return a configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpVerificationService implements HasLogger {

  /** Reason prefix of the failure report to the attempt counter of the TOTP path. */
  static final String FAILURE_REASON_PREFIX = SignInPath.TOTP.code() + ": ";

  /** How often a check reads the credential again after losing a compare-and-set. */
  static final int MAX_STORE_ATTEMPTS = 3;

  private final TotpCredentialStore credentials;
  private final TotpSecretCipher cipher;
  private final TotpEligibility eligibility;
  private final StepUpService stepUp;
  private final SignInPathPolicies paths;
  private final Clock clock;
  private final Supplier<JCustosAuditService> audit;
  private final int window;
  /** Secret of the dummy check that equalises the cost of a refused account (CWE-208). */
  private final byte[] dummySecret;

  /**
   * A service with a window of {@value TotpParameters#MAX_WINDOW} step, the UTC system clock and
   * the registered audit service ({@link JCustosServiceResolver#securityAuditService()}).
   *
   * @param credentials the active TOTP credentials; non-null
   * @param cipher      opens the sealed secrets; non-null
   * @param eligibility whether an account may use TOTP; non-null
   * @param stepUp      records the proof of a step-up; non-null
   * @param paths       the attempt counters of the sign-in paths; non-null
   */
  public TotpVerificationService(TotpCredentialStore credentials, TotpSecretCipher cipher,
                                 TotpEligibility eligibility, StepUpService stepUp,
                                 SignInPathPolicies paths) {
    this(credentials, cipher, eligibility, stepUp, paths, Clock.systemUTC(),
        JCustosServiceResolver::securityAuditService, TotpParameters.MAX_WINDOW,
        TotpSecrets.generate(TotpParameters.DEFAULT.algorithm(), new SecureRandom()));
  }

  private TotpVerificationService(TotpCredentialStore credentials, TotpSecretCipher cipher,
                                  TotpEligibility eligibility, StepUpService stepUp,
                                  SignInPathPolicies paths, Clock clock,
                                  Supplier<JCustosAuditService> audit, int window,
                                  byte[] dummySecret) {
    this.credentials = Objects.requireNonNull(credentials, "credentials");
    this.cipher = Objects.requireNonNull(cipher, "cipher");
    this.eligibility = Objects.requireNonNull(eligibility, "eligibility");
    this.stepUp = Objects.requireNonNull(stepUp, "stepUp");
    this.paths = Objects.requireNonNull(paths, "paths");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.audit = Objects.requireNonNull(audit, "audit");
    // validates the window exactly as TotpParameters does: 0 or 1, never more
    this.window = TotpParameters.DEFAULT.withWindow(window).window();
    this.dummySecret = dummySecret;
  }

  /**
   * The copy with another time source.
   *
   * @param clock the time source; non-null
   * @return the configured copy
   */
  public TotpVerificationService withClock(Clock clock) {
    return new TotpVerificationService(credentials, cipher, eligibility, stepUp, paths, clock,
        audit, window, dummySecret);
  }

  /**
   * The copy that publishes to {@code auditService} instead of the registered audit service.
   *
   * @param auditService the audit sink; non-null
   * @return the configured copy
   */
  public TotpVerificationService withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService");
    return new TotpVerificationService(credentials, cipher, eligibility, stepUp, paths, clock,
        () -> auditService, window, dummySecret);
  }

  /**
   * The copy with another tolerance window.
   *
   * @param steps 0 (only the current step) or {@value TotpParameters#MAX_WINDOW}; larger values
   *              are refused
   * @return the configured copy
   * @throws IllegalArgumentException for a window outside 0 to {@value TotpParameters#MAX_WINDOW}
   */
  public TotpVerificationService withWindow(int steps) {
    return new TotpVerificationService(credentials, cipher, eligibility, stepUp, paths, clock,
        audit, steps, dummySecret);
  }

  /** @return the tolerance window in steps */
  public int window() {
    return window;
  }

  /**
   * Whether TOTP is offered to the account as second factor or step-up: its rule accepts TOTP and
   * it has an active credential. An account with a hardware requirement is never offered TOTP. A
   * rule or store that fails answers {@code false}.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return {@code true} when the adapter may offer a TOTP code
   */
  public boolean offers(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Result<Boolean, String> allowed = TotpServiceSupport.judge(
        () -> eligibility.allows(tenant, subject), "TOTP for the account");
    if (allowed.isFailure() || !allowed.getOrThrow()) {
      return false;
    }
    try {
      return credentials.find(tenant, subject).isPresent();
    } catch (RuntimeException storeFailure) {
      logger().warn("totp/store-failed: the credential could not be read: {}",
          storeFailure.getClass().getName());
      return false;
    }
  }

  /**
   * Checks a TOTP code as the second factor of a sign-in, after the password. The caller has
   * resolved the account from the password step; the session is not bound yet. On success the
   * adapter binds the subject, rotates the session and records {@link TotpVerification#proof()}.
   *
   * @param tenant  the tenant of the account; non-null
   * @param subject the account; non-null
   * @param attempt the user name and client address the counter of the TOTP path is keyed on, and
   *                the session, if any, for the audit; non-null. The counter is keyed on
   *                {@code tenant} as well (SC008)
   * @param code    the code as the holder typed it; blanks are ignored; non-null, not destroyed
   * @return the verification, or {@link TotpVerificationError.Rejected},
   *     {@link TotpVerificationError.Throttled} or {@link TotpVerificationError.Unavailable}
   */
  public Result<TotpVerification, TotpVerificationError> verifySecondFactor(
      TenantId tenant, SubjectId subject, LoginAttemptContext attempt, SecretValue code) {
    return verify(ProofUse.SECOND_FACTOR, tenant, subject, attempt, code);
  }

  /**
   * Completes a step-up with a TOTP code: checks the code like a sign-in (same path, same counter)
   * and records the proof in the session's assurance through
   * {@link StepUpService#completeStepUp}, which audits {@code StepUpSatisfied}.
   *
   * @param session     the session that asked for the step-up; non-null
   * @param tenant      the tenant of the subject bound to the session; non-null
   * @param subject     the subject bound to the session; non-null
   * @param attempt     the counter key and the client address; non-null
   * @param code        the code as the holder typed it; non-null, not destroyed
   * @param requirement the requirement the step-up was asked for; non-null
   * @param route       the route or REST path that asked for it, or {@code null}
   * @return the verification, after which the session meets {@code requirement}; or
   *     {@link TotpVerificationError.NotAccepted} when the requirement cannot be met with TOTP -
   *     checked before the code, nothing counted - or when the session still does not meet it;
   *     {@link TotpVerificationError.Rejected}, {@link TotpVerificationError.Throttled} (the
   *     adapter ends the session) or {@link TotpVerificationError.Unavailable}
   */
  public Result<TotpVerification, TotpVerificationError> stepUp(SessionId session,
                                                                TenantId tenant,
                                                                SubjectId subject,
                                                                LoginAttemptContext attempt,
                                                                SecretValue code,
                                                                StepUpRequirement requirement,
                                                                String route) {
    Objects.requireNonNull(session, "session");
    Objects.requireNonNull(requirement, "requirement");
    if (!acceptsTotp(requirement)) {
      return Result.failure(new TotpVerificationError.NotAccepted(requirement));
    }
    Result<TotpVerification, TotpVerificationError> verified =
        verify(ProofUse.STEP_UP, tenant, subject, attempt, code);
    if (verified.isFailure()) {
      return verified;
    }
    TotpVerification verification = verified.getOrThrow();
    Result<StepUpCheck, AssuranceStoreRefusal> completed;
    try {
      completed = stepUp.completeStepUp(session, tenant, subject, verification.proof(),
          requirement, route);
    } catch (RuntimeException stepUpFailure) {
      logger().warn("totp/step-up-failed: the proof could not be recorded: {}",
          stepUpFailure.getClass().getName());
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    if (completed instanceof Result.Failure<StepUpCheck, AssuranceStoreRefusal> refused) {
      logger().warn("totp/step-up-refused: the proof was not recorded: {}", refused.error());
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    return completed.getOrThrow() instanceof StepUpCheck.Satisfied
        ? verified
        : Result.failure(new TotpVerificationError.NotAccepted(requirement));
  }

  /**
   * Whether a TOTP code can meet the requirement: it accepts {@link ProofMethod#TOTP} and asks for
   * no level above {@link AssuranceLevel#MULTI_FACTOR}.
   *
   * @param requirement the requirement; non-null
   * @return {@code true} when a TOTP code may meet it
   */
  public static boolean acceptsTotp(StepUpRequirement requirement) {
    Objects.requireNonNull(requirement, "requirement");
    return requirement.accepted().contains(ProofMethod.TOTP)
        && requirement.minimumLevel().map(AssuranceLevel.MULTI_FACTOR::satisfies).orElse(true);
  }

  /**
   * Whether the TOTP path is locked for the counter key of {@code attempt} at the moment - by the
   * failure just counted, which reached the threshold, or earlier. An adapter asks after a
   * refused code or a {@link TotpVerificationError.Throttled} answer during a step-up: that answer
   * alone does not tell a lockout from a credential-check gate that deferred the check under
   * load, and only a lockout ends the session (Architecture 5.4, step 5; the TOTP counterpart of
   * {@code WebAuthnCeremonyService.securityKeyLockout}). The query reserves nothing and counts
   * nothing.
   *
   * @param attempt the counter key - the same user name and client address as the checks; non-null.
   *                Its tenant keys the lookup: an adapter that serves several tenants asks
   *                {@link #lockout(TenantId, LoginAttemptContext)}
   * @return the remaining lockout, or empty when the path is open; or
   *     {@link TotpVerificationError.Unavailable} when the counter does not answer
   * @since 00.86.00
   * @deprecated since 00.87.00 (SC008): the counters are keyed on the tenant of the account; use
   *     {@link #lockout(TenantId, LoginAttemptContext)} with the tenant the checks were given
   */
  @Deprecated(since = "00.87.00")
  public Result<Optional<Duration>, TotpVerificationError> lockout(LoginAttemptContext attempt) {
    Objects.requireNonNull(attempt, "attempt");
    return lockout(attempt.tenant(), attempt);
  }

  /**
   * Whether the TOTP path is locked for the account of {@code attempt} in {@code tenant}; see
   * {@link #lockout(LoginAttemptContext)}. The lookup forms the same key as the checks
   * (SC008, CWE-307, CWE-639).
   *
   * @param tenant  the tenant of the account, as given to the checks; {@code null} keeps the
   *                tenant of {@code attempt}
   * @param attempt the counter key - the same user name and client address as the checks; non-null
   * @return the remaining lockout, or empty when the path is open; or
   *     {@link TotpVerificationError.Unavailable} when the counter does not answer - also when
   *     {@code tenant} and the tenant of {@code attempt} are two different tenants
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Result<Optional<Duration>, TotpVerificationError> lockout(TenantId tenant,
                                                                   LoginAttemptContext attempt) {
    Objects.requireNonNull(attempt, "attempt");
    LoginAttemptDecision decision;
    try {
      decision = paths.peek(SignInPath.TOTP, attempt, tenant);
    } catch (RuntimeException counterFailure) {
      logger().warn("totp/counter-failed: the lockout could not be read: {}",
          counterFailure.getClass().getName());
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    if (decision == null) {
      logger().warn("totp/counter-failed: the TOTP counter answered nothing");
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    return Result.success(decision instanceof LoginAttemptDecision.LockedOut lockedOut
        ? Optional.of(lockedOut.remaining())
        : Optional.empty());
  }

  private Result<TotpVerification, TotpVerificationError> verify(ProofUse use, TenantId tenant,
                                                                 SubjectId subject,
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
      admission = paths.admit(SignInPath.TOTP, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("totp/counter-failed: the attempt could not be admitted: {}",
          counterFailure.getClass().getName());
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    switch (admission) {
      case SignInPathDecision.LockedOut lockedOut -> {
        reject(tenant, subject, use, TotpRejected.Reason.LOCKED, attempt);
        return Result.failure(new TotpVerificationError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused refused -> {
        return refuseAccount(tenant, subject, use, attempt, code);
      }
      case SignInPathDecision.AccountUndecidable undecidable -> {
        return Result.failure(new TotpVerificationError.Unavailable());
      }
      case SignInPathDecision.Admitted admitted -> {
        // checked below
      }
    }
    CredentialCheckGate.Admission entry;
    try {
      entry = paths.credentialCheckGate(SignInPath.TOTP).enter();
    } catch (RuntimeException gateFailure) {
      giveBack(attempt);
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      giveBack(attempt);
      reject(tenant, subject, use, TotpRejected.Reason.LOCKED, attempt);
      return Result.failure(new TotpVerificationError.Throttled(deferred.retryAfter()));
    }
    try (CredentialCheckGate.Admission.Entered permit =
             (CredentialCheckGate.Admission.Entered) entry) {
      return checkAdmitted(use, tenant, subject, attempt, code);
    }
  }

  /**
   * The answer for an account the sign-in gate refused - unknown, locked, disabled or
   * compromised. It passes the path's gate and the dummy check and answers
   * {@link TotpVerificationError.Rejected}; {@link SignInPathPolicies#admit} gave the reservation
   * back already, so nothing is reported to the path.
   */
  private Result<TotpVerification, TotpVerificationError> refuseAccount(
      TenantId tenant, SubjectId subject, ProofUse use, LoginAttemptContext attempt,
      SecretValue code) {
    CredentialCheckGate.Admission entry;
    try {
      entry = paths.credentialCheckGate(SignInPath.TOTP).enter();
    } catch (RuntimeException gateFailure) {
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      reject(tenant, subject, use, TotpRejected.Reason.LOCKED, attempt);
      return Result.failure(new TotpVerificationError.Throttled(deferred.retryAfter()));
    }
    try (CredentialCheckGate.Admission.Entered permit =
             (CredentialCheckGate.Admission.Entered) entry) {
      char[] presented = TotpServiceSupport.compact(code);
      try {
        absorb(presented);
      } finally {
        Arrays.fill(presented, '\0');
      }
    }
    reject(tenant, subject, use, TotpRejected.Reason.LOCKED, attempt);
    return Result.failure(new TotpVerificationError.Rejected());
  }

  /** The check of an admitted attempt; reports to the path exactly once. */
  private Result<TotpVerification, TotpVerificationError> checkAdmitted(
      ProofUse use, TenantId tenant, SubjectId subject, LoginAttemptContext attempt,
      SecretValue code) {
    char[] presented = TotpServiceSupport.compact(code);
    try {
      Result<Boolean, String> allowed = TotpServiceSupport.judge(
          () -> eligibility.allows(tenant, subject), "TOTP for the account");
      if (allowed.isFailure()) {
        giveBack(attempt);
        return Result.failure(new TotpVerificationError.Unavailable());
      }
      if (!allowed.getOrThrow()) {
        absorb(presented);
        return refuse(tenant, subject, use, TotpRejected.Reason.NOT_ALLOWED, attempt);
      }
      for (int round = 0; round < MAX_STORE_ATTEMPTS; round++) {
        Optional<TotpCredentialRecord> found = credentials.find(tenant, subject);
        if (found.isEmpty()) {
          absorb(presented);
          return refuse(tenant, subject, use, TotpRejected.Reason.NOT_ENROLLED, attempt);
        }
        Optional<Result<TotpVerification, TotpVerificationError>> outcome =
            checkAgainst(found.get(), presented, use, tenant, subject, attempt);
        if (outcome.isPresent()) {
          return outcome.get();
        }
        // lost a compare-and-set to a concurrent check: read again and decide anew
      }
      logger().warn("totp/store-contended: the step could not be stored after {} attempts",
          MAX_STORE_ATTEMPTS);
      giveBack(attempt);
      return Result.failure(new TotpVerificationError.Unavailable());
    } catch (RuntimeException checkFailure) {
      logger().warn("totp/check-failed: the code could not be checked: {}",
          checkFailure.getClass().getName());
      giveBack(attempt);
      return Result.failure(new TotpVerificationError.Unavailable());
    } finally {
      Arrays.fill(presented, '\0');
    }
  }

  /**
   * Checks the code against one read of the credential.
   *
   * @return the answer, or empty when the compare-and-set was lost and the caller reads again
   */
  private Optional<Result<TotpVerification, TotpVerificationError>> checkAgainst(
      TotpCredentialRecord record, char[] presented, ProofUse use, TenantId tenant,
      SubjectId subject, LoginAttemptContext attempt) {
    if (!tenant.equals(record.tenant()) || !subject.equals(record.subject())) {
      // SC056 (CWE-345): the store answered with a record of another account - damage, not a
      // failed attempt of this one; no ids in the log line, nothing counted against the account
      logger().warn("{}: the credential store returned a record that names another account; "
          + "the check is refused", TotpCredentialStore.IDENTITY_MISMATCH_CODE);
      giveBack(attempt);
      return Optional.of(Result.failure(new TotpVerificationError.Unavailable()));
    }
    // SC056: the associated data of the account asked for, never those the record names - a
    // second barrier should the identity check above ever go
    Result<byte[], TotpCipherFailure> opened = cipher.open(record.sealed(),
        TotpCredentialRecord.associatedData(tenant, subject, record.credentialId()));
    if (opened instanceof Result.Failure<byte[], TotpCipherFailure> failed) {
      logger().warn("totp/secret-unreadable: {} for {}", failed.error().code(),
          record.credentialId());
      giveBack(attempt);
      return Optional.of(Result.failure(new TotpVerificationError.Unavailable()));
    }
    byte[] secret = opened.getOrThrow();
    try {
      Instant now = clock.instant();
      Result<TotpMatch, TotpRejection> checked = new TotpVerifier(record.parameters(window), clock)
          .verifyAt(secret, CharBuffer.wrap(presented), record.lastAcceptedStep(), now);
      if (checked instanceof Result.Failure<TotpMatch, TotpRejection> rejected) {
        return Optional.of(refuse(tenant, subject, use, reasonOf(rejected.error()), attempt));
      }
      TotpMatch match = checked.getOrThrow();
      Result<TotpCredentialRecord, TotpStoreRefusal> advanced =
          credentials.advanceLastStep(record, match.step(), now);
      if (advanced instanceof Result.Failure<TotpCredentialRecord, TotpStoreRefusal> refused) {
        return switch (refused.error()) {
          case TotpStoreRefusal.Stale stale -> Optional.empty();
          case TotpStoreRefusal.StepNotAdvanced notAdvanced ->
              Optional.of(refuse(tenant, subject, use, TotpRejected.Reason.REPLAY, attempt));
          case TotpStoreRefusal.NotFound notFound ->
              Optional.of(refuse(tenant, subject, use, TotpRejected.Reason.NOT_ENROLLED, attempt));
          default -> {
            logger().warn("totp/store-refused: {}", refused.error().code());
            giveBack(attempt);
            yield Optional.of(Result.failure(new TotpVerificationError.Unavailable()));
          }
        };
      }
      resealIfNeeded(advanced.getOrThrow(), secret, tenant, subject);
      return Optional.of(confirm(use, tenant, subject, attempt, match, now));
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }

  /** Reports the accepted code to the path; the sign-in completes only on its admission. */
  private Result<TotpVerification, TotpVerificationError> confirm(ProofUse use, TenantId tenant,
                                                                  SubjectId subject,
                                                                  LoginAttemptContext attempt,
                                                                  TotpMatch match, Instant at) {
    SignInPathDecision confirmed;
    try {
      confirmed = paths.confirmSuccess(SignInPath.TOTP, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("totp/confirm-failed: the sign-in is refused: {}",
          counterFailure.getClass().getName());
      giveBack(attempt);
      return Result.failure(new TotpVerificationError.Unavailable());
    }
    // the step is stored either way: a sign-in refused at this point fails closed
    switch (confirmed) {
      case SignInPathDecision.LockedOut lockedOut -> {
        reject(tenant, subject, use, TotpRejected.Reason.LOCKED, attempt);
        return Result.failure(new TotpVerificationError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused refused -> {
        reject(tenant, subject, use, TotpRejected.Reason.LOCKED, attempt);
        return Result.failure(new TotpVerificationError.Rejected());
      }
      case SignInPathDecision.AccountUndecidable undecidable -> {
        return Result.failure(new TotpVerificationError.Unavailable());
      }
      case SignInPathDecision.Admitted admitted -> {
        // the sign-in may complete
      }
    }
    TotpServiceSupport.publish(audit, tenant, new TotpVerified(at, subject.value(), use,
        attempt.sessionId()));
    return Result.success(new TotpVerification(tenant, subject, use,
        AuthenticationProof.totp(at), match.drift()));
  }

  /**
   * Seals the secret again with the active key after a rotation; best effort. Sealed with the
   * associated data of the account checked (SC056), not with those the stored record names.
   */
  private void resealIfNeeded(TotpCredentialRecord stored, byte[] secret, TenantId tenant,
                              SubjectId subject) {
    try {
      if (!cipher.needsReseal(stored.sealed())) {
        return;
      }
      Result<EncryptedSecret, TotpCipherFailure> resealed = cipher.seal(secret,
          TotpCredentialRecord.associatedData(tenant, subject, stored.credentialId()));
      if (resealed instanceof Result.Failure<EncryptedSecret, TotpCipherFailure> failed) {
        logger().warn("totp/reseal-failed: {}", failed.error().code());
        return;
      }
      Result<TotpCredentialRecord, TotpStoreRefusal> written =
          credentials.reseal(stored, resealed.getOrThrow());
      if (written instanceof Result.Failure<TotpCredentialRecord, TotpStoreRefusal> refused) {
        logger().info("totp/reseal-skipped: {}", refused.error().code());
      }
    } catch (RuntimeException resealFailure) {
      logger().warn("totp/reseal-failed: {}", resealFailure.getClass().getName());
    }
  }

  /** The same HMAC work as a real check, over a dummy secret; the result is discarded. */
  private void absorb(char[] presented) {
    new TotpVerifier(TotpParameters.DEFAULT.withWindow(window), clock)
        .verify(dummySecret, CharBuffer.wrap(presented), TotpVerifier.NO_ACCEPTED_STEP);
  }

  private static TotpRejected.Reason reasonOf(TotpRejection rejection) {
    return switch (rejection) {
      case TotpRejection.Malformed malformed -> TotpRejected.Reason.MALFORMED;
      case TotpRejection.Mismatch mismatch -> TotpRejected.Reason.WRONG_CODE;
      case TotpRejection.Replay replay -> TotpRejected.Reason.REPLAY;
    };
  }

  /** Counts a refused code on the path, audits it and answers {@code Rejected}. */
  private Result<TotpVerification, TotpVerificationError> refuse(TenantId tenant,
                                                                 SubjectId subject, ProofUse use,
                                                                 TotpRejected.Reason reason,
                                                                 LoginAttemptContext attempt) {
    try {
      paths.recordFailure(SignInPath.TOTP, attempt,
          FAILURE_REASON_PREFIX + reason.name().toLowerCase(Locale.ROOT).replace('_', ' '));
    } catch (RuntimeException counterFailure) {
      logger().warn("totp/counter-failed: the failure could not be counted: {}",
          counterFailure.getClass().getName());
    }
    reject(tenant, subject, use, reason, attempt);
    return Result.failure(new TotpVerificationError.Rejected());
  }

  private void reject(TenantId tenant, SubjectId subject, ProofUse use,
                      TotpRejected.Reason reason, LoginAttemptContext attempt) {
    TotpServiceSupport.publish(audit, tenant, new TotpRejected(
        clock.instant(), subject.value(), use,
        reason, attempt.sessionId()));
  }

  /** Gives an admitted attempt back without counting it. */
  private void giveBack(LoginAttemptContext attempt) {
    try {
      paths.abandonAttempt(SignInPath.TOTP, attempt);
    } catch (RuntimeException counterFailure) {
      logger().warn("totp/counter-failed: the attempt could not be given back: {}",
          counterFailure.getClass().getName());
    }
  }
}
