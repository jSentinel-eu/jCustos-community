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
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.TotpEnrolmentRejected;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.TotpCipherFailure;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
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
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathDecision;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.OpaqueHashTokenFormat;
import eu.jsentinel.jcustos.credential.token.single.RedeemRefusal;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeys;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyChangeError;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.nio.CharBuffer;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Enrolment of TOTP by the account holder (TOTP concept A.4 of 00.86.00, decision TOTP-1 a):
 * start, confirmation with the first code, and removal.
 *
 * <ol>
 *   <li><strong>Start</strong> ({@link #start}): a signed-in session with a fresh proof (step-up,
 *       five minutes) and an account whose rule accepts TOTP. The service generates the secret
 *       ({@link TotpSecrets}), seals it for the credential it will become and keeps it as a
 *       <em>pending</em> enrolment - a single-use token of {@link TokenPurpose#TOTP_ENROLMENT}
 *       in a {@link SingleUseTokenStore}, valid for {@link #DEFAULT_ENROLMENT_VALIDITY}. A new
 *       start retires the pending enrolment of an earlier one. The holder receives the
 *       {@code otpauth} URI for the QR code, the key for manual entry and the enrolment token -
 *       once ({@link TotpEnrolment}).</li>
 *   <li><strong>Confirmation</strong> ({@link #confirm}): the enrolment token and a code from the
 *       app. The code proves that the app holds the secret. It runs on {@link SignInPath#TOTP}
 *       with the path's own counter, as a sign-in does; a wrong code keeps the enrolment pending.
 *       A correct code consumes the token and activates the credential with
 *       {@link TotpCredentialStore#activateIfNotRemovedSince}, which replaces an older credential
 *       of the account atomically - and refuses when an administrator's reset or a removal by
 *       the holder ran after the token was consumed; the confirmation then answers
 *       {@link TotpEnrolmentError.EnrolmentInvalid} (RF09). The step of the confirming code
 *       becomes the last accepted step, so exactly this code cannot sign in afterwards.</li>
 *   <li><strong>Removal</strong> ({@link #remove}): a fresh proof of a second factor, and only
 *       while the account meets its rule without TOTP ({@link TotpEligibility#mayRemove}).</li>
 * </ol>
 *
 * <p><strong>Fresh proof.</strong> A first enrolment of an account <em>without any second
 * factor</em> accepts a fresh proof of any factor, the password included
 * ({@link #DEFAULT_FIRST_ENROLMENT_PROOF}): such an account has nothing else. Every other start,
 * and every removal, needs a fresh second factor - a security key, the current TOTP code, or a
 * recovery code when the app is lost ({@link #DEFAULT_SECOND_FACTOR_PROOF}) - so that a password
 * alone never swaps the factor that protects the account and never adds a phishable factor next
 * to a security key. Whether an account holds a second factor other than TOTP is the answer of
 * {@link OtherSecondFactors} ({@link #withOtherSecondFactors}); the default
 * {@link OtherSecondFactors#assumed()} treats every account as holding one, so that out of the
 * box the password alone never enrols TOTP. An application configures
 * {@link OtherSecondFactors#securityKeys} and {@link OtherSecondFactors#recoveryCodes} - or
 * {@link OtherSecondFactors#none()} when it uses neither.</p>
 *
 * <p><strong>Enrolment period (SC004, since 00.87.00).</strong> The password opens a first
 * enrolment only during the enrolment period of a required rule (Architecture 5.1). With
 * {@link #withEnrolmentStatus(SecurityKeyAccountService)} a first enrolment of an account whose
 * status is {@link AccountKeyStatus.EnrolmentOverdue} - the period ended, or none was recorded -
 * is refused as {@link TotpEnrolmentError.NotAllowedForAccount} and audited as
 * {@link TotpEnrolmentRejected.Reason#ENROLMENT_OVERDUE}; an administrator restores the access.
 * <strong>Configure it</strong> together with {@link OtherSecondFactors#securityKeys} or
 * {@link OtherSecondFactors#recoveryCodes}: without a status source the deadline is not
 * checked, which is harmless only with the default {@link OtherSecondFactors#assumed()}, under
 * which the password never enrols TOTP.</p>
 *
 * <p><strong>Revocation.</strong> A removal by the holder and the replacement of an active
 * credential call the {@link CredentialChangeListener} with
 * {@link CredentialChangeListener.Cause#TOTP_RESET} - but the default is
 * {@link CredentialChangeListener#noop()}: the sessions and tokens obtained with the old factor
 * are revoked only once {@link #withChangeListener} names a
 * {@code RevokingCredentialChangeListener} (built with {@code failClosed()}), as the DX guides
 * wire it. Since 00.87.00 (SC009-D2) a listener that throws, or a subject without a user name,
 * makes the removal answer {@link TotpEnrolmentError.Unavailable} - the credential stays removed,
 * the holder is not told of a success while the sessions of a lost phone survive - and a
 * replacement log {@code totp/replacement-revocation-failed} (ERROR); the new credential stays
 * active. Notifications to the holder are not sent by this service.</p>
 *
 * <p><strong>Policy.</strong> An account whose rule does not accept TOTP - above all a role with a
 * hardware requirement - is refused at the start and again at the confirmation
 * ({@link TotpEnrolmentError.NotAllowedForAccount}).</p>
 *
 * <p><strong>Audit.</strong> {@link TotpEnrolled} on activation, {@link TotpEnrolmentRejected}
 * with the reason on every refusal of an enrolment or of a removal, and {@link TotpReset} with
 * the holder as actor on a removal.
 * None carries a secret, a code or a token. The plain secret lives only while the enrolment is
 * started and while the confirming code is checked; it is overwritten afterwards.</p>
 *
 * <p>Immutable and thread-safe; the {@code with…} methods return a configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpEnrolmentService implements HasLogger {

  /** Lifetime of a pending enrolment: ten minutes (TOTP concept A.4). */
  public static final Duration DEFAULT_ENROLMENT_VALIDITY = Duration.ofMinutes(10);

  /** The longest lifetime {@link #withEnrolmentValidity} accepts: one hour. */
  public static final Duration MAX_ENROLMENT_VALIDITY = Duration.ofHours(1);

  /** Reason of {@link #DEFAULT_FIRST_ENROLMENT_PROOF}. */
  public static final String FIRST_ENROLMENT_REASON = "Confirmation required to set up TOTP";

  /** Reason of {@link #DEFAULT_SECOND_FACTOR_PROOF}. */
  public static final String SECOND_FACTOR_REASON =
      "Confirmation with a second factor required to change TOTP";

  /**
   * The fresh proof a first enrolment needs: any factor - password, security key, TOTP or
   * recovery code - of the last five minutes.
   */
  public static final StepUpRequirement DEFAULT_FIRST_ENROLMENT_PROOF = new StepUpRequirement(
      StepUpRequirement.DEFAULT_MAX_AGE,
      EnumSet.of(ProofMethod.PASSWORD, ProofMethod.SECURITY_KEY, ProofMethod.TOTP,
          ProofMethod.RECOVERY_CODE),
      false, FIRST_ENROLMENT_REASON);

  /**
   * The fresh proof that replacing or removing an active credential needs: a security key, a TOTP
   * code or a recovery code of the last five minutes - never the password alone.
   */
  public static final StepUpRequirement DEFAULT_SECOND_FACTOR_PROOF = new StepUpRequirement(
      StepUpRequirement.DEFAULT_MAX_AGE,
      EnumSet.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
      false, SECOND_FACTOR_REASON);

  /** Reason prefix of the failure report to the attempt counter of the TOTP path. */
  static final String FAILURE_REASON_PREFIX = SignInPath.TOTP.code() + " enrolment: ";

  /** The reason recorded in {@link TotpReset} when the holder removes the credential. */
  public static final String HOLDER_REMOVAL_REASON = "removed by the holder";

  private final TotpCredentialStore credentials;
  private final SingleUseTokenStore<TotpEnrolmentRecord> enrolments;
  private final TotpSecretCipher cipher;
  private final TotpEligibility eligibility;
  private final StepUpService stepUp;
  private final SignInPathPolicies paths;
  private final String issuer;
  private final Clock clock;
  private final Supplier<JCustosAuditService> audit;
  private final SecureRandom random;
  private final TotpParameters parameters;
  private final Duration validity;
  private final StepUpRequirement firstProof;
  private final StepUpRequirement secondFactorProof;
  private final OtherSecondFactors otherFactors;
  private final CredentialChangeListener changeListener;
  private final BiFunction<TenantId, SubjectId, String> usernameResolver;
  private final SingleUseTokenService<TotpEnrolmentRecord> tokens;
  private final SecurityKeyAccountService enrolmentStatus;

  /**
   * A service with {@link TotpParameters#DEFAULT}, {@link #DEFAULT_ENROLMENT_VALIDITY}, the
   * default fresh-proof requirements, {@link OtherSecondFactors#assumed()}, no change listener,
   * the subject id as user name, the UTC system clock and the registered audit service
   * ({@link JCustosServiceResolver#securityAuditService()}).
   *
   * @param credentials the active TOTP credentials; non-null
   * @param enrolments  the pending enrolments; non-null
   * @param cipher      seals and opens the secrets; non-null
   * @param eligibility whether an account may enrol and remove TOTP; non-null
   * @param stepUp      checks the fresh proofs; non-null
   * @param paths       the attempt counters of the sign-in paths; non-null
   * @param issuer      the issuer the authenticator app shows, usually the application's name;
   *                    non-blank, without a colon
   */
  public TotpEnrolmentService(TotpCredentialStore credentials,
                              SingleUseTokenStore<TotpEnrolmentRecord> enrolments,
                              TotpSecretCipher cipher, TotpEligibility eligibility,
                              StepUpService stepUp, SignInPathPolicies paths, String issuer) {
    this(credentials, enrolments, cipher, eligibility, stepUp, paths, issuer, Clock.systemUTC(),
        JCustosServiceResolver::securityAuditService, new SecureRandom(),
        TotpParameters.DEFAULT, DEFAULT_ENROLMENT_VALIDITY, DEFAULT_FIRST_ENROLMENT_PROOF,
        DEFAULT_SECOND_FACTOR_PROOF, OtherSecondFactors.assumed(),
        CredentialChangeListener.noop(), (tenant, subject) -> subject.value(), null);
  }

  private TotpEnrolmentService(TotpCredentialStore credentials,
                               SingleUseTokenStore<TotpEnrolmentRecord> enrolments,
                               TotpSecretCipher cipher, TotpEligibility eligibility,
                               StepUpService stepUp, SignInPathPolicies paths, String issuer,
                               Clock clock, Supplier<JCustosAuditService> audit,
                               SecureRandom random, TotpParameters parameters,
                               Duration validity, StepUpRequirement firstProof,
                               StepUpRequirement secondFactorProof,
                               OtherSecondFactors otherFactors,
                               CredentialChangeListener changeListener,
                               BiFunction<TenantId, SubjectId, String> usernameResolver,
                               SecurityKeyAccountService enrolmentStatus) {
    this.credentials = Objects.requireNonNull(credentials, "credentials");
    this.enrolments = Objects.requireNonNull(enrolments, "enrolments");
    this.cipher = Objects.requireNonNull(cipher, "cipher");
    this.eligibility = Objects.requireNonNull(eligibility, "eligibility");
    this.stepUp = Objects.requireNonNull(stepUp, "stepUp");
    this.paths = Objects.requireNonNull(paths, "paths");
    this.issuer = OtpauthUri.requireLabelPart(issuer, "issuer");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.audit = Objects.requireNonNull(audit, "audit");
    this.random = Objects.requireNonNull(random, "random");
    this.parameters = Objects.requireNonNull(parameters, "parameters");
    Objects.requireNonNull(validity, "validity");
    if (validity.isZero() || validity.isNegative()
        || validity.compareTo(MAX_ENROLMENT_VALIDITY) > 0) {
      throw new IllegalArgumentException("validity must be positive and at most "
          + MAX_ENROLMENT_VALIDITY + ", was " + validity);
    }
    this.validity = validity;
    this.firstProof = Objects.requireNonNull(firstProof, "firstProof");
    this.secondFactorProof = requireSecondFactor(secondFactorProof);
    this.otherFactors = Objects.requireNonNull(otherFactors, "otherFactors");
    this.changeListener = Objects.requireNonNull(changeListener, "changeListener");
    this.usernameResolver = Objects.requireNonNull(usernameResolver, "usernameResolver");
    this.enrolmentStatus = enrolmentStatus;
    this.tokens = new SingleUseTokenService<>(enrolments, TokenPurpose.TOTP_ENROLMENT,
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM,
        new OpaqueHashTokenFormat(new Sha256TokenHasher(), random), clock);
  }

  private static StepUpRequirement requireSecondFactor(StepUpRequirement requirement) {
    Objects.requireNonNull(requirement, "secondFactorProof");
    if (requirement.accepted().contains(ProofMethod.PASSWORD)) {
      throw new IllegalArgumentException("replacing or removing TOTP must not be possible with "
          + "the password alone");
    }
    return requirement;
  }

  private TotpEnrolmentService copy(Clock newClock, Supplier<JCustosAuditService> newAudit,
                                    SecureRandom newRandom, TotpParameters newParameters,
                                    Duration newValidity, StepUpRequirement newFirstProof,
                                    StepUpRequirement newSecondFactorProof) {
    return new TotpEnrolmentService(credentials, enrolments, cipher, eligibility, stepUp, paths,
        issuer, newClock, newAudit, newRandom, newParameters, newValidity, newFirstProof,
        newSecondFactorProof, otherFactors, changeListener, usernameResolver, enrolmentStatus);
  }

  private TotpEnrolmentService copy(OtherSecondFactors newOtherFactors,
                                    CredentialChangeListener newListener,
                                    BiFunction<TenantId, SubjectId, String> newResolver) {
    return new TotpEnrolmentService(credentials, enrolments, cipher, eligibility, stepUp, paths,
        issuer, clock, audit, random, parameters, validity, firstProof, secondFactorProof,
        newOtherFactors, newListener, newResolver, enrolmentStatus);
  }

  /**
   * The copy with another time source.
   *
   * @param clock the time source; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withClock(Clock clock) {
    return copy(clock, audit, random, parameters, validity, firstProof, secondFactorProof);
  }

  /**
   * The copy that publishes to {@code auditService} instead of the registered audit service.
   *
   * @param auditService the audit sink; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService");
    return copy(clock, () -> auditService, random, parameters, validity, firstProof,
        secondFactorProof);
  }

  /**
   * The copy with another source of secrets, credential ids and enrolment tokens.
   *
   * @param random the source of randomness; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withRandom(SecureRandom random) {
    return copy(clock, audit, random, parameters, validity, firstProof, secondFactorProof);
  }

  /**
   * The copy that enrols with other parameters - SHA-256 or SHA-512, eight digits - and checks
   * the confirming code with their window. Existing credentials keep their parameters.
   *
   * @param parameters the parameters of new credentials; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withParameters(TotpParameters parameters) {
    return copy(clock, audit, random, parameters, validity, firstProof, secondFactorProof);
  }

  /**
   * The copy with another lifetime of a pending enrolment.
   *
   * @param validity positive, at most {@link #MAX_ENROLMENT_VALIDITY}
   * @return the configured copy
   */
  public TotpEnrolmentService withEnrolmentValidity(Duration validity) {
    return copy(clock, audit, random, parameters, validity, firstProof, secondFactorProof);
  }

  /**
   * The copy with another fresh proof for a first enrolment of an account without any second
   * factor ({@link #withOtherSecondFactors}).
   *
   * @param requirement the requirement; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withFirstEnrolmentProof(StepUpRequirement requirement) {
    return copy(clock, audit, random, parameters, validity, requirement, secondFactorProof);
  }

  /**
   * The copy with another fresh proof for replacing or removing an active credential.
   *
   * @param requirement the requirement; non-null, must not accept the password
   * @return the configured copy
   * @throws IllegalArgumentException when the requirement accepts the password
   */
  public TotpEnrolmentService withSecondFactorProof(StepUpRequirement requirement) {
    return copy(clock, audit, random, parameters, validity, firstProof, requirement);
  }

  /**
   * The copy that asks {@code source} whether an account holds a second factor other than TOTP.
   * Only an account for which it answers {@code false} may start a first enrolment with the
   * weaker proof of {@link #withFirstEnrolmentProof}; every other account needs the second-factor
   * proof. The default is {@link OtherSecondFactors#assumed()}.
   *
   * @param source the source; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withOtherSecondFactors(OtherSecondFactors source) {
    return copy(source, changeListener, usernameResolver);
  }

  /**
   * The copy that informs {@code listener} after a removal by the holder and after the
   * replacement of an active credential, with {@link CredentialChangeListener.Cause#TOTP_RESET}
   * - usually a {@code RevokingCredentialChangeListener}, so that the sessions and tokens
   * obtained with the old factor do not survive it. The default does nothing. The listener
   * receives the tenant of the account
   * ({@link CredentialChangeListener#credentialChanged(TenantId, String,
   * CredentialChangeListener.Cause, Instant)}, SC002).
   *
   * @param listener the listener; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withChangeListener(CredentialChangeListener listener) {
    return copy(otherFactors, listener, usernameResolver);
  }

  /**
   * The copy that maps the subject to the user name the change listener receives; the default is
   * {@link SubjectId#value()}.
   *
   * @param resolver the mapping; non-null
   * @return the configured copy
   */
  public TotpEnrolmentService withUsernameResolver(Function<SubjectId, String> resolver) {
    Objects.requireNonNull(resolver, "resolver");
    return withUsernameResolver((tenant, subject) -> resolver.apply(subject));
  }

  /**
   * The copy that maps the tenant and the subject to the user name the change listener receives
   * (SC002) - for an application whose user names depend on the tenant.
   *
   * @param resolver the mapping; non-null
   * @return the configured copy
   * @since 00.87.00
   */
  public TotpEnrolmentService withUsernameResolver(
      BiFunction<TenantId, SubjectId, String> resolver) {
    return copy(otherFactors, changeListener, Objects.requireNonNull(resolver, "resolver"));
  }

  /**
   * The copy that asks {@code accounts} where an account stands against its rule before a first
   * enrolment - one without any second factor, which the password may open: an account whose
   * status is {@link AccountKeyStatus.EnrolmentOverdue} (the enrolment period ended, or none was
   * recorded) is refused as {@link TotpEnrolmentError.NotAllowedForAccount} and audited as
   * {@link TotpEnrolmentRejected.Reason#ENROLMENT_OVERDUE}; a status that cannot be read or
   * decided is {@link TotpEnrolmentError.Unavailable} (fail closed). An account that holds a
   * second factor proves it in the step-up and is not asked (SC004, Architecture 5.1).
   *
   * @param accounts the account service of the security keys, usually
   *                 {@code WebAuthnServices.accounts()}; non-null
   * @return the configured copy
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public TotpEnrolmentService withEnrolmentStatus(SecurityKeyAccountService accounts) {
    Objects.requireNonNull(accounts, "accounts");
    return new TotpEnrolmentService(credentials, enrolments, cipher, eligibility, stepUp, paths,
        issuer, clock, audit, random, parameters, validity, firstProof, secondFactorProof,
        otherFactors, changeListener, usernameResolver, accounts);
  }

  /** @return the parameters of new credentials */
  public TotpParameters parameters() {
    return parameters;
  }

  /** @return the issuer the authenticator app shows */
  public String issuer() {
    return issuer;
  }

  /**
   * What the account page shows of the account's credential.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the summary, or empty when the account has no active credential
   */
  public Optional<TotpCredentialSummary> credentialOf(TenantId tenant, SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    return credentials.find(tenant, subject).map(TotpCredentialSummary::of);
  }

  /**
   * Starts an enrolment for the holder of a signed-in session. The session needs the fresh proof
   * of {@link #withFirstEnrolmentProof} when the account holds no second factor at all - no
   * active TOTP credential and none by {@link #withOtherSecondFactors} - and the fresh proof of
   * {@link #withSecondFactorProof} otherwise.
   *
   * @param tenant       the tenant of the subject bound to the session; non-null
   * @param subject      the subject bound to the session; non-null
   * @param freshSession the session that must hold the fresh proof; non-null
   * @param accountName  the name the app shows for the account - a user name or an e-mail
   *                     address, not the internal subject id; non-blank, without a colon
   * @return the enrolment to show once; or {@link TotpEnrolmentError.NotAllowedForAccount}
   *     (also for a first enrolment after the enrolment period, see
   *     {@link #withEnrolmentStatus}), {@link TotpEnrolmentError.FreshProofRequired} or
   *     {@link TotpEnrolmentError.Unavailable}
   * @throws IllegalArgumentException when the account name is blank or contains a colon
   */
  public Result<TotpEnrolment, TotpEnrolmentError> start(TenantId tenant, SubjectId subject,
                                                         SessionId freshSession,
                                                         String accountName) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(freshSession, "freshSession");
    OtpauthUri.requireLabelPart(accountName, "accountName");
    Result<Boolean, String> allowed = TotpServiceSupport.judge(
        () -> eligibility.allows(tenant, subject), "TOTP for the account");
    if (allowed.isFailure()) {
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (!allowed.getOrThrow()) {
      rejectEnrolment(tenant, subject,
          TotpEnrolmentRejected.Reason.NOT_ALLOWED, freshSession.value());
      return Result.failure(new TotpEnrolmentError.NotAllowedForAccount());
    }
    Result<Boolean, TotpEnrolmentError> held = holdsSecondFactor(tenant, subject);
    if (held instanceof Result.Failure<Boolean, TotpEnrolmentError> undecided) {
      return Result.failure(undecided.error());
    }
    boolean firstEnrolment = !held.getOrThrow();
    if (firstEnrolment) {
      Optional<TotpEnrolmentError> ended = refuseAfterEnrolmentPeriod(tenant, subject,
          freshSession);
      if (ended.isPresent()) {
        return Result.failure(ended.get());
      }
    }
    StepUpRequirement requirement = firstEnrolment ? firstProof : secondFactorProof;
    StepUpCheck check;
    try {
      check = stepUp.check(freshSession, tenant, subject, requirement);
    } catch (RuntimeException checkFailure) {
      logger().warn("totp/enrolment-check-failed: the fresh proof could not be checked: {}",
          checkFailure.getClass().getName());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (!(check instanceof StepUpCheck.Satisfied)) {
      rejectEnrolment(tenant, subject, TotpEnrolmentRejected.Reason.FRESH_PROOF_MISSING,
          freshSession.value());
      return Result.failure(new TotpEnrolmentError.FreshProofRequired(requirement));
    }
    return issue(tenant, subject, accountName);
  }

  /**
   * SC004: a first enrolment - the one the password may open - after the enrolment period of a
   * required rule is refused. Without a status source nothing is checked (see
   * {@link #withEnrolmentStatus}).
   */
  private Optional<TotpEnrolmentError> refuseAfterEnrolmentPeriod(TenantId tenant,
                                                                  SubjectId subject,
                                                                  SessionId session) {
    if (enrolmentStatus == null) {
      return Optional.empty();
    }
    Result<AccountKeys, KeyChangeError> keys;
    try {
      keys = enrolmentStatus.myKeys(tenant, subject);
    } catch (RuntimeException statusFailure) {
      logger().warn("totp/enrolment-status-failed: the status of the account could not be read: "
          + "{}", statusFailure.getClass().getName());
      return Optional.of(new TotpEnrolmentError.Unavailable());
    }
    if (keys == null || keys.isFailure() || keys.getOrThrow().status().isEmpty()) {
      logger().warn("totp/enrolment-status-failed: the status of the account cannot be decided; "
          + "the enrolment is refused");
      return Optional.of(new TotpEnrolmentError.Unavailable());
    }
    if (keys.getOrThrow().status().get() instanceof AccountKeyStatus.EnrolmentOverdue) {
      rejectEnrolment(tenant, subject,
          TotpEnrolmentRejected.Reason.ENROLMENT_OVERDUE, session.value());
      return Optional.of(new TotpEnrolmentError.NotAllowedForAccount());
    }
    return Optional.empty();
  }

  /**
   * Whether the account holds a second factor - an active TOTP credential or, by
   * {@link OtherSecondFactors}, another one. Only an account without (answer {@code false}) gets
   * the weaker first-enrolment proof; the second-factor proof otherwise. Undecidable is
   * {@code Unavailable} (fail closed).
   */
  private Result<Boolean, TotpEnrolmentError> holdsSecondFactor(TenantId tenant,
                                                                SubjectId subject) {
    boolean enrolled;
    try {
      enrolled = credentials.find(tenant, subject).isPresent();
    } catch (RuntimeException storeFailure) {
      logger().warn("totp/store-failed: the credential could not be read: {}",
          storeFailure.getClass().getName());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (enrolled) {
      return Result.success(Boolean.TRUE);
    }
    Result<Boolean, String> others = TotpServiceSupport.judge(
        () -> otherFactors.heldBy(tenant, subject), "the other second factors of the account");
    if (others.isFailure()) {
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    return Result.success(others.getOrThrow());
  }

  private Result<TotpEnrolment, TotpEnrolmentError> issue(TenantId tenant, SubjectId subject,
                                                          String accountName) {
    TotpCredentialId credentialId = TotpCredentialId.random(random);
    byte[] secret = TotpSecrets.generate(parameters.algorithm(), random);
    char[] base32 = TotpSecrets.toBase32(secret);
    char[] uri = null;
    try {
      Result<EncryptedSecret, TotpCipherFailure> sealed = cipher.seal(secret,
          TotpCredentialRecord.associatedData(tenant, subject, credentialId));
      if (sealed instanceof Result.Failure<EncryptedSecret, TotpCipherFailure> failed) {
        logger().warn("totp/enrolment-seal-failed: {}", failed.error().code());
        return Result.failure(new TotpEnrolmentError.Unavailable());
      }
      EncryptedSecret pending = sealed.getOrThrow();
      Result<SingleUseTokenService.IssuedToken<TotpEnrolmentRecord>, IssueRefusal> issued =
          tokens.issue(TotpServiceSupport.ownerOf(tenant, subject), validity, null,
              material -> TotpEnrolmentRecord.of(material, credentialId, parameters, pending));
      if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<TotpEnrolmentRecord>,
          IssueRefusal> refused) {
        logger().warn("totp/enrolment-issue-refused: {}", refused.error().code());
        return Result.failure(new TotpEnrolmentError.Unavailable());
      }
      SingleUseTokenService.IssuedToken<TotpEnrolmentRecord> token = issued.getOrThrow();
      uri = OtpauthUri.of(issuer, accountName, base32, parameters);
      return Result.success(new TotpEnrolment(token.token(), SecretValue.ofChars(uri),
          SecretValue.ofChars(base32), parameters, issuer, accountName,
          token.record().expiresAt()));
    } catch (RuntimeException issueFailure) {
      logger().warn("totp/enrolment-failed: no enrolment was started: {}",
          issueFailure.getClass().getName());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    } finally {
      Arrays.fill(secret, (byte) 0);
      Arrays.fill(base32, '\0');
      if (uri != null) {
        Arrays.fill(uri, '\0');
      }
    }
  }

  /**
   * Confirms a pending enrolment with the first code from the app and activates the credential.
   *
   * @param tenant         the tenant of the subject bound to the session; non-null
   * @param subject        the subject bound to the session; non-null
   * @param given          the counter key of the TOTP path, the client address and the session
   *                       for the audit; non-null; keyed on {@code tenant} as well (SC008)
   * @param enrolmentToken the token of {@link TotpEnrolment#enrolmentToken()}; non-null, not
   *                       destroyed
   * @param code           the code the app shows; blanks are ignored; non-null, not destroyed
   * @return the activation; or {@link TotpEnrolmentError.CodeRejected} (the enrolment stays
   *     pending), {@link TotpEnrolmentError.EnrolmentInvalid},
   *     {@link TotpEnrolmentError.NotAllowedForAccount}, {@link TotpEnrolmentError.Throttled}
   *     or {@link TotpEnrolmentError.Unavailable}
   */
  public Result<TotpActivation, TotpEnrolmentError> confirm(TenantId tenant, SubjectId subject,
                                                            LoginAttemptContext given,
                                                            SecretValue enrolmentToken,
                                                            SecretValue code) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(given, "attempt");
    Objects.requireNonNull(enrolmentToken, "enrolmentToken");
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
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    switch (admission) {
      case SignInPathDecision.LockedOut lockedOut -> {
        rejectEnrolment(tenant, subject,
            TotpEnrolmentRejected.Reason.THROTTLED, attempt.sessionId());
        return Result.failure(new TotpEnrolmentError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused refused -> {
        rejectEnrolment(tenant, subject, TotpEnrolmentRejected.Reason.ACCOUNT_REFUSED,
            attempt.sessionId());
        return Result.failure(new TotpEnrolmentError.NotAllowedForAccount());
      }
      case SignInPathDecision.AccountUndecidable undecidable -> {
        return Result.failure(new TotpEnrolmentError.Unavailable());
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
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      giveBack(attempt);
      rejectEnrolment(tenant, subject, TotpEnrolmentRejected.Reason.THROTTLED, attempt.sessionId());
      return Result.failure(new TotpEnrolmentError.Throttled(deferred.retryAfter()));
    }
    try (CredentialCheckGate.Admission.Entered permit =
             (CredentialCheckGate.Admission.Entered) entry) {
      return confirmAdmitted(tenant, subject, attempt, enrolmentToken, code);
    }
  }

  /** The confirmation of an admitted attempt; reports to the path exactly once. */
  private Result<TotpActivation, TotpEnrolmentError> confirmAdmitted(TenantId tenant,
                                                                     SubjectId subject,
                                                                     LoginAttemptContext attempt,
                                                                     SecretValue enrolmentToken,
                                                                     SecretValue code) {
    char[] presented = TotpServiceSupport.compact(code);
    try {
      Result<Boolean, String> allowed = TotpServiceSupport.judge(
          () -> eligibility.allows(tenant, subject), "TOTP for the account");
      if (allowed.isFailure()) {
        giveBack(attempt);
        return Result.failure(new TotpEnrolmentError.Unavailable());
      }
      if (!allowed.getOrThrow()) {
        // a role granted since the start; no guess, so nothing is counted
        giveBack(attempt);
        rejectEnrolment(tenant, subject,
            TotpEnrolmentRejected.Reason.NOT_ALLOWED, attempt.sessionId());
        return Result.failure(new TotpEnrolmentError.NotAllowedForAccount());
      }
      TokenOwner owner = TotpServiceSupport.ownerOf(tenant, subject);
      Result<TotpEnrolmentRecord, RedeemRefusal<TotpEnrolmentRecord>> pending =
          tokens.validate(tenant, enrolmentToken);
      if (pending instanceof Result.Failure<TotpEnrolmentRecord,
          RedeemRefusal<TotpEnrolmentRecord>> invalid) {
        return refuseEnrolment(tenant, subject, reasonOf(invalid.error()), attempt);
      }
      TotpEnrolmentRecord record = pending.getOrThrow();
      if (!record.owner().equals(owner)) {
        // another account's enrolment is unknown to this one
        return refuseEnrolment(tenant, subject,
            TotpEnrolmentRejected.Reason.ENROLMENT_UNKNOWN, attempt);
      }
      byte[] associatedData = TotpCredentialRecord.associatedData(tenant, subject,
          record.credentialId());
      Result<byte[], TotpCipherFailure> opened = cipher.open(record.sealed(), associatedData);
      if (opened instanceof Result.Failure<byte[], TotpCipherFailure> failed) {
        logger().warn("totp/enrolment-secret-unreadable: {}", failed.error().code());
        giveBack(attempt);
        return Result.failure(new TotpEnrolmentError.Unavailable());
      }
      byte[] secret = opened.getOrThrow();
      Instant now = clock.instant();
      Result<TotpMatch, TotpRejection> checked;
      try {
        checked = new TotpVerifier(record.parameters(parameters.window()), clock)
            .verifyAt(secret, CharBuffer.wrap(presented), TotpVerifier.NO_ACCEPTED_STEP, now);
      } finally {
        Arrays.fill(secret, (byte) 0);
      }
      if (checked instanceof Result.Failure<TotpMatch, TotpRejection> rejected) {
        TotpEnrolmentRejected.Reason reason =
            rejected.error() instanceof TotpRejection.Malformed
                ? TotpEnrolmentRejected.Reason.MALFORMED
                : TotpEnrolmentRejected.Reason.CODE_INVALID;
        refuseEnrolment(tenant, subject, reason, attempt);
        return Result.failure(new TotpEnrolmentError.CodeRejected());
      }
      return activate(tenant, subject, attempt, enrolmentToken, record, checked.getOrThrow(),
          now);
    } catch (RuntimeException confirmFailure) {
      logger().warn("totp/enrolment-confirm-failed: the enrolment could not be confirmed: {}",
          confirmFailure.getClass().getName());
      giveBack(attempt);
      return Result.failure(new TotpEnrolmentError.Unavailable());
    } finally {
      Arrays.fill(presented, '\0');
    }
  }

  /**
   * Consumes the enrolment token, reports to the path and activates the credential - unless a
   * removal of the store ran after the token was claimed (RF09): the removal epoch is read before
   * the claim and the activation is conditional on it, so that an administrator's reset or a
   * removal by the holder that overlaps the confirmation is never overtaken by the new credential.
   * A reset retires the open enrolments before it removes the credential; a reset that comes
   * before the claim therefore makes the claim fail, and one that comes after it raises the epoch.
   */
  private Result<TotpActivation, TotpEnrolmentError> activate(TenantId tenant, SubjectId subject,
                                                              LoginAttemptContext attempt,
                                                              SecretValue enrolmentToken,
                                                              TotpEnrolmentRecord record,
                                                              TotpMatch match, Instant now) {
    // read before the claim: a removal after this point refuses the activation below
    long removalEpoch;
    try {
      removalEpoch = credentials.removalEpoch();
    } catch (RuntimeException storeFailure) {
      logger().warn("totp/store-failed: the removal epoch could not be read: {}",
          storeFailure.getClass().getName());
      giveBack(attempt);
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    Result<TotpEnrolmentRecord, RedeemRefusal<TotpEnrolmentRecord>> claimed =
        tokens.redeem(tenant, enrolmentToken, record::equals);
    if (claimed instanceof Result.Failure<TotpEnrolmentRecord,
        RedeemRefusal<TotpEnrolmentRecord>> lost) {
      // a concurrent confirmation consumed it, or a new start retired it
      return refuseEnrolment(tenant, subject, reasonOf(lost.error()), attempt);
    }
    SignInPathDecision confirmed;
    try {
      confirmed = paths.confirmSuccess(SignInPath.TOTP, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("totp/confirm-failed: the enrolment is refused: {}",
          counterFailure.getClass().getName());
      giveBack(attempt);
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    // the enrolment token is consumed either way: a refusal here fails closed
    switch (confirmed) {
      case SignInPathDecision.LockedOut lockedOut -> {
        rejectEnrolment(tenant, subject,
            TotpEnrolmentRejected.Reason.THROTTLED, attempt.sessionId());
        return Result.failure(new TotpEnrolmentError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused refused -> {
        rejectEnrolment(tenant, subject, TotpEnrolmentRejected.Reason.ACCOUNT_REFUSED,
            attempt.sessionId());
        return Result.failure(new TotpEnrolmentError.NotAllowedForAccount());
      }
      case SignInPathDecision.AccountUndecidable undecidable -> {
        return Result.failure(new TotpEnrolmentError.Unavailable());
      }
      case SignInPathDecision.Admitted admitted -> {
        // the credential may be activated
      }
    }
    // best effort: the store does not report what it replaced, so a concurrent activation between
    // the two calls can make the flag stale; it steers the audit and the listener only (a removal
    // in between refuses the activation through the removal epoch)
    boolean replacing;
    Result<TotpCredentialRecord, TotpStoreRefusal> stored;
    try {
      replacing = credentials.find(tenant, subject).isPresent();
      stored = credentials.activateIfNotRemovedSince(TotpCredentialRecord.activated(tenant,
          subject, record.credentialId(), record.parameters(0), record.sealed(), match.step(),
          now), removalEpoch);
    } catch (RuntimeException storeFailure) {
      // reported to the path already; the token is consumed and the holder starts again
      logger().warn("totp/activation-failed: {}", storeFailure.getClass().getName());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (stored instanceof Result.Failure<TotpCredentialRecord, TotpStoreRefusal> refused) {
      if (refused.error() instanceof TotpStoreRefusal.Stale) {
        // RF09: a reset or a removal ran since the claim; the enrolment is void, the holder
        // starts again. Not counted: the code was right and is reported to the path already.
        rejectEnrolment(tenant, subject, TotpEnrolmentRejected.Reason.REMOVED_DURING_CONFIRMATION,
            attempt.sessionId());
        return Result.failure(new TotpEnrolmentError.EnrolmentInvalid());
      }
      logger().warn("totp/activation-refused: {}", refused.error().code());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    TotpServiceSupport.publish(audit, tenant, new TotpEnrolled(
        now, subject.value(), record.algorithm(),
        record.digits(), replacing, attempt.sessionId()));
    if (replacing && !notifyListener(tenant, subject, now)) {
      // the new credential is active and stays so; the holder is told of success, the operator
      // by the ERROR line (SC009-D2)
      logger().error("totp/replacement-revocation-failed: the TOTP of subject '{}' was "
          + "replaced, but the sessions and tokens obtained with the old one could not be "
          + "revoked; reset the account's TOTP or end its sessions",
          LogFieldScrubber.scrub(subject.value()));
    }
    return Result.success(new TotpActivation(tenant, subject, record.credentialId(), replacing,
        now));
  }

  /**
   * Removes the account's TOTP credential at the holder's request. Needs a fresh second factor
   * ({@link #withSecondFactorProof}) and an account that meets its rule without TOTP
   * ({@link TotpEligibility#mayRemove}). Pending enrolments are retired first, so that none can
   * be confirmed after the removal, and a confirmation whose token was consumed before the removal
   * is not activated after it (removal epoch of the {@link TotpCredentialStore}); a refusal by
   * the rule or for a missing proof is audited ({@link TotpEnrolmentRejected}); a removal calls
   * the change listener ({@link #withChangeListener}).
   *
   * @param tenant       the tenant of the subject bound to the session; non-null
   * @param subject      the subject bound to the session; non-null
   * @param freshSession the session that must hold the fresh proof; non-null
   * @return {@code true} once removed; or {@link TotpEnrolmentError.NotEnrolled},
   *     {@link TotpEnrolmentError.RemovalRefused}, {@link TotpEnrolmentError.FreshProofRequired}
   *     or {@link TotpEnrolmentError.Unavailable}
   */
  public Result<Boolean, TotpEnrolmentError> remove(TenantId tenant, SubjectId subject,
                                                    SessionId freshSession) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(freshSession, "freshSession");
    try {
      if (credentials.find(tenant, subject).isEmpty()) {
        return Result.failure(new TotpEnrolmentError.NotEnrolled());
      }
    } catch (RuntimeException storeFailure) {
      logger().warn("totp/store-failed: the credential could not be read: {}",
          storeFailure.getClass().getName());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    Result<Boolean, String> removable = TotpServiceSupport.judge(
        () -> eligibility.mayRemove(tenant, subject), "the removal of TOTP");
    if (removable.isFailure()) {
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (!removable.getOrThrow()) {
      rejectEnrolment(tenant, subject,
          TotpEnrolmentRejected.Reason.REMOVAL_REFUSED, freshSession.value());
      return Result.failure(new TotpEnrolmentError.RemovalRefused());
    }
    StepUpCheck check;
    try {
      check = stepUp.check(freshSession, tenant, subject, secondFactorProof);
    } catch (RuntimeException stepUpFailure) {
      logger().warn("totp/removal-check-failed: the fresh proof could not be checked: {}",
          stepUpFailure.getClass().getName());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (!(check instanceof StepUpCheck.Satisfied)) {
      rejectEnrolment(tenant, subject, TotpEnrolmentRejected.Reason.FRESH_PROOF_MISSING,
          freshSession.value());
      return Result.failure(new TotpEnrolmentError.FreshProofRequired(secondFactorProof));
    }
    boolean removed;
    try {
      tokens.retireOpen(TotpServiceSupport.ownerOf(tenant, subject));
      removed = credentials.remove(tenant, subject);
    } catch (RuntimeException storeFailure) {
      logger().warn("totp/removal-failed: {}", storeFailure.getClass().getName());
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    if (!removed) {
      return Result.failure(new TotpEnrolmentError.NotEnrolled());
    }
    Instant at = clock.instant();
    TotpServiceSupport.publish(audit, tenant, new TotpReset(at, subject.value(),
        subject.value(), HOLDER_REMOVAL_REASON, freshSession.value()));
    if (!notifyListener(tenant, subject, at)) {
      // SC009-D2: a listener that reports a failed revocation fails the removal; the credential
      // stays removed, so that the lost phone no longer signs in
      logger().error("totp/removal-incomplete: the TOTP of subject '{}' was removed, but the "
              + "sessions and tokens obtained with it could not be revoked",
          LogFieldScrubber.scrub(subject.value()));
      return Result.failure(new TotpEnrolmentError.Unavailable());
    }
    return Result.success(Boolean.TRUE);
  }

  /**
   * Informs the change listener.
   *
   * @return {@code false} when the subject has no user name or the listener threw - logged
   */
  private boolean notifyListener(TenantId tenant, SubjectId subject, Instant at) {
    try {
      String username = usernameResolver.apply(tenant, subject);
      if (username == null || username.isBlank()) {
        logger().warn("totp/change-listener-skipped: no user name for subject '{}'",
            LogFieldScrubber.scrub(subject.value()));
        return false;
      }
      changeListener.credentialChanged(tenant, username,
          CredentialChangeListener.Cause.TOTP_RESET, at);
      return true;
    } catch (RuntimeException listenerFailure) {
      logger().warn("totp/change-listener-failed: {}", listenerFailure.getClass().getName());
      return false;
    }
  }

  private static TotpEnrolmentRejected.Reason reasonOf(
      RedeemRefusal<TotpEnrolmentRecord> refusal) {
    return switch (refusal) {
      case RedeemRefusal.Malformed<TotpEnrolmentRecord> malformed ->
          TotpEnrolmentRejected.Reason.MALFORMED;
      case RedeemRefusal.Expired<TotpEnrolmentRecord> expired ->
          TotpEnrolmentRejected.Reason.ENROLMENT_EXPIRED;
      case RedeemRefusal.AlreadyUsed<TotpEnrolmentRecord> used ->
          TotpEnrolmentRejected.Reason.ENROLMENT_ALREADY_USED;
      default -> TotpEnrolmentRejected.Reason.ENROLMENT_UNKNOWN;
    };
  }

  /** Counts a refused confirmation on the path, audits it and answers {@code EnrolmentInvalid}. */
  private Result<TotpActivation, TotpEnrolmentError> refuseEnrolment(TenantId tenant,
      SubjectId subject, TotpEnrolmentRejected.Reason reason, LoginAttemptContext attempt) {
    try {
      paths.recordFailure(SignInPath.TOTP, attempt,
          FAILURE_REASON_PREFIX + reason.name().toLowerCase(Locale.ROOT).replace('_', ' '));
    } catch (RuntimeException counterFailure) {
      logger().warn("totp/counter-failed: the failure could not be counted: {}",
          counterFailure.getClass().getName());
    }
    rejectEnrolment(tenant, subject, reason, attempt.sessionId());
    return Result.failure(new TotpEnrolmentError.EnrolmentInvalid());
  }

  private void rejectEnrolment(TenantId tenant, SubjectId subject,
                               TotpEnrolmentRejected.Reason reason, String sessionRef) {
    TotpServiceSupport.publish(audit, tenant, new TotpEnrolmentRejected(
        clock.instant(), subject.value(),
        reason, sessionRef));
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
