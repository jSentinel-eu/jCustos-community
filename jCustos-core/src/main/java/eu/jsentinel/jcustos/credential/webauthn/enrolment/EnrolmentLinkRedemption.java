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
import eu.jsentinel.jcustos.audit.EnrolmentLinkRedeemed;
import eu.jsentinel.jcustos.audit.EnrolmentLinkRejected;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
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
import java.util.function.Function;
import java.util.function.Supplier;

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
 * <p>The precise reason of a refusal is only in the audit trail and the log; the client sees
 * {@link EnrolmentRedemptionError.Rejected}, {@link EnrolmentRedemptionError.PasswordRequired},
 * {@link EnrolmentRedemptionError.Throttled} or {@link EnrolmentRedemptionError.Unavailable}. No
 * plain token, password or verifier is logged or audited; the selector is.</p>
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

  private final EnrolmentLinkStore links;
  private final SignInPathPolicies paths;
  private final SecurityKeyAccountStateStore accountStates;
  private final EnrolmentPasswordCheck passwords;
  private final String rpId;
  private final Clock clock;
  private final Supplier<JCustosAuditService> audit;
  private final CredentialChangeListener changeListener;
  private final Function<SubjectId, String> usernameResolver;
  /** Throttle asked before a presented link is checked; {@code null} when none is configured. */
  private final AbuseDetectionService abuseDetection;
  private final AbuseAttemptType abuseAttemptType;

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
        JCustosServiceResolver::securityAuditService, CredentialChangeListener.noop(),
        SubjectId::value, null, null);
  }

  private EnrolmentLinkRedemption(EnrolmentLinkStore links, SignInPathPolicies paths,
                                  SecurityKeyAccountStateStore accountStates,
                                  EnrolmentPasswordCheck passwords, String rpId, Clock clock,
                                  Supplier<JCustosAuditService> audit,
                                  CredentialChangeListener changeListener,
                                  Function<SubjectId, String> usernameResolver,
                                  AbuseDetectionService abuseDetection,
                                  AbuseAttemptType abuseAttemptType) {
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
  }

  /**
   * @param newClock the time source; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withClock(Clock newClock) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, newClock,
        audit, changeListener, usernameResolver, abuseDetection, abuseAttemptType);
  }

  /**
   * @param auditService receives the audit records; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService must not be null");
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        () -> auditService, changeListener, usernameResolver, abuseDetection, abuseAttemptType);
  }

  /**
   * @param listener informed of every redemption with
   *                 {@link CredentialChangeListener.Cause#SECURITY_KEYS_RESET} - usually a
   *                 {@code RevokingCredentialChangeListener}; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withChangeListener(CredentialChangeListener listener) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, listener, usernameResolver, abuseDetection, abuseAttemptType);
  }

  /**
   * @param resolver the user name of a subject - for the counters of the path and the change
   *                 listener; the default is {@link SubjectId#value()}; non-null
   * @return the configured copy
   */
  public EnrolmentLinkRedemption withUsernameResolver(Function<SubjectId, String> resolver) {
    return new EnrolmentLinkRedemption(links, paths, accountStates, passwords, rpId, clock,
        audit, changeListener, resolver, abuseDetection, abuseAttemptType);
  }

  /**
   * The copy that asks {@code abuseDetection} before a presented link is checked, with the
   * semantics of {@code SingleUseTokenService#withAbuseDetection}: the attempt is admitted as
   * {@code attemptType} with the client address and the tenant, without a user name (the link
   * is not known yet). {@link AbuseDecision.Block} and {@link AbuseDecision.RequireAdditionalCheck}
   * refuse with {@link EnrolmentRedemptionError.Throttled} before the store or the audit trail is
   * touched; {@link AbuseDecision.Delay} lets the attempt pass. Every admitted attempt is reported
   * back once - a refused link as a failure, a known one as a success.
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
        Objects.requireNonNull(attemptType, "attemptType must not be null"));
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
    Result<Boolean, String> required = passwordRequired(tenant, record.subject());
    if (required instanceof Result.Failure<Boolean, String> undecided) {
      logger().warn("webauthn/enrolment-unavailable: the password of the account cannot be "
          + "judged: {}", undecided.error());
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
    SubjectId subject = record.subject();
    String username = usernameResolver.apply(subject);
    if (username == null || username.isBlank()) {
      logger().warn("webauthn/enrolment-unavailable: no user name for subject '{}'",
          LogFieldScrubber.scrub(subject.value()));
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    LoginAttemptContext attempt =
        new LoginAttemptContext(username, clientAddress, sessionId, clock.instant());
    SignInPathDecision admission;
    try {
      admission = paths.admit(SignInPath.ENROLMENT_LINK, attempt, tenant, subject);
    } catch (RuntimeException counterFailure) {
      logger().warn("webauthn/enrolment-unavailable: the attempt could not be admitted: {}",
          counterFailure.getClass().getName());
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    Optional<EnrolmentRedemptionError> notAdmitted = judge(admission, record, sessionId);
    if (notAdmitted.isPresent()) {
      return Result.failure(notAdmitted.get());
    }
    // admitted: from here the reservation is reported exactly once
    Result<Boolean, String> required = passwordRequired(tenant, subject);
    if (required instanceof Result.Failure<Boolean, String> undecided) {
      logger().warn("webauthn/enrolment-unavailable: the password of the account cannot be "
          + "judged: {}", undecided.error());
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    if (required.getOrThrow()) {
      if (password.isEmpty() || password.get().length() == 0) {
        paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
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
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    if (redeemed instanceof Result.Failure<EnrolmentLinkRecord,
        RedeemRefusal<EnrolmentLinkRecord>> lost) {
      // a concurrent redemption took the link between the check and the claim
      paths.recordFailure(SignInPath.ENROLMENT_LINK, attempt, LINK_REJECTED_REASON);
      reject(lost.error(), sessionId);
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
      return Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    // the link is consumed either way: a redemption refused at this point fails closed
    Optional<EnrolmentRedemptionError> refusedLate = judge(confirmed, consumed, sessionId);
    if (refusedLate.isPresent()) {
      return Result.failure(refusedLate.get());
    }
    Instant at = clock.instant();
    publish(new EnrolmentLinkRedeemed(at, subject.value(), consumed.reason(),
        consumed.lookupKey(), sessionId));
    logger().info("webauthn/enrolment-link-redeemed: link {} of subject '{}' ({})",
        consumed.lookupKey(), LogFieldScrubber.scrub(subject.value()), consumed.reason());
    notifyListener(username, at);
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
      reject(refused.error(), sessionId);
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
  private Optional<EnrolmentRedemptionError> judge(SignInPathDecision decision,
                                                   EnrolmentLinkRecord record,
                                                   String sessionId) {
    return switch (decision) {
      case SignInPathDecision.Admitted ignored -> Optional.empty();
      case SignInPathDecision.LockedOut lockedOut -> {
        publish(new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
            record.lookupKey(), EnrolmentLinkRejected.Reason.THROTTLED, sessionId));
        yield Optional.of(new EnrolmentRedemptionError.Throttled(lockedOut.remaining()));
      }
      case SignInPathDecision.AccountRefused ignored -> {
        publish(new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
            record.lookupKey(), EnrolmentLinkRejected.Reason.ACCOUNT_REFUSED, sessionId));
        yield Optional.of(new EnrolmentRedemptionError.Rejected());
      }
      case SignInPathDecision.AccountUndecidable ignored ->
          Optional.of(new EnrolmentRedemptionError.Unavailable());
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
      return Optional.of(new EnrolmentRedemptionError.Unavailable());
    }
    if (entry instanceof CredentialCheckGate.Admission.Deferred deferred) {
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      publish(new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
          record.lookupKey(), EnrolmentLinkRejected.Reason.THROTTLED, sessionId));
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
      return Optional.of(new EnrolmentRedemptionError.Unavailable());
    }
    if (result instanceof CredentialVerificationResult.Verified) {
      return Optional.empty();
    }
    if (result instanceof CredentialVerificationResult.Failed failed
        && failed.publicFailureType() == PublicFailureType.TEMPORARILY_UNAVAILABLE) {
      // a shed verification is no failed attempt
      paths.abandonAttempt(SignInPath.ENROLMENT_LINK, attempt);
      return Optional.of(new EnrolmentRedemptionError.Unavailable());
    }
    paths.recordFailure(SignInPath.ENROLMENT_LINK, attempt, PASSWORD_REJECTED_REASON);
    publish(new EnrolmentLinkRejected(clock.instant(), record.subject().value(),
        record.lookupKey(), EnrolmentLinkRejected.Reason.PASSWORD_MISMATCH, sessionId));
    return Optional.of(new EnrolmentRedemptionError.Rejected());
  }

  private void reject(RedeemRefusal<EnrolmentLinkRecord> refusal, String sessionId) {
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
    publish(new EnrolmentLinkRejected(clock.instant(), subject, selector, reason, sessionId));
  }

  private void publish(AuditEvent event) {
    try {
      audit.get().publish(event);
    } catch (RuntimeException sinkFailure) {
      logger().warn("{} could not be audited: {}", event.getClass().getSimpleName(),
          sinkFailure.getClass().getName());
    }
  }

  private void notifyListener(String username, Instant at) {
    try {
      changeListener.credentialChanged(username,
          CredentialChangeListener.Cause.SECURITY_KEYS_RESET, at);
    } catch (RuntimeException listenerFailure) {
      logger().warn("webauthn/enrolment-listener-failed: {}",
          listenerFailure.getClass().getName());
    }
  }
}
