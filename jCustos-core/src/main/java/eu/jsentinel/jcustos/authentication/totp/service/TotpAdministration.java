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
import eu.jsentinel.jcustos.audit.TotpEnrolmentRejected;
import eu.jsentinel.jcustos.audit.TotpReset;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.OpaqueHashTokenFormat;
import eu.jsentinel.jcustos.credential.token.single.SiblingRule;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Administration of the TOTP credentials of other accounts (TOTP concept A.5 of 00.86.00): the
 * reset when a holder lost the app and has no recovery code left, or when the secret may have
 * leaked.
 *
 * <p>{@link #reset} retires the account's pending enrolments, removes its credential - which raises
 * the store's removal epoch, so that a confirmation already under way is not activated after the
 * reset ({@link TotpCredentialStore#activateIfNotRemovedSince}) - publishes
 * {@link TotpReset} with the administrator and the reason, and calls the
 * {@link CredentialChangeListener} with {@link CredentialChangeListener.Cause#TOTP_RESET} and the
 * tenant of the account ({@link CredentialChangeListener#credentialChanged(TenantId, String,
 * CredentialChangeListener.Cause, Instant)}, SC002), so that one administration may serve every
 * tenant: the listener ends the sessions and tokens of the tenant that was reset. The
 * default listener is {@link CredentialChangeListener#noop()}: the sessions, remember-me and
 * refresh tokens obtained with the lost factor are revoked only once
 * {@link #withChangeListener} names a {@code RevokingCredentialChangeListener} - an application
 * configures it. The holder enrols again after the next sign-in; while the rule demands a second
 * factor, the role withholding of 00.86.00 holds the roles back until then.</p>
 *
 * <p>A refused reset - the four-eyes rule, or no fresh proof of the administrator - is audited as
 * {@link TotpEnrolmentRejected} with {@link TotpEnrolmentRejected.Reason#RESET_SELF_REFUSED} or
 * {@link TotpEnrolmentRejected.Reason#RESET_FRESH_PROOF_MISSING} for the account concerned and
 * the administrator's session. Notifications to the holder are not sent by this service.</p>
 *
 * <p>Rules, as for security keys (Architecture 4.5, 5.8):</p>
 * <ul>
 *   <li>The caller has checked the permission {@value #PERMISSION}; this service does not see
 *       the administrator's permissions.</li>
 *   <li>The administrator's session holds a fresh proof of a second factor
 *       ({@link StepUpRequirement#secondFactor(java.time.Duration)}, five minutes; configurable
 *       with {@link #withFreshProofRequirement}).</li>
 *   <li>An administrator never resets their own credential (four-eyes rule).</li>
 *   <li>A reason is mandatory ({@link TotpAdminAction}).</li>
 * </ul>
 * Recovery codes are left alone: they belong to the account, not to the authenticator app, and
 * the security-key reset retires them where that is wanted.
 *
 * <p>Immutable and thread-safe; the {@code with…} methods return a configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpAdministration implements HasLogger {

  /**
   * The permission an adapter checks before it offers or calls {@link #reset} (working name of the
   * TOTP concept, A.5).
   */
  public static final String PERMISSION = "admin:second-factors";

  private final TotpCredentialStore credentials;
  private final SingleUseTokenStore<TotpEnrolmentRecord> enrolments;
  private final StepUpService stepUp;
  private final Clock clock;
  private final Supplier<JCustosAuditService> audit;
  private final CredentialChangeListener changeListener;
  private final BiFunction<TenantId, SubjectId, String> usernameResolver;
  private final StepUpRequirement freshProof;
  private final SingleUseTokenService<TotpEnrolmentRecord> tokens;

  /**
   * An administration with the default fresh-proof requirement, no change listener, the subject
   * id as user name, the UTC system clock and the registered audit service
   * ({@link JCustosServiceResolver#securityAuditService()}).
   *
   * @param credentials the active TOTP credentials; non-null
   * @param enrolments  the pending enrolments; non-null
   * @param stepUp      checks the administrator's fresh proof; non-null
   */
  public TotpAdministration(TotpCredentialStore credentials,
                            SingleUseTokenStore<TotpEnrolmentRecord> enrolments,
                            StepUpService stepUp) {
    this(credentials, enrolments, stepUp, Clock.systemUTC(),
        JCustosServiceResolver::securityAuditService, CredentialChangeListener.noop(),
        (tenant, subject) -> subject.value(), StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE));
  }

  private TotpAdministration(TotpCredentialStore credentials,
                             SingleUseTokenStore<TotpEnrolmentRecord> enrolments,
                             StepUpService stepUp, Clock clock,
                             Supplier<JCustosAuditService> audit,
                             CredentialChangeListener changeListener,
                             BiFunction<TenantId, SubjectId, String> usernameResolver,
                             StepUpRequirement freshProof) {
    this.credentials = Objects.requireNonNull(credentials, "credentials");
    this.enrolments = Objects.requireNonNull(enrolments, "enrolments");
    this.stepUp = Objects.requireNonNull(stepUp, "stepUp");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.audit = Objects.requireNonNull(audit, "audit");
    this.changeListener = Objects.requireNonNull(changeListener, "changeListener");
    this.usernameResolver = Objects.requireNonNull(usernameResolver, "usernameResolver");
    this.freshProof = Objects.requireNonNull(freshProof, "freshProof");
    // the format only reads tokens; the administration never issues or redeems one
    this.tokens = new SingleUseTokenService<>(enrolments, TokenPurpose.TOTP_ENROLMENT,
        SiblingRule.RETIRE_ON_ISSUE_AND_CLAIM,
        new OpaqueHashTokenFormat(new Sha256TokenHasher(), new SecureRandom()), clock);
  }

  private TotpAdministration copy(Clock newClock, Supplier<JCustosAuditService> newAudit,
                                  CredentialChangeListener newListener,
                                  BiFunction<TenantId, SubjectId, String> newResolver,
                                  StepUpRequirement newFreshProof) {
    return new TotpAdministration(credentials, enrolments, stepUp, newClock, newAudit,
        newListener, newResolver, newFreshProof);
  }

  /**
   * The copy with another time source.
   *
   * @param clock the time source; non-null
   * @return the configured copy
   */
  public TotpAdministration withClock(Clock clock) {
    return copy(clock, audit, changeListener, usernameResolver, freshProof);
  }

  /**
   * The copy that publishes to {@code auditService} instead of the registered audit service.
   *
   * @param auditService the audit sink; non-null
   * @return the configured copy
   */
  public TotpAdministration withAudit(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService");
    return copy(clock, () -> auditService, changeListener, usernameResolver, freshProof);
  }

  /**
   * The copy that informs {@code listener} after every reset - usually a
   * {@code RevokingCredentialChangeListener}, without which a reset revokes no session or token.
   *
   * @param listener the listener; non-null
   * @return the configured copy
   */
  public TotpAdministration withChangeListener(CredentialChangeListener listener) {
    return copy(clock, audit, listener, usernameResolver, freshProof);
  }

  /**
   * The copy that maps the subject to the user name the change listener receives; the default is
   * {@link SubjectId#value()}.
   *
   * @param resolver the mapping; non-null
   * @return the configured copy
   */
  public TotpAdministration withUsernameResolver(Function<SubjectId, String> resolver) {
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
  public TotpAdministration withUsernameResolver(
      BiFunction<TenantId, SubjectId, String> resolver) {
    return copy(clock, audit, changeListener, Objects.requireNonNull(resolver, "resolver"),
        freshProof);
  }

  /**
   * The copy with another fresh proof the administrator needs - for example
   * {@link StepUpRequirement#securityKey(java.time.Duration)} where administrators hold keys.
   *
   * @param requirement the requirement; non-null
   * @return the configured copy
   */
  public TotpAdministration withFreshProofRequirement(StepUpRequirement requirement) {
    return copy(clock, audit, changeListener, usernameResolver, requirement);
  }

  /** @return the fresh proof the administrator needs */
  public StepUpRequirement freshProofRequirement() {
    return freshProof;
  }

  /**
   * What the administration view shows of an account's credential.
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
   * Resets the TOTP credential of an account.
   *
   * @param tenant  the tenant of the account; non-null
   * @param subject the account; non-null
   * @param action  the administrator, the reason and the administrator's session; non-null
   * @return the outcome; or {@link TotpAdministrationError.SelfResetRefused},
   *     {@link TotpAdministrationError.FreshProofRequired},
   *     {@link TotpAdministrationError.NotEnrolled} or
   *     {@link TotpAdministrationError.Unavailable}
   */
  public Result<TotpResetOutcome, TotpAdministrationError> reset(TenantId tenant,
                                                                 SubjectId subject,
                                                                 TotpAdminAction action) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(action, "action");
    if (action.actorTenant().equals(tenant) && action.actor().equals(subject)) {
      refuse(subject, TotpEnrolmentRejected.Reason.RESET_SELF_REFUSED, action);
      return Result.failure(new TotpAdministrationError.SelfResetRefused());
    }
    StepUpCheck check;
    try {
      check = stepUp.check(action.actorSession(), action.actorTenant(), action.actor(),
          freshProof);
    } catch (RuntimeException stepUpFailure) {
      logger().warn("totp/admin-check-failed: the fresh proof could not be checked: {}",
          stepUpFailure.getClass().getName());
      return Result.failure(new TotpAdministrationError.Unavailable());
    }
    if (!(check instanceof StepUpCheck.Satisfied)) {
      refuse(subject, TotpEnrolmentRejected.Reason.RESET_FRESH_PROOF_MISSING, action);
      return Result.failure(new TotpAdministrationError.FreshProofRequired(freshProof));
    }
    boolean removed;
    int retired;
    try {
      // pending enrolments first, so that none is confirmed after the credential is gone; a
      // confirmation that consumed its token before this point is refused by the removal epoch
      // the store raises (RF09)
      retired = tokens.retireOpen(TotpServiceSupport.ownerOf(tenant, subject));
      removed = credentials.remove(tenant, subject);
    } catch (RuntimeException storeFailure) {
      logger().warn("totp/admin-reset-failed: {}", storeFailure.getClass().getName());
      return Result.failure(new TotpAdministrationError.Unavailable());
    }
    if (!removed && retired == 0) {
      return Result.failure(new TotpAdministrationError.NotEnrolled());
    }
    Instant at = clock.instant();
    TotpServiceSupport.publish(audit, new TotpReset(at, subject.value(), action.actor().value(),
        action.reason(), action.actorSession().value()));
    notifyListener(tenant, subject, at);
    return Result.success(new TotpResetOutcome(tenant, subject, removed, retired, at));
  }

  /** Audits a refused reset for the account concerned and the administrator's session. */
  private void refuse(SubjectId subject, TotpEnrolmentRejected.Reason reason,
                      TotpAdminAction action) {
    TotpServiceSupport.publish(audit, new TotpEnrolmentRejected(clock.instant(), subject.value(),
        reason, action.actorSession().value()));
  }

  /** SC002: the tenant of the account, not the administrator's, reaches the listener. */
  private void notifyListener(TenantId tenant, SubjectId subject, Instant at) {
    try {
      String username = usernameResolver.apply(tenant, subject);
      if (username == null || username.isBlank()) {
        logger().warn("totp/admin-reset-listener-skipped: no user name for subject '{}'",
            LogFieldScrubber.scrub(subject.value()));
        return;
      }
      changeListener.credentialChanged(tenant, username,
          CredentialChangeListener.Cause.TOTP_RESET, at);
    } catch (RuntimeException listenerFailure) {
      logger().warn("totp/admin-reset-listener-failed: {}",
          listenerFailure.getClass().getName());
    }
  }
}
