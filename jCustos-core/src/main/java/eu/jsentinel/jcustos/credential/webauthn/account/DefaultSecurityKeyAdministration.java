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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.EnrolmentLinkIssued;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.SecurityKeysReset;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.token.single.IssueRefusal;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenService;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link SecurityKeyAdministration} over the stores of a {@link DefaultSecurityKeyAccountService}
 * (00.86.00, S6; Architecture-WebAuthn 4.5, 5.6, 5.8).
 *
 * <p>The administration shares the account service's stores, RP ID, rule evaluation, clock,
 * audit sink and {@link CredentialChangeListener}. A reset depends on that listener to end the
 * account's sessions, remember-me and refresh tokens (Architecture 5.8 step 2): configure the
 * account service with a {@code RevokingCredentialChangeListener} over the
 * {@code JCustosVersionStore}, built with {@code failClosed()}
 * ({@link DefaultSecurityKeyAccountService#withChangeListener}).
 * <strong>Without a configured listener every reset is refused</strong> with
 * {@link KeyAdministrationError.Unavailable} before anything changes ({@link #revokesSessions()};
 * RF01 of 00.86.00) - as an emergency link is refused by an {@code EnrolmentLinkRedemption}
 * without one. The construction logs {@code webauthn/admin-reset-unavailable} (WARN) for such an
 * administration, and {@code webauthn/admin-reset-not-fail-closed} (INFO) for a
 * {@code RevokingCredentialChangeListener} without {@code failClosed()}. The removal of one key,
 * the overview and the enrolment link alone do not need the listener.</p>
 *
 * <p><strong>What the reset can guarantee.</strong> It sees a failed revocation only when the
 * listener throws. A listener that swallows its own failures - a
 * {@code RevokingCredentialChangeListener} without {@code failClosed()}, which logs a failing
 * version store and returns normally - or one that revokes nothing, such as
 * {@link CredentialChangeListener#noop()}, lets the reset complete although sessions survive;
 * {@link #revokesSessions()} only tells that a listener is configured.</p>
 *
 * <p>Every change runs in this order, and a refusal by one of the checks changes nothing:</p>
 * <ol>
 *   <li>the four-eyes rule ({@link SecurityKeyAdminAction#concernsOwnAccount}) - a refusal is
 *       logged as {@code webauthn/admin-self-action-refused} and audited as {@link AccessDenied}
 *       with the administrator, route {@link #AUDIT_ROUTE} and that code as reason;</li>
 *   <li>the administrator's fresh proof ({@link #DEFAULT_FRESH_PROOF}: a security key with user
 *       verification of the last five minutes, Architecture 4.5);</li>
 *   <li>for a reset and an enrolment link, the account's existence when an
 *       {@link AccountExistence} check is configured ({@link #withAccountExistence});</li>
 *   <li>the change itself.</li>
 * </ol>
 *
 * <p><strong>Recovery codes.</strong> A reset retires the account's open recovery codes
 * (Architecture 5.8 step 2), so that the password and an old code no longer sign in after a loss
 * or compromise. There is deliberately no default: the public constructor takes the
 * {@link RecoveryCodeService}, and an application that issues no recovery codes says so with
 * {@link #withoutRecoveryCodes}.</p>
 *
 * <p><strong>Reset</strong> ({@link #resetKeys}, Architecture 5.8): check that the change
 * listener can be told (configured, and the subject has a user name) - otherwise the reset is
 * refused before anything changes; issue the enrolment link (a full link store refuses the
 * reset before anything is removed); retire the open recovery codes; remove every key; and only
 * then end the account's sessions - the change listener is told with
 * {@link CredentialChangeListener.Cause#SECURITY_KEYS_RESET} (a
 * {@code RevokingCredentialChangeListener} raises the security version and revokes remember-me
 * and refresh tokens), and the step-up assurances of all the account's sessions are removed
 * ({@link StepUpService#removeAllFor}), so that no earlier key proof still satisfies a step-up.
 * The revocation comes after the removal on purpose, as for an emergency link: a sign-in or a
 * key proof that a key completes while it still exists - during the reset - captures the old
 * security version or leaves an assurance that the revocation then retires; revoking first
 * would let such a session, and the tokens issued to it, survive the reset.</p>
 *
 * <p><strong>Issuance in flight</strong> (SC048, since 00.87.00, CWE-362, CWE-367): a request of
 * the session being cut off may still be running when the reset starts. After the keys are
 * removed the reset removes the account's step-up assurances and retires the open recovery codes
 * a second time; {@link DefaultRecoveryCodeService#regenerate} checks the fresh proof again
 * after it stored a generation and retires it when the proof is gone, so no generation of such a
 * request survives the reset. A registration whose ceremony was opened before the removal is
 * refused when it finishes, because the key store's
 * {@linkplain eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore#removalEpoch()
 * removal epoch} moved on ({@code CeremonyError.KeysReset}). The final removal of the
 * assurances after the listener stays: another second factor, such as TOTP, may record a new
 * assurance in between - a holder of that factor is outside what a reset of the security keys
 * can cut off.</p>
 *
 * <p>When retiring or removing fails, or the listener throws, or the assurances cannot be
 * removed, the new link is withdrawn and the reset reports
 * {@link KeyAdministrationError.Unavailable}. This is not a rollback: recovery codes already
 * retired stay retired, keys already removed stay removed (a key store that failed half-way may
 * have removed some), and sessions and tokens already revoked stay revoked - all leave the
 * account no weaker than before, and repeating the reset completes it; a failure after the
 * removal is logged as {@code webauthn/admin-reset-incomplete} (ERROR). The removal is audited
 * as {@link SecurityKeysReset} as soon as the key store has removed the keys - also when the
 * revocation then fails, so that the removed keys are traceable; a completed reset is audited as
 * {@link EnrolmentLinkIssued} as well, both with the administrator as actor and the
 * administrator's session. The account's password, its status and the account state
 * ({@code passwordSignInDisabled}, deadlines) are left alone: a passwordless account is reached
 * again through the link alone (open point 10).</p>
 *
 * <p><strong>Removal of one key</strong> ({@link #removeKey}) applies the rules of the
 * self-service ({@link DefaultSecurityKeyAccountService#remove}) - the last key of a requirement
 * and the last key of a passwordless account are refused, a removal that leaves the account
 * short starts the replacement period - with the administrator's fresh proof instead of the
 * holder's, and audits {@code SecurityKeyRemoved} with the administrator and the reason.</p>
 *
 * <p>Immutable and thread-safe as far as the stores are; the {@code with…} methods return a
 * configured copy.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class DefaultSecurityKeyAdministration implements SecurityKeyAdministration,
    HasLogger {

  /** Reason of {@link #DEFAULT_FRESH_PROOF}. */
  public static final String FRESH_PROOF_REASON =
      "Confirmation with a security key required to administer security keys";

  /**
   * The fresh proof an administrator needs by default: a security key with user verification of
   * the last five minutes (Architecture 4.5: "frischer Schlüssel-Nachweis").
   */
  public static final StepUpRequirement DEFAULT_FRESH_PROOF =
      StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE, FRESH_PROOF_REASON);

  /** The route the administrator's step-up is audited with. */
  public static final String STEP_UP_ROUTE = "security-key-administration";

  /**
   * The route of the {@link AccessDenied} record that audits a change refused by the four-eyes
   * rule; its reason is {@link KeyAdministrationError#SELF_ACTION_REFUSED}.
   */
  public static final String AUDIT_ROUTE = "security-key-administration";

  /** The longest lifetime {@link #withEnrolmentLinkLifetime} accepts: seven days. */
  public static final Duration MAX_ENROLMENT_LINK_LIFETIME = Duration.ofDays(7);

  private final DefaultSecurityKeyAccountService accounts;
  private final StepUpService stepUp;
  private final EnrolmentLinkStore links;
  /** The recovery codes a reset retires; {@code null} only after {@link #withoutRecoveryCodes}. */
  private final RecoveryCodeService recoveryCodes;
  private final StepUpRequirement freshProof;
  private final Duration linkLifetime;
  /** The existence check before a link is issued; {@code null} when none is configured. */
  private final AccountExistence accountExistence;

  /**
   * An administration with {@link #DEFAULT_FRESH_PROOF} and links of
   * {@link EnrolmentLinkStore#DEFAULT_ADMIN_RESET_TTL} (24 hours) whose reset retires the
   * account's open recovery codes.
   *
   * @param accounts      the account service whose stores, RP ID, rules, clock, audit sink and
   *                      change listener the administration uses; non-null - a reset needs its
   *                      change listener ({@link #revokesSessions()})
   * @param stepUp        checks and records the administrator's fresh proof, and removes the
   *                      assurances of a reset account; non-null
   * @param links         the enrolment links; non-null
   * @param recoveryCodes the recovery codes a reset retires (Architecture 5.8 step 2); non-null -
   *                      an application without recovery codes uses
   *                      {@link #withoutRecoveryCodes} instead
   */
  public DefaultSecurityKeyAdministration(DefaultSecurityKeyAccountService accounts,
                                          StepUpService stepUp, EnrolmentLinkStore links,
                                          RecoveryCodeService recoveryCodes) {
    this(accounts, stepUp, links,
        Objects.requireNonNull(recoveryCodes, "recoveryCodes must not be null"),
        DEFAULT_FRESH_PROOF, EnrolmentLinkStore.DEFAULT_ADMIN_RESET_TTL, null);
    reportResetWiring();
  }

  private DefaultSecurityKeyAdministration(DefaultSecurityKeyAccountService accounts,
                                           StepUpService stepUp, EnrolmentLinkStore links,
                                           RecoveryCodeService recoveryCodes,
                                           StepUpRequirement freshProof, Duration linkLifetime,
                                           AccountExistence accountExistence) {
    this.accounts = Objects.requireNonNull(accounts, "accounts must not be null");
    this.stepUp = Objects.requireNonNull(stepUp, "stepUp must not be null");
    this.links = Objects.requireNonNull(links, "links must not be null");
    this.recoveryCodes = recoveryCodes;
    this.freshProof = requireSecondFactor(freshProof);
    this.linkLifetime = requireLifetime(linkLifetime);
    this.accountExistence = accountExistence;
  }

  /**
   * An administration for an application that issues <em>no</em> recovery codes: its reset has
   * no codes to retire. The explicit opt-out of the recovery-code argument of the public
   * constructor - an application that does issue codes passes its {@link RecoveryCodeService}
   * there, or the codes of a reset account stay valid.
   *
   * @param accounts the account service; non-null
   * @param stepUp   checks and records the administrator's fresh proof; non-null
   * @param links    the enrolment links; non-null
   * @return the administration, with {@link #DEFAULT_FRESH_PROOF} and links of 24 hours
   */
  public static DefaultSecurityKeyAdministration withoutRecoveryCodes(
      DefaultSecurityKeyAccountService accounts, StepUpService stepUp, EnrolmentLinkStore links) {
    DefaultSecurityKeyAdministration administration = new DefaultSecurityKeyAdministration(
        accounts, stepUp, links, null, DEFAULT_FRESH_PROOF,
        EnrolmentLinkStore.DEFAULT_ADMIN_RESET_TTL, null);
    administration.reportResetWiring();
    return administration;
  }

  /**
   * Reports at construction - not first during an incident - that a reset cannot end the
   * account's sessions (RF01): {@code webauthn/admin-reset-unavailable} (WARN) without a change
   * listener, {@code webauthn/admin-reset-not-fail-closed} (INFO) for a
   * {@link RevokingCredentialChangeListener} that logs a failed step instead of throwing, and
   * {@code webauthn/admin-reset-session-records-kept} (INFO) for one without the session-record
   * step (SC047).
   */
  private void reportResetWiring() {
    if (!accounts.hasChangeListener()) {
      logger().warn("webauthn/admin-reset-unavailable: the account service has no change "
          + "listener (withChangeListener, usually a RevokingCredentialChangeListener built with "
          + "failClosed()); every reset of security keys will be refused as unavailable");
    } else if (accounts.changeListener() instanceof RevokingCredentialChangeListener revoking
        && (!revoking.failsClosed() || !revoking.endsSessions())) {
      logger().info("webauthn/admin-reset-not-fail-closed: the change listener logs a failed "
          + "revocation instead of reporting it, or has no version store; a reset may complete "
          + "while sessions survive - build the RevokingCredentialChangeListener with "
          + "versionStore(...) and failClosed(), and with sessions(...) where the sessions are "
          + "checked against the session store (REST)");
    } else if (accounts.changeListener() instanceof RevokingCredentialChangeListener revoking
        && !revoking.revokesSessionRecords()) {
      logger().info("webauthn/admin-reset-session-records-kept: the change listener raises the "
          + "security version but leaves the session records ACTIVE; a stack that checks its "
          + "sessions against the session store only (REST without a version filter) keeps them "
          + "- add sessions(subjectSessionRegistry) to the RevokingCredentialChangeListener "
          + "(SC047)");
    }
  }

  private static StepUpRequirement requireSecondFactor(StepUpRequirement requirement) {
    Objects.requireNonNull(requirement, "requirement must not be null");
    if (requirement.accepted().contains(ProofMethod.PASSWORD)
        || requirement.accepted().contains(ProofMethod.FEDERATED)
        || requirement.accepted().contains(ProofMethod.ENROLMENT_LINK)) {
      throw new IllegalArgumentException("the administration of security keys needs a second "
          + "factor, not a password, a federated sign-in or an enrolment link");
    }
    return requirement;
  }

  private static Duration requireLifetime(Duration lifetime) {
    Objects.requireNonNull(lifetime, "lifetime must not be null");
    if (lifetime.isNegative() || lifetime.isZero()
        || lifetime.compareTo(MAX_ENROLMENT_LINK_LIFETIME) > 0) {
      throw new IllegalArgumentException("an enrolment link lives longer than zero and at most "
          + MAX_ENROLMENT_LINK_LIFETIME);
    }
    return lifetime;
  }

  /**
   * The copy that issues a reset or an enrolment link only for an account that {@code check}
   * knows; an unknown one is refused with {@link KeyAdministrationError.UnknownAccount}, a check
   * that cannot answer with {@link KeyAdministrationError.Unavailable}. Without it any subject id
   * receives a link - the first enrolment of an account that exists only in the application's
   * user store included.
   *
   * @param check the application's answer; non-null
   * @return the configured copy
   */
  public DefaultSecurityKeyAdministration withAccountExistence(AccountExistence check) {
    return new DefaultSecurityKeyAdministration(accounts, stepUp, links, recoveryCodes,
        freshProof, linkLifetime, Objects.requireNonNull(check, "check must not be null"));
  }

  /**
   * @return whether a reset can run - {@code true} when the account service has a change
   *     listener ({@link DefaultSecurityKeyAccountService#withChangeListener}); without one every
   *     {@link #resetKeys} is refused with {@link KeyAdministrationError.Unavailable}. It tells
   *     that a listener is configured, not what it revokes: see the class comment for what the
   *     reset can guarantee
   */
  public boolean revokesSessions() {
    return accounts.hasChangeListener();
  }

  /**
   * @return whether a reset retires recovery codes - {@code false} only for an administration
   *     made with {@link #withoutRecoveryCodes}
   */
  public boolean retiresRecoveryCodes() {
    return recoveryCodes != null;
  }

  /**
   * The copy with another fresh proof of the administrator - for example
   * {@link StepUpRequirement#secondFactor(Duration)} where administrators use TOTP.
   *
   * @param requirement the requirement; must not accept the password, a federated sign-in or an
   *                    enrolment link; non-null
   * @return the configured copy
   * @throws IllegalArgumentException for a requirement that accepts one of them
   */
  public DefaultSecurityKeyAdministration withFreshProofRequirement(
      StepUpRequirement requirement) {
    return new DefaultSecurityKeyAdministration(accounts, stepUp, links, recoveryCodes,
        requirement, linkLifetime, accountExistence);
  }

  /**
   * The copy whose links live {@code lifetime} (open point 6: 24 hours by default).
   *
   * @param lifetime the lifetime; positive, at most {@link #MAX_ENROLMENT_LINK_LIFETIME}
   * @return the configured copy
   * @throws IllegalArgumentException for a lifetime out of range
   */
  public DefaultSecurityKeyAdministration withEnrolmentLinkLifetime(Duration lifetime) {
    return new DefaultSecurityKeyAdministration(accounts, stepUp, links, recoveryCodes,
        freshProof, lifetime, accountExistence);
  }

  /** @return the lifetime of the links this administration issues */
  public Duration enrolmentLinkLifetime() {
    return linkLifetime;
  }

  /** @return the RP ID whose keys the administration manages */
  public String rpId() {
    return accounts.rpId();
  }

  @Override
  public StepUpRequirement freshProofRequirement() {
    return freshProof;
  }

  // ---------------------------------------------------------------------------------------
  // overview

  @Override
  public Result<AccountKeyOverview, KeyAdministrationError> overview(TenantId tenant,
                                                                     SubjectId subject) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Result<AccountKeys, KeyChangeError> keys;
    List<EnrolmentLinkRecord> open;
    try {
      keys = accounts.myKeys(tenant, subject);
      open = links.openFor(tenant, subject);
    } catch (RuntimeException storeFailure) {
      return unavailable("the account could not be read", storeFailure);
    }
    if (keys instanceof Result.Failure<AccountKeys, KeyChangeError> failure) {
      logger().warn("webauthn/admin-unavailable: the keys could not be read: {}",
          failure.error().code());
      return Result.failure(new KeyAdministrationError.Unavailable());
    }
    Optional<Instant> linkExpiry = open.stream()
        .filter(record -> record.rpId().equals(accounts.rpId()))
        .map(EnrolmentLinkRecord::expiresAt)
        .max(Comparator.naturalOrder());
    return Result.success(new AccountKeyOverview(tenant, subject, keys.getOrThrow(), linkExpiry));
  }

  // ---------------------------------------------------------------------------------------
  // remove one key

  @Override
  public Result<KeyRemoved, KeyAdministrationError> removeKey(TenantId tenant, SubjectId subject,
                                                              CredentialId key,
                                                              SecurityKeyAdminAction action) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(action, "action must not be null");
    Optional<KeyAdministrationError> refused = admit(tenant, subject, action, "remove a key");
    if (refused.isPresent()) {
      return Result.failure(refused.get());
    }
    Result<KeyRemoved, KeyChangeError> removed = accounts.removeOnBehalf(tenant, subject, key,
        action.actor().value(), action.reason(), action.actorSession().value());
    if (removed instanceof Result.Failure<KeyRemoved, KeyChangeError> failure) {
      return Result.failure(switch (failure.error()) {
        case KeyChangeError.KeyNotFound ignored -> new KeyAdministrationError.KeyNotFound();
        case KeyChangeError.LastRequiredKey last ->
            new KeyAdministrationError.LastRequiredKey(last.compliantActive(), last.minimum());
        case KeyChangeError.LastPasswordlessKey ignored ->
            new KeyAdministrationError.LastPasswordlessKey();
        case KeyChangeError.InvalidLabel ignored -> new KeyAdministrationError.Unavailable();
        case KeyChangeError.FreshProofRequired ignored -> new KeyAdministrationError.Unavailable();
        case KeyChangeError.Unavailable ignored -> new KeyAdministrationError.Unavailable();
      });
    }
    logger().info("webauthn/admin-key-removed: administrator '{}' removed {} of subject '{}'",
        LogFieldScrubber.scrub(action.actor().value()), removed.getOrThrow().removed().keyRef(),
        LogFieldScrubber.scrub(subject.value()));
    return Result.success(removed.getOrThrow());
  }

  // ---------------------------------------------------------------------------------------
  // reset

  @Override
  public Result<KeysReset, KeyAdministrationError> resetKeys(TenantId tenant, SubjectId subject,
                                                             SecurityKeyAdminAction action) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(action, "action must not be null");
    Optional<KeyAdministrationError> refused = admit(tenant, subject, action, "reset the keys")
        .or(() -> requireKnown(tenant, subject))
        .or(() -> requireRevocation(tenant, subject));
    if (refused.isPresent()) {
      return Result.failure(refused.get());
    }
    // the link first: a full link store refuses the reset before any key is gone
    Result<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>, KeyAdministrationError> issued =
        issue(tenant, subject, action);
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>,
        KeyAdministrationError> notIssued) {
      return Result.failure(notIssued.error());
    }
    SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> link = issued.getOrThrow();
    Instant at = accounts.now();
    int retiredCodes;
    int removedKeys;
    // codes before keys: a failure in between leaves the codes retired, never a key-less account
    // with live codes; the link is withdrawn either way
    try {
      retiredCodes = recoveryCodes == null ? 0 : recoveryCodes.retireAll(tenant, subject);
      removedKeys = accounts.removeAllKeys(tenant, subject);
    } catch (RuntimeException storeFailure) {
      withdraw(tenant, subject, link);
      return unavailable("the keys could not be reset", storeFailure);
    }
    // SC048 (CWE-362, CWE-367): a request of the account's session admitted before or during
    // the reset must not leave codes behind. The assurances go first, so that a new generation
    // either lies before the second retirement and is retired by it, or lies after it and fails
    // the recovery-code service's check after its issue. The keys are protected by the removal
    // epoch of the key store, which the removal above raised. The keys are gone at this point,
    // so a failure here does not skip the audit and the revocation below: it fails the reset
    // after them, and repeating the reset completes it.
    String inFlightFailure = null;
    try {
      stepUp.removeAllFor(tenant, subject);
    } catch (RuntimeException storeFailure) {
      inFlightFailure = "the step-up assurances could not be removed ("
          + storeFailure.getClass().getName() + ")";
    }
    try {
      retiredCodes += recoveryCodes == null ? 0 : recoveryCodes.retireAll(tenant, subject);
    } catch (RuntimeException storeFailure) {
      if (inFlightFailure == null) {
        inFlightFailure = "the recovery codes issued during the reset could not be retired ("
            + storeFailure.getClass().getName() + ")";
      }
    }
    String session = action.actorSession().value();
    // the keys are gone: audited now, so that they stay traceable when the revocation fails
    accounts.publishAudit(tenant, new SecurityKeysReset(at, subject.value(),
        action.actor().value(), null, action.reason(), removedKeys, session));
    // the sessions last (RF01): a sign-in or key proof completed while a key still existed
    // captured the old security version or left an assurance - both are retired here; the
    // assurances once more, since another second factor (TOTP) may have recorded a new one
    if (!accounts.notifyChange(tenant, subject, at,
        CredentialChangeListener.Cause.SECURITY_KEYS_RESET)) {
      return incomplete(tenant, subject, link, action, removedKeys, "the sessions and tokens "
          + "could not be revoked");
    }
    if (inFlightFailure != null) {
      return incomplete(tenant, subject, link, action, removedKeys, inFlightFailure);
    }
    int removedAssurances;
    try {
      removedAssurances = stepUp.removeAllFor(tenant, subject);
    } catch (RuntimeException storeFailure) {
      return incomplete(tenant, subject, link, action, removedKeys, "the step-up assurances "
          + "could not be removed (" + storeFailure.getClass().getName() + ")");
    }
    publishIssued(tenant, subject, link.record(), action);
    logger().warn("webauthn/admin-keys-reset: administrator '{}' reset {} key(s) and {} "
            + "recovery code(s) of subject '{}', revoked its sessions and {} step-up "
            + "assurance(s); enrolment link {} until {}",
        LogFieldScrubber.scrub(action.actor().value()), removedKeys, retiredCodes,
        LogFieldScrubber.scrub(subject.value()), removedAssurances, link.record().lookupKey(),
        link.record().expiresAt());
    return Result.success(new KeysReset(tenant, subject, removedKeys, retiredCodes,
        linkOf(link), at));
  }

  /**
   * A reset whose keys are gone but whose revocation failed: the link is withdrawn and the reset
   * reports {@link KeyAdministrationError.Unavailable}; repeating it completes the revocation.
   */
  private Result<KeysReset, KeyAdministrationError> incomplete(
      TenantId tenant, SubjectId subject,
      SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> link, SecurityKeyAdminAction action,
      int removedKeys, String what) {
    withdraw(tenant, subject, link);
    logger().error("webauthn/admin-reset-incomplete: administrator '{}' removed {} key(s) of "
            + "subject '{}', but {}; the enrolment link is withdrawn - repeat the reset",
        LogFieldScrubber.scrub(action.actor().value()), removedKeys,
        LogFieldScrubber.scrub(subject.value()), what);
    return Result.failure(new KeyAdministrationError.Unavailable());
  }

  // ---------------------------------------------------------------------------------------
  // enrolment link alone

  @Override
  public Result<EnrolmentLink, KeyAdministrationError> issueEnrolmentLink(
      TenantId tenant, SubjectId subject, SecurityKeyAdminAction action) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(action, "action must not be null");
    Optional<KeyAdministrationError> refused = admit(tenant, subject, action,
        "issue an enrolment link").or(() -> requireKnown(tenant, subject));
    if (refused.isPresent()) {
      return Result.failure(refused.get());
    }
    Result<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>, KeyAdministrationError> issued =
        issue(tenant, subject, action);
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>,
        KeyAdministrationError> notIssued) {
      return Result.failure(notIssued.error());
    }
    SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> link = issued.getOrThrow();
    publishIssued(tenant, subject, link.record(), action);
    logger().info("webauthn/admin-enrolment-link-issued: administrator '{}' issued enrolment "
            + "link {} for subject '{}' until {}", LogFieldScrubber.scrub(action.actor().value()),
        link.record().lookupKey(), LogFieldScrubber.scrub(subject.value()),
        link.record().expiresAt());
    return Result.success(linkOf(link));
  }

  // ---------------------------------------------------------------------------------------
  // fresh proof

  @Override
  public Result<StepUpCheck, KeyAdministrationError> confirmFreshProof(SessionId session,
                                                                       TenantId actorTenant,
                                                                       SubjectId actor,
                                                                       AuthenticationProof proof) {
    Objects.requireNonNull(session, "session must not be null");
    Objects.requireNonNull(actorTenant, "actorTenant must not be null");
    Objects.requireNonNull(actor, "actor must not be null");
    Objects.requireNonNull(proof, "proof must not be null");
    Result<StepUpCheck, AssuranceStoreRefusal> completed;
    try {
      completed = stepUp.completeStepUp(session, actorTenant, actor, proof, freshProof,
          STEP_UP_ROUTE);
    } catch (RuntimeException stepUpFailure) {
      return unavailable("the fresh proof could not be recorded", stepUpFailure);
    }
    if (completed instanceof Result.Failure<StepUpCheck, AssuranceStoreRefusal> refused) {
      logger().warn("webauthn/admin-fresh-proof-not-recorded: {}", refused.error().code());
      return Result.failure(new KeyAdministrationError.Unavailable());
    }
    return Result.success(completed.getOrThrow());
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** The four-eyes rule, then the administrator's fresh proof; empty when both hold. */
  private Optional<KeyAdministrationError> admit(TenantId tenant, SubjectId subject,
                                                 SecurityKeyAdminAction action, String what) {
    if (action.concernsOwnAccount(tenant, subject)) {
      logger().warn("webauthn/admin-self-action-refused: administrator '{}' tried to {} of the "
          + "own account; another administrator does it (four-eyes rule)",
          LogFieldScrubber.scrub(action.actor().value()), what);
      accounts.publishAudit(tenant, new AccessDenied(accounts.now(), action.actor().value(),
          AUDIT_ROUTE, KeyAdministrationError.SELF_ACTION_REFUSED));
      return Optional.of(new KeyAdministrationError.SelfActionRefused());
    }
    StepUpCheck check;
    try {
      check = stepUp.check(action.actorSession(), action.actorTenant(), action.actor(),
          freshProof);
    } catch (RuntimeException stepUpFailure) {
      logger().warn("webauthn/admin-unavailable: the fresh proof could not be checked: {}",
          stepUpFailure.getClass().getName());
      return Optional.of(new KeyAdministrationError.Unavailable());
    }
    if (!(check instanceof StepUpCheck.Satisfied)) {
      logger().info("webauthn/admin-fresh-proof-required: administrator '{}' needs a fresh "
          + "proof to {}", LogFieldScrubber.scrub(action.actor().value()), what);
      return Optional.of(new KeyAdministrationError.FreshProofRequired(freshProof));
    }
    return Optional.empty();
  }

  /**
   * Empty when the account service's change listener can be told about the subject - configured
   * and a user name to tell it (RF01; Architecture 5.8 step 2); otherwise the reset is refused
   * before anything changes, as an emergency link is
   * ({@code EnrolmentLinkRedemption#redeemsEmergencyLinks}).
   */
  private Optional<KeyAdministrationError> requireRevocation(TenantId tenant,
                                                             SubjectId subject) {
    if (accounts.canNotify(tenant, subject)) {
      return Optional.empty();
    }
    logger().warn("webauthn/admin-unavailable: a reset is refused because the sessions and "
        + "tokens of subject '{}' cannot be revoked - no change listener (withChangeListener, "
        + "usually a RevokingCredentialChangeListener) or no user name",
        LogFieldScrubber.scrub(subject.value()));
    return Optional.of(new KeyAdministrationError.Unavailable());
  }

  /** Empty when no existence check is configured or the account exists. */
  private Optional<KeyAdministrationError> requireKnown(TenantId tenant, SubjectId subject) {
    if (accountExistence == null) {
      return Optional.empty();
    }
    Result<Boolean, String> known;
    try {
      known = accountExistence.exists(tenant, subject);
    } catch (RuntimeException checkFailure) {
      logger().warn("webauthn/admin-unavailable: the account could not be looked up: {}",
          checkFailure.getClass().getName());
      return Optional.of(new KeyAdministrationError.Unavailable());
    }
    if (known == null || known instanceof Result.Failure<Boolean, String>) {
      logger().warn("webauthn/admin-unavailable: the account could not be looked up");
      return Optional.of(new KeyAdministrationError.Unavailable());
    }
    if (!known.getOrThrow()) {
      logger().info("webauthn/admin-unknown-account: no enrolment link for the unknown subject "
          + "'{}'", LogFieldScrubber.scrub(subject.value()));
      return Optional.of(new KeyAdministrationError.UnknownAccount());
    }
    return Optional.empty();
  }

  private Result<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>, KeyAdministrationError>
      issue(TenantId tenant, SubjectId subject, SecurityKeyAdminAction action) {
    Result<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>, IssueRefusal> issued;
    try {
      issued = links.issue(tenant, subject, accounts.rpId(), EnrolmentLinkPurpose.ADMIN_RESET,
          Optional.of(action.actor()), linkLifetime);
    } catch (RuntimeException storeFailure) {
      return unavailable("the enrolment link could not be issued", storeFailure);
    }
    if (issued instanceof Result.Failure<SingleUseTokenService.IssuedToken<EnrolmentLinkRecord>,
        IssueRefusal> refused) {
      logger().warn("webauthn/admin-unavailable: the enrolment link was not issued: {}",
          refused.error().code());
      return Result.failure(new KeyAdministrationError.Unavailable());
    }
    return Result.success(issued.getOrThrow());
  }

  /** Withdraws the link of a reset that did not complete; the plain token is destroyed. */
  private void withdraw(TenantId tenant, SubjectId subject,
                        SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> link) {
    link.token().destroy();
    try {
      links.withdraw(tenant, subject);
    } catch (RuntimeException storeFailure) {
      logger().error("webauthn/admin-link-not-withdrawn: the enrolment link {} of an unfinished "
          + "reset stays open until {}: {}", link.record().lookupKey(),
          link.record().expiresAt(), storeFailure.getClass().getName());
    }
  }

  private void publishIssued(TenantId tenant, SubjectId subject, EnrolmentLinkRecord record,
                             SecurityKeyAdminAction action) {
    accounts.publishAudit(tenant, new EnrolmentLinkIssued(record.issuedAt(), subject.value(),
        record.reason(), record.lookupKey(), record.expiresAt(), action.actor().value(),
        action.actorSession().value()));
  }

  private static EnrolmentLink linkOf(SingleUseTokenService.IssuedToken<EnrolmentLinkRecord> link) {
    return new EnrolmentLink(link.token(), link.record().lookupKey(), link.record().expiresAt());
  }

  private <T> Result<T, KeyAdministrationError> unavailable(String what,
                                                            RuntimeException failure) {
    logger().warn("webauthn/admin-unavailable: {}: {}", what, failure.getClass().getName());
    return Result.failure(new KeyAdministrationError.Unavailable());
  }
}
