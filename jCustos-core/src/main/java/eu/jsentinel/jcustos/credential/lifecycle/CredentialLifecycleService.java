/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.lifecycle;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.CredentialStatusChanged;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;

import java.time.Clock;
import java.time.Instant;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Owns the lifecycle of stored credentials and the rules for moving
 * between {@link CredentialStatus} values.
 *
 * <h2>Decision side</h2>
 * <p>{@link #decide(CredentialStatus)} is a pure function: given a
 * stored status, returns the adapter-neutral
 * {@link CredentialLifecycleDecision}. No I/O, no audit.</p>
 *
 * <h2>Transition side</h2>
 * <p>{@link #transition(String, CredentialStatus, CredentialStatus, String)}
 * checks the configured state machine, calls
 * {@link CredentialStore#updateStatusIfCurrent} for the CAS, and
 * publishes {@link CredentialStatusChanged} on success. Disallowed
 * transitions throw {@link InvalidStatusTransitionException}
 * deterministically <em>before</em> touching the store
 * (CWE-284 / CWE-778).</p>
 *
 * <h2>Rotation proof (JS-SEC-161, CWE-284, CWE-620)</h2>
 * <p>The state machine alone cannot keep a compromised secret out:
 * {@code COMPROMISED -> ACTIVE} is not part of it (JS-SEC-076), but
 * {@code COMPROMISED -> DISABLED -> ACTIVE} and
 * {@code COMPROMISED -> MUST_CHANGE -> ACTIVE} are, and until 00.84.00 both
 * re-enabled the compromised secret without a change. A transition to
 * {@link CredentialStatus#ACTIVE} therefore reads the record first and is
 * refused with {@link InvalidStatusTransitionException.Reason#SECRET_ROTATION_REQUIRED}
 * while {@link CredentialRecord#secretRotationRequired()} holds - whichever
 * status it comes from. Only a password change or a consumed reset, which
 * write the new secret through {@link CredentialStore#replaceSecretIfUnchanged},
 * clear the requirement. The status update compares the whole record
 * ({@link CredentialStore#updateStatusIfUnchanged}), so the judgement and the
 * write concern the same version of it; since 00.87.00 (SL044, CWE-367) the
 * write of the new secret does the same, so a status this service sets while
 * a change or a reset is in flight refuses that write instead of having its
 * compromise marker cleared by it.</p>
 *
 * <p>With a store that does not keep the proof
 * ({@link CredentialStore#recordsSecretRotation()} is {@code false}) the
 * knowledge that a credential was compromised ends with the status
 * {@code COMPROMISED}. For such a store {@code COMPROMISED -> DISABLED} and
 * {@code COMPROMISED -> MUST_CHANGE} are refused with
 * {@link InvalidStatusTransitionException.Reason#ROTATION_NOT_RECORDED}; the
 * way out of {@code COMPROMISED} is the reset.</p>
 *
 * <h2>Revocation on shutdown (SB08, CWE-613, CWE-285)</h2>
 * <p>Writing a status does not by itself end what the account already holds:
 * refresh tokens, remember-me tokens and sessions stay valid until something
 * revokes them, and the password sign-in is the only path that reads the
 * status. A service configured with
 * {@link #withCredentialChangeListener(CredentialChangeListener)} therefore
 * calls the listener after every successful transition to
 * {@link CredentialStatus#DISABLED}, {@link CredentialStatus#LOCKED} or
 * {@link CredentialStatus#COMPROMISED}, with the matching
 * {@link CredentialChangeListener.Cause}.
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
 * raises the subject's security version and revokes its remember-me and
 * refresh tokens. Without a listener the service behaves as before 00.84.30,
 * and the caller revokes those artefacts itself.</p>
 *
 * <p><strong>Without a listener a status change revokes nothing</strong>
 * (SB20, CWE-613): a session, remember-me token or refresh token issued before
 * the account was disabled, locked or marked compromised stays valid until it
 * expires. An application that uses this service for incident response or
 * off-boarding wires
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
 * with the {@link eu.jsentinel.jcustos.session.JCustosVersionStore} of its
 * sessions and its token services.</p>
 *
 * <h2>Reset links (SB20, CWE-613, CWE-640)</h2>
 * <p>A service configured with {@link #withResetTokenStore(ResetTokenStore)}
 * retires every open reset link of the account after a successful transition
 * to {@link CredentialStatus#DISABLED} or {@link CredentialStatus#COMPROMISED}.
 * The reset service refuses a link while the account has one of those
 * statuses, but would accept it again after the account was re-enabled within
 * the lifetime of the link. Links survive one case: the move from
 * {@code RESET_PENDING} back to {@code COMPROMISED} of a credential that the
 * reset service took out of {@code COMPROMISED}
 * ({@link ResetTokenStore#statusBeforeReset} reports {@code COMPROMISED}). The
 * links open at that point were requested after the compromise was recorded -
 * they are the designed way out of it - and the reset service itself takes
 * that transition when the last of them lapses, so retiring there could
 * strand a link that a concurrent request has just stored. A
 * {@code RESET_PENDING} an administrator set on a usable account retires its
 * links like any other status. {@link CredentialStatus#LOCKED} keeps the
 * links: a temporary lock-out does not stop the owner from resetting the
 * password.</p>
 *
 * <p>The status is written before the links are retired, so a link that the
 * reset service stores in between escapes this retirement. The reset service
 * reads the status again after it stored a link and, since 00.84.30, retires
 * that link itself when the move retires links by the rule above
 * ({@code PasswordResetService.issue}, SB20, CWE-367).</p>
 *
 * <h2>Enrolment links (SC045, CWE-613, CWE-640)</h2>
 * <p>The enrolment links of the security keys ({@code ADMIN_RESET}, {@code EMERGENCY}) are
 * recovery artefacts as well; this service does not hold their store. The
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener} withdraws
 * them when it is built with
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener.Builder#enrolmentLinks
 * enrolmentLinks(...)} and wired with {@link #withCredentialChangeListener}: after every
 * successful transition to {@link CredentialStatus#DISABLED} or
 * {@link CredentialStatus#COMPROMISED} - without the {@code RESET_PENDING} exception of the
 * reset links. {@link CredentialStatus#LOCKED} keeps them, as it keeps the reset links
 * (decision SC045-D1). Without that step a link issued before the shutdown is redeemable again
 * once the account is enabled within its lifetime.</p>
 *
 * <p>Tenancy (SC181): transitions are addressed by user name; the service serves one tenant
 * per instance, like the {@link CredentialStore} it works on - see the section "Tenancy"
 * there.</p>
 */
public final class CredentialLifecycleService implements HasLogger {

  private static final Map<CredentialStatus, Set<CredentialStatus>> ALLOWED =
      buildAllowedTransitions();

  private final CredentialStore store;
  private final JCustosAuditService auditService;
  /** ER33 (CWE-778): a failing sink is reported, not dropped without a trace. */
  private final SafeAuditPublisher audit = new SafeAuditPublisher(CredentialLifecycleService.class);
  private final Clock clock;
  /** Called after a transition to DISABLED, LOCKED or COMPROMISED (SB08); no-op by default. */
  private final CredentialChangeListener changeListener;
  /** Open reset links are retired here after DISABLED or COMPROMISED (SB20); may be null. */
  private final ResetTokenStore resetTokenStore;

  public CredentialLifecycleService(
      CredentialStore store,
      JCustosAuditService auditService,
      Clock clock) {
    this(store, auditService, clock, CredentialChangeListener.noop(), null);
  }

  private CredentialLifecycleService(
      CredentialStore store,
      JCustosAuditService auditService,
      Clock clock,
      CredentialChangeListener changeListener,
      ResetTokenStore resetTokenStore) {
    this.store = Objects.requireNonNull(store, "store");
    this.auditService = Objects.requireNonNull(auditService, "auditService");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.changeListener = Objects.requireNonNull(changeListener, "changeListener");
    this.resetTokenStore = resetTokenStore;
  }

  /**
   * Returns a copy of this service that notifies {@code listener} after every
   * successful transition to {@link CredentialStatus#DISABLED},
   * {@link CredentialStatus#LOCKED} or {@link CredentialStatus#COMPROMISED}
   * (SB08, CWE-613, CWE-285). The listener runs after the status was written
   * and the audit event published; an exception it throws is logged and does
   * not change the result.
   * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
   * raises the subject's security version and revokes remember-me and refresh
   * tokens.
   *
   * @param listener the hook; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public CredentialLifecycleService withCredentialChangeListener(
      CredentialChangeListener listener) {
    return new CredentialLifecycleService(store, auditService, clock,
        Objects.requireNonNull(listener, "listener"), resetTokenStore);
  }

  /**
   * Returns a copy of this service that retires every open reset link of the
   * account after a successful transition to {@link CredentialStatus#DISABLED}
   * or {@link CredentialStatus#COMPROMISED} (SB20, CWE-613, CWE-640), so that
   * a link requested before the account was shut cannot be redeemed after it
   * was re-enabled. The links are retired after the status was written; a
   * failure is logged and does not change the result. See the class comment
   * for the one transition that keeps the links.
   *
   * @param resetTokenStore the store the reset service issues its links into; non-null
   * @return a new service; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public CredentialLifecycleService withResetTokenStore(ResetTokenStore resetTokenStore) {
    return new CredentialLifecycleService(store, auditService, clock, changeListener,
        Objects.requireNonNull(resetTokenStore, "resetTokenStore"));
  }

  /**
   * Pure decision: maps stored status onto the adapter-neutral
   * lifecycle decision.
   */
  public CredentialLifecycleDecision decide(CredentialStatus status) {
    Objects.requireNonNull(status, "status");
    return switch (status) {
      case ACTIVE, REHASH_REQUIRED, DEPRECATED_ALGORITHM ->
          CredentialLifecycleDecision.Proceed.INSTANCE;
      case MUST_CHANGE ->
          CredentialLifecycleDecision.ForcePasswordChange.INSTANCE;
      case RESET_PENDING ->
          CredentialLifecycleDecision.ResetInProgress.INSTANCE;
      case LOCKED ->
          CredentialLifecycleDecision.BlockedTemporary.INSTANCE;
      case COMPROMISED, DISABLED ->
          CredentialLifecycleDecision.BlockedPermanent.INSTANCE;
    };
  }

  /**
   * Returns whether a transition is part of the configured state
   * machine. Exposed so adapters can preview decisions.
   */
  public boolean isAllowed(CredentialStatus from, CredentialStatus to) {
    Objects.requireNonNull(from, "from");
    Objects.requireNonNull(to, "to");
    return ALLOWED.getOrDefault(from, EnumSet.noneOf(CredentialStatus.class))
        .contains(to);
  }

  /**
   * Atomic state transition. Validates against the state machine, then
   * performs a CAS through the store.
   *
   * <p>A transition to {@link CredentialStatus#ACTIVE} is additionally refused
   * while the credential still holds a secret that was declared compromised
   * (JS-SEC-161, see the class comment); {@code Stale} and {@code NotFound}
   * are returned as for any other transition.</p>
   *
   * <p>After a successful transition to {@code DISABLED}, {@code LOCKED} or
   * {@code COMPROMISED} the configured {@link CredentialChangeListener} is
   * called (SB08, see the class comment), and after {@code DISABLED} or
   * {@code COMPROMISED} the open reset links of a configured
   * {@link ResetTokenStore} are retired (SB20).</p>
   *
   * @param reason optional structural reason key (kept short; audit-only)
   * @throws InvalidStatusTransitionException if {@code expected → target}
   *                                          is not part of the state
   *                                          machine, or the credential may
   *                                          not take it
   *                                          ({@link InvalidStatusTransitionException#reason()})
   */
  public CredentialUpdateResult transition(
      String username,
      CredentialStatus expected,
      CredentialStatus target,
      String reason) {
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(expected, "expected");
    Objects.requireNonNull(target, "target");
    if (!isAllowed(expected, target)) {
      throw new InvalidStatusTransitionException(expected, target);
    }
    if (expected == CredentialStatus.COMPROMISED
        && target != CredentialStatus.RESET_PENDING
        && !store.recordsSecretRotation()) {
      // JS-SEC-161: the store would forget that this credential was compromised
      // the moment it leaves COMPROMISED; only the reset writes a new secret.
      throw new InvalidStatusTransitionException(expected, target,
          InvalidStatusTransitionException.Reason.ROTATION_NOT_RECORDED);
    }
    Instant when = Instant.now(clock);
    CredentialUpdateResult result;
    if (target == CredentialStatus.ACTIVE) {
      Optional<CredentialRecord> current = store.findByUsername(username);
      if (current.isEmpty()) {
        return CredentialUpdateResult.NotFound.INSTANCE;
      }
      CredentialRecord record = current.get();
      if (record.status() != expected) {
        return CredentialUpdateResult.Stale.INSTANCE;
      }
      // JS-SEC-161 (CWE-284, CWE-620): DISABLED, MUST_CHANGE, RESET_PENDING or
      // LOCKED do not change the secret. A credential that went through
      // COMPROMISED returns to ACTIVE only after a new one was written.
      if (record.secretRotationRequired()) {
        throw new InvalidStatusTransitionException(expected, target,
            InvalidStatusTransitionException.Reason.SECRET_ROTATION_REQUIRED);
      }
      // the record just judged is the witness, not merely its status
      result = store.updateStatusIfUnchanged(record, target, when);
    } else {
      result = store.updateStatusIfCurrent(username, expected, target, when);
    }
    if (result instanceof CredentialUpdateResult.Updated updated) {
      safePublish(() -> new CredentialStatusChanged(
          when, username, expected, target, reason));
      // the stored spelling, so a listener keys on the account the store knows
      String account = updated.newRecord().username();
      retireResetLinks(account, expected, target);
      notifyShutdown(account, target, when);
    }
    return result;
  }

  /**
   * SB08 (CWE-613): a status that shuts the account retires what it holds. The
   * status is already written; a failing listener is logged, not rethrown.
   */
  private void notifyShutdown(String username, CredentialStatus target, Instant when) {
    Optional<CredentialChangeListener.Cause> cause =
        CredentialChangeListener.Cause.forStatus(target);
    if (cause.isEmpty()) {
      return;
    }
    try {
      changeListener.credentialChanged(username, cause.get(), when);
    } catch (RuntimeException failure) {
      logger().warn("credential/change-listener-failed: listener failed after user '{}' was "
          + "moved to {}: {}", LogFieldScrubber.scrub(username), target,
          failure.getClass().getName());
    }
  }

  /**
   * SB20 (CWE-613, CWE-640): a link requested before the account was shut must
   * not be redeemable after it is re-enabled. The status is already written; a
   * failing store is logged, not rethrown.
   */
  private void retireResetLinks(String username, CredentialStatus from, CredentialStatus target) {
    if (resetTokenStore == null) {
      return;
    }
    try {
      if (!retiresResetLinks(resetTokenStore, username, from, target)) {
        return;
      }
      resetTokenStore.retireOpenTokens(username);
    } catch (RuntimeException failure) {
      logger().warn("credential/status-change-reset-links-not-retired: open reset links of user"
          + " '{}' could not be retired after the move to {}: {}",
          LogFieldScrubber.scrub(username), target, failure.getClass().getName());
    }
  }

  /**
   * Whether a move from {@code from} to {@code target} retires the open reset
   * links of {@code username}: {@code DISABLED} and {@code COMPROMISED} do,
   * except the way back from {@code RESET_PENDING} to {@code COMPROMISED} of a
   * credential the reset service took out of {@code COMPROMISED} - its links
   * are the designed way out of the compromise (see the class comment). Shared
   * with {@code MassCredentialStatusChange}.
   *
   * @param links    the store the reset service issues its links into; non-null
   * @param username the stored spelling of the account; non-null
   * @param from     the status before the move; non-null
   * @param target   the status after the move; non-null
   * @return {@code true} when the open links are to be retired
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static boolean retiresResetLinks(ResetTokenStore links, String username,
                                          CredentialStatus from, CredentialStatus target) {
    Objects.requireNonNull(links, "links");
    Objects.requireNonNull(username, "username");
    Objects.requireNonNull(from, "from");
    Objects.requireNonNull(target, "target");
    if (target == CredentialStatus.DISABLED) {
      return true;
    }
    if (target != CredentialStatus.COMPROMISED) {
      return false;
    }
    return from != CredentialStatus.RESET_PENDING
        || links.statusBeforeReset(username).orElse(null) != CredentialStatus.COMPROMISED;
  }

  private void safePublish(Supplier<CredentialStatusChanged> event) {
    // Never let audit failure block a security-critical transition - but report it (ER33). The
    // event is built inside the guard: a constructor that rejects a field cannot skip the
    // retirement of reset links and the shutdown notification that follow the publication.
    audit.publish(auditService, event);
  }

  private static Map<CredentialStatus, Set<CredentialStatus>> buildAllowedTransitions() {
    Map<CredentialStatus, Set<CredentialStatus>> map = new EnumMap<>(CredentialStatus.class);
    map.put(CredentialStatus.ACTIVE, EnumSet.of(
        CredentialStatus.MUST_CHANGE,
        CredentialStatus.RESET_PENDING,
        CredentialStatus.COMPROMISED,
        CredentialStatus.LOCKED,
        CredentialStatus.DISABLED,
        CredentialStatus.REHASH_REQUIRED,
        CredentialStatus.DEPRECATED_ALGORITHM));
    map.put(CredentialStatus.MUST_CHANGE, EnumSet.of(
        CredentialStatus.ACTIVE,
        CredentialStatus.COMPROMISED,
        CredentialStatus.LOCKED,
        CredentialStatus.DISABLED));
    map.put(CredentialStatus.RESET_PENDING, EnumSet.of(
        CredentialStatus.ACTIVE,
        CredentialStatus.COMPROMISED,
        CredentialStatus.DISABLED));
    map.put(CredentialStatus.LOCKED, EnumSet.of(
        CredentialStatus.ACTIVE,
        CredentialStatus.COMPROMISED,
        CredentialStatus.DISABLED));
    map.put(CredentialStatus.REHASH_REQUIRED, EnumSet.of(
        CredentialStatus.ACTIVE,
        CredentialStatus.COMPROMISED,
        CredentialStatus.DISABLED));
    map.put(CredentialStatus.DEPRECATED_ALGORITHM, EnumSet.of(
        CredentialStatus.ACTIVE,
        CredentialStatus.COMPROMISED,
        CredentialStatus.DISABLED));
    // JS-SEC-076 (CWE-284): a compromised secret must never be accepted again
    // unchanged. The only ways out of COMPROMISED rotate the secret (forced
    // change, reset) or retire the credential; ACTIVE is reachable from there
    // only after the rotation - which transition() checks on the record
    // (JS-SEC-161), since DISABLED and MUST_CHANGE lead back to ACTIVE. The
    // incident-response bulk path (MassCredentialStatusChange) writes statuses
    // directly; it refuses ACTIVE for such a credential as well.
    map.put(CredentialStatus.COMPROMISED, EnumSet.of(
        CredentialStatus.MUST_CHANGE,
        CredentialStatus.RESET_PENDING,
        CredentialStatus.DISABLED));
    // Re-enabling a disabled credential is an administrative decision about
    // the account, not a statement about the secret, so ACTIVE stays allowed;
    // MUST_CHANGE and RESET_PENDING offer the safer re-enable.
    map.put(CredentialStatus.DISABLED, EnumSet.of(
        CredentialStatus.ACTIVE,
        CredentialStatus.MUST_CHANGE,
        CredentialStatus.RESET_PENDING));
    return java.util.Collections.unmodifiableMap(map);
  }
}
