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
package eu.jsentinel.jcustos.credential.emergency;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.CredentialStatusChanged;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.reset.ResetTokenStore;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialStore;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Operational helper for incident response: bulk-transition every
 * named credential into a single target status (typically
 * {@link CredentialStatus#MUST_CHANGE} or
 * {@link CredentialStatus#COMPROMISED}).
 *
 * <p>The helper exists because the {@link CredentialStore} contract
 * deliberately exposes no iteration — the operator (or the consuming
 * application) chooses which subjects are in scope by supplying an
 * {@link Iterable Iterable&lt;String&gt;} of usernames. This shape
 * works the same against an in-memory store, a SQL store with a
 * cursor, or an Eclipse-Store snapshot.</p>
 *
 * <p>Every successful transition publishes a
 * {@link CredentialStatusChanged} audit event so the incident
 * timeline is preserved (CWE-778). Records that are already at the
 * target status are skipped; records that are missing from the
 * store are recorded as {@link Report#notFound()} so the operator
 * can investigate residue.</p>
 *
 * <h2>Compromised secrets (JS-SEC-161, CWE-284, CWE-620)</h2>
 * <p>The helper writes statuses directly, past the state machine of
 * {@code CredentialLifecycleService}. Writing
 * {@link CredentialStatus#COMPROMISED} records when the credential was
 * compromised ({@link CredentialRecord#compromisedSince()}) in every store
 * that keeps the rotation proof, so the mark survives a later
 * {@code DISABLED} or {@code MUST_CHANGE}. The helper does not, however,
 * move a credential that still holds a compromised secret to a status that
 * lets that secret sign in again - {@code ACTIVE}, {@code REHASH_REQUIRED},
 * {@code DEPRECATED_ALGORITHM}: such a credential is skipped and counted in
 * {@link Report#rotationRequired()}. Until 00.84.00 the bulk path could
 * re-enable a whole set of compromised credentials without a new secret.</p>
 *
 * <h2>Revocation (SB08, CWE-613, CWE-285)</h2>
 * <p>A status alone does not end what an account already holds - refresh
 * tokens, remember-me tokens, sessions. A helper configured with
 * {@link #withCredentialChangeListener(CredentialChangeListener)} calls the
 * listener for every credential it moved to {@link CredentialStatus#DISABLED},
 * {@link CredentialStatus#LOCKED} or {@link CredentialStatus#COMPROMISED};
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
 * revokes the tokens and raises the security version. A listener that throws
 * is counted in {@link Report#revocationFailures()} and logged, and the run
 * continues with the next account (as for the audit, JS-SEC-077).</p>
 *
 * <p><strong>Without a listener a mass status change revokes nothing</strong>
 * (SB20, CWE-613): sessions, remember-me tokens and refresh tokens issued
 * before the run stay valid until they expire. For incident response wire
 * {@link eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener}
 * with the {@link eu.jsentinel.jcustos.session.JCustosVersionStore} of the
 * sessions and the token services.</p>
 *
 * <h2>Reset links (SB20, CWE-613, CWE-640)</h2>
 * <p>A helper configured with {@link #withResetTokenStore(ResetTokenStore)}
 * retires the open reset links of every credential it moved to
 * {@link CredentialStatus#DISABLED} or {@link CredentialStatus#COMPROMISED},
 * by the same rule as {@code CredentialLifecycleService}
 * ({@link CredentialLifecycleService#retiresResetLinks}). A failure is logged
 * and counted in {@link Report#revocationFailures()}; the run continues.</p>
 */
public final class MassCredentialStatusChange implements HasLogger {

  private final CredentialStore store;
  private final JCustosAuditService audit;
  private final Clock clock;
  /** Called for every credential moved to DISABLED, LOCKED or COMPROMISED (SB08). */
  private final CredentialChangeListener changeListener;
  /** Open reset links are retired here after DISABLED or COMPROMISED (SB20); may be null. */
  private final ResetTokenStore resetTokenStore;

  public MassCredentialStatusChange(
      CredentialStore store,
      JCustosAuditService audit,
      Clock clock) {
    this(store, audit, clock, CredentialChangeListener.noop(), null);
  }

  private MassCredentialStatusChange(
      CredentialStore store,
      JCustosAuditService audit,
      Clock clock,
      CredentialChangeListener changeListener,
      ResetTokenStore resetTokenStore) {
    this.store = Objects.requireNonNull(store, "store");
    this.audit = Objects.requireNonNull(audit, "audit");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.changeListener = Objects.requireNonNull(changeListener, "changeListener");
    this.resetTokenStore = resetTokenStore;
  }

  /**
   * Returns a copy of this helper that notifies {@code listener} for every
   * credential it moves to {@link CredentialStatus#DISABLED},
   * {@link CredentialStatus#LOCKED} or {@link CredentialStatus#COMPROMISED}
   * (SB08, CWE-613, CWE-285) - see the class comment.
   *
   * @param listener the hook; non-null
   * @return a new helper; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public MassCredentialStatusChange withCredentialChangeListener(
      CredentialChangeListener listener) {
    return new MassCredentialStatusChange(store, audit, clock,
        Objects.requireNonNull(listener, "listener"), resetTokenStore);
  }

  /**
   * Returns a copy of this helper that retires the open reset links of every
   * credential it moves to {@link CredentialStatus#DISABLED} or
   * {@link CredentialStatus#COMPROMISED} (SB20, CWE-613, CWE-640) - see the
   * class comment.
   *
   * @param resetTokenStore the store the reset service issues its links into; non-null
   * @return a new helper; this instance is unchanged
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public MassCredentialStatusChange withResetTokenStore(ResetTokenStore resetTokenStore) {
    return new MassCredentialStatusChange(store, audit, clock, changeListener,
        Objects.requireNonNull(resetTokenStore, "resetTokenStore"));
  }

  /**
   * Transitions each named credential to {@code targetStatus}.
   *
   * @param usernames    subjects in scope
   * @param targetStatus the new status to set
   * @param override     the operator-declared incident context; its
   *                     {@code incidentId} and {@code reason.name()}
   *                     are recorded in the audit reason field
   * @return a {@link Report} with per-username outcomes; the report
   *         carries counts only — never the secret data of any
   *         touched record
   */
  public Report forceAllToStatus(
      Iterable<String> usernames,
      CredentialStatus targetStatus,
      EmergencyPolicyOverride override) {
    Objects.requireNonNull(usernames, "usernames");
    Objects.requireNonNull(targetStatus, "targetStatus");
    Objects.requireNonNull(override, "override");

    int changed = 0;
    int alreadyAtTarget = 0;
    int notFound = 0;
    int stale = 0;
    int auditFailures = 0;
    int rotationRequired = 0;
    int revocationFailures = 0;
    Optional<CredentialChangeListener.Cause> revocationCause =
        CredentialChangeListener.Cause.forStatus(targetStatus);
    boolean admitsStoredSecret = admitsStoredSecret(targetStatus);
    Instant when = Instant.now(clock);
    String reason = override.incidentId()
        + "/" + override.reason().name();

    for (String username : usernames) {
      if (username == null || username.isBlank()) {
        notFound++;
        continue;
      }
      Optional<CredentialRecord> current = store.findByUsername(username);
      if (current.isEmpty()) {
        notFound++;
        continue;
      }
      CredentialStatus from = current.get().status();
      if (from == targetStatus) {
        alreadyAtTarget++;
        continue;
      }
      CredentialUpdateResult result;
      if (admitsStoredSecret) {
        // JS-SEC-161 (CWE-284, CWE-620): a secret that was declared compromised
        // and not replaced since must not sign in again, not even in bulk.
        if (current.get().secretRotationRequired()) {
          rotationRequired++;
          continue;
        }
        // the record just judged is the witness, not merely its status
        result = store.updateStatusIfUnchanged(current.get(), targetStatus, when);
      } else {
        result = store.updateStatusIfCurrent(username, from, targetStatus, when);
      }
      switch (result) {
        case CredentialUpdateResult.Updated u -> {
          changed++;
          // JS-SEC-077 (CWE-703): the status is already written. A failing audit
          // sink must not abort the incident run and leave the remaining
          // accounts untouched — count it, log it, continue.
          if (!publish(new CredentialStatusChanged(when, username, from, targetStatus, reason))) {
            auditFailures++;
          }
          // SB08, SB20 (CWE-613): a shut account loses its tokens and its open
          // reset links; a failing step must not leave the remaining accounts
          // untouched either. A credential counts once, whichever step failed.
          String account = u.newRecord().username();
          boolean linksRetired = retireResetLinks(account, from, targetStatus);
          boolean notified = revocationCause.isEmpty()
              || notifyListener(account, revocationCause.get(), when);
          if (!linksRetired || !notified) {
            revocationFailures++;
          }
        }
        case CredentialUpdateResult.Stale s -> stale++;
        case CredentialUpdateResult.NotFound nf -> notFound++;
      }
    }
    if (rotationRequired > 0) {
      logger().warn("credential/mass-change-rotation-required: {} credential(s) still hold a"
          + " secret that was declared compromised and were not moved to {}; a password change"
          + " or a reset has to replace the secret first", rotationRequired, targetStatus);
    }
    if (revocationFailures > 0) {
      logger().warn("credential/mass-change-revocation-failed: the change listener or the reset-link"
          + " retirement failed for {} credential(s) moved to {}; their tokens, sessions or reset"
          + " links may still be valid",
          revocationFailures, targetStatus);
    }
    return new Report(changed, alreadyAtTarget, notFound, stale, auditFailures, rotationRequired,
        revocationFailures);
  }

  private boolean notifyListener(String username, CredentialChangeListener.Cause cause,
                                 Instant when) {
    try {
      changeListener.credentialChanged(username, cause, when);
      return true;
    } catch (RuntimeException failure) {
      logger().warn("credential/change-listener-failed: listener failed during emergency "
          + "status change of {} ({}): {}", LogFieldScrubber.scrub(username), cause,
          failure.getClass().getName());
      return false;
    }
  }

  /** @return {@code false} when the open reset links should have been retired and were not */
  private boolean retireResetLinks(String username, CredentialStatus from,
                                   CredentialStatus target) {
    if (resetTokenStore == null) {
      return true;
    }
    try {
      if (CredentialLifecycleService.retiresResetLinks(resetTokenStore, username, from, target)) {
        resetTokenStore.retireOpenTokens(username);
      }
      return true;
    } catch (RuntimeException failure) {
      logger().warn("credential/status-change-reset-links-not-retired: open reset links of user"
          + " '{}' could not be retired during the emergency move to {}: {}",
          LogFieldScrubber.scrub(username), target, failure.getClass().getName());
      return false;
    }
  }

  /** Statuses whose lifecycle decision lets the stored secret sign in. */
  private static boolean admitsStoredSecret(CredentialStatus status) {
    return status == CredentialStatus.ACTIVE
        || status == CredentialStatus.REHASH_REQUIRED
        || status == CredentialStatus.DEPRECATED_ALGORITHM;
  }

  private boolean publish(CredentialStatusChanged event) {
    try {
      audit.publish(event);
      return true;
    } catch (RuntimeException auditFailure) {
      // SL052 (CWE-117): the name is scrubbed like those of the neighbouring lines - neither
      // the store nor the audit sink vouches for it. SL210 (CWE-532): of the failure the class
      // only.
      logger().warn("audit sink failed during emergency status change of {} ({} -> {}): {}",
          LogFieldScrubber.scrub(event.username()), event.fromStatus(), event.toStatus(),
          auditFailure.getClass().getName());
      return false;
    }
  }

  /**
   * Aggregate report of a mass status change. Counts only — the
   * report deliberately does not list affected usernames so the
   * incident-response output stream stays small and free of any
   * subject-level identifiers.
   *
   * @param changed          credentials moved to the target status
   * @param alreadyAtTarget  credentials already at the target status
   * @param notFound         usernames without a credential (or blank)
   * @param stale            credentials whose status changed concurrently
   * @param auditFailures    changes whose audit event the sink refused; they
   *                         are counted in {@code changed} as well
   * @param rotationRequired credentials left alone because they still hold a
   *                         secret that was declared compromised and the target
   *                         would let it sign in (JS-SEC-161); since 00.84.00
   * @param revocationFailures changes after which the configured
   *                         {@link CredentialChangeListener} threw (SB08) or
   *                         the open reset links could not be retired (SB20);
   *                         a credential counts once, and it is counted in
   *                         {@code changed} as well; since 00.84.30
   */
  public record Report(int changed, int alreadyAtTarget, int notFound, int stale, int auditFailures,
                       int rotationRequired, int revocationFailures) {
    public Report {
      if (changed < 0 || alreadyAtTarget < 0 || notFound < 0 || stale < 0 || auditFailures < 0
          || rotationRequired < 0 || revocationFailures < 0) {
        throw new IllegalArgumentException("counts must be >= 0");
      }
    }

    /**
     * Report without revocation failures - the shape of 00.84.00 to 00.84.20.
     *
     * @param changed          credentials moved to the target status
     * @param alreadyAtTarget  credentials already at the target status
     * @param notFound         usernames without a credential (or blank)
     * @param stale            credentials whose status changed concurrently
     * @param auditFailures    changes whose audit event the sink refused
     * @param rotationRequired credentials left alone because their compromised
     *                         secret was not replaced yet
     */
    public Report(int changed, int alreadyAtTarget, int notFound, int stale, int auditFailures,
                  int rotationRequired) {
      this(changed, alreadyAtTarget, notFound, stale, auditFailures, rotationRequired, 0);
    }

    /**
     * Report without audit failures — the shape before 00.84.00.
     *
     * @param changed         credentials moved to the target status
     * @param alreadyAtTarget credentials already at the target status
     * @param notFound        usernames without a credential (or blank)
     * @param stale           credentials whose status changed concurrently
     */
    public Report(int changed, int alreadyAtTarget, int notFound, int stale) {
      this(changed, alreadyAtTarget, notFound, stale, 0, 0, 0);
    }

    /**
     * Report without refused rotations.
     *
     * @param changed         credentials moved to the target status
     * @param alreadyAtTarget credentials already at the target status
     * @param notFound        usernames without a credential (or blank)
     * @param stale           credentials whose status changed concurrently
     * @param auditFailures   changes whose audit event the sink refused
     */
    public Report(int changed, int alreadyAtTarget, int notFound, int stale, int auditFailures) {
      this(changed, alreadyAtTarget, notFound, stale, auditFailures, 0, 0);
    }

    /**
     * @return the number of usernames the run handled: every outcome bucket,
     *     not {@code auditFailures} or {@code revocationFailures}, which
     *     overlap {@code changed}
     */
    public int total() {
      return changed + alreadyAtTarget + notFound + stale + rotationRequired;
    }
  }
}
