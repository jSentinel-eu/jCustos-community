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
package eu.jsentinel.jcustos.credential.change;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Hook that the credential services call after a change that has to retire the
 * artefacts issued to the account: a password replaced by
 * {@link PasswordChangeService#change} or
 * {@link eu.jsentinel.jcustos.credential.reset.PasswordResetService#consume},
 * and since 00.84.30 an account disabled, locked or marked compromised through
 * {@link eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService#transition}
 * or {@link eu.jsentinel.jcustos.credential.emergency.MassCredentialStatusChange#forceAllToStatus}.
 *
 * <p>JS-SEC-128 (CWE-613): a new password must not extend the life of the
 * artefacts that were obtained with the old one. SB08 (CWE-613, CWE-285): an
 * account that an operator shut down must not stay reachable through them
 * either. The services themselves only know the credential store; what else
 * has to die - sessions, remember-me tokens, refresh tokens - is the
 * listener's business. {@link RevokingCredentialChangeListener} is the shipped
 * implementation.</p>
 *
 * <p>The hook is optional: a service without a listener behaves as before
 * 00.84.00. It is called after the change is stored, so it cannot veto the
 * change; an exception it throws is logged by the calling service and does
 * not alter the result. Two flows of 00.86.00 depend on it instead and fail
 * closed: the redemption of an emergency link
 * ({@code EnrolmentLinkRedemption#redeemsEmergencyLinks}) and the
 * administrative reset of security keys
 * ({@code DefaultSecurityKeyAdministration#resetKeys}, RF01) - both refuse to
 * run without a configured listener and treat an exception it throws as a
 * failure of the flow; both call it after the keys are revoked. They see a
 * failure only as an exception: a listener that logs its own failure and
 * returns normally cannot be told apart from a successful one, which is why
 * {@link RevokingCredentialChangeListener.Builder#failClosed()} exists.</p>
 *
 * <p><strong>Implementers:</strong> {@link Cause} gained values in 00.84.30. A
 * listener that switches over it exhaustively has to handle
 * {@link Cause#ACCOUNT_DISABLED}, {@link Cause#ACCOUNT_LOCKED} and
 * {@link Cause#ACCOUNT_COMPROMISED}. 00.86.00 added
 * {@link Cause#SECURITY_KEYS_RESET}, {@link Cause#SECURITY_KEY_REMOVED} and
 * {@link Cause#TOTP_RESET} for the second factors: a lost or reset factor must
 * not leave the sessions and tokens alive that were obtained with it.</p>
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface CredentialChangeListener {

  /** Why the credential changed. */
  enum Cause {
    /** The owner replaced the password and proved knowledge of the current one. */
    PASSWORD_CHANGED,
    /** A reset link was consumed. */
    PASSWORD_RESET,
    /**
     * The account was moved to
     * {@link CredentialStatus#DISABLED} (SB08).
     *
     * @since 00.84.30
     */
    ACCOUNT_DISABLED,
    /**
     * The account was moved to
     * {@link CredentialStatus#LOCKED} (SB08).
     *
     * @since 00.84.30
     */
    ACCOUNT_LOCKED,
    /**
     * The account was moved to
     * {@link CredentialStatus#COMPROMISED} (SB08).
     *
     * @since 00.84.30
     */
    ACCOUNT_COMPROMISED,
    /**
     * An administrator reset all security keys of the account (Architecture
     * 5.8 of 00.86.00): every key is revoked and an enrolment link issued.
     * The redemption of that enrolment link reports the same cause, so that
     * the sessions and tokens of the account are revoked once more when the
     * holder starts the new enrolment (open point 10).
     *
     * @since 00.86.00
     */
    SECURITY_KEYS_RESET,
    /**
     * A security key was removed from the account, by its owner or by an
     * administrator (Architecture 5.6 of 00.86.00), for example because it was
     * lost.
     *
     * @since 00.86.00
     */
    SECURITY_KEY_REMOVED,
    /**
     * The TOTP credential of the account was removed by an administrator
     * (TOTP concept A.5 of 00.86.00), removed by its holder, or replaced by a
     * new enrolment (T3 of 00.86.00).
     *
     * @since 00.86.00
     */
    TOTP_RESET;

    /**
     * @param status the status an account was moved to; non-null
     * @return the cause for a status that has to retire the account's
     *     artefacts - {@code DISABLED}, {@code LOCKED}, {@code COMPROMISED} -
     *     or empty for every other status
     * @since 00.84.30
     */
    public static Optional<Cause> forStatus(
        CredentialStatus status) {
      Objects.requireNonNull(status, "status");
      return switch (status) {
        case DISABLED -> Optional.of(ACCOUNT_DISABLED);
        case LOCKED -> Optional.of(ACCOUNT_LOCKED);
        case COMPROMISED -> Optional.of(ACCOUNT_COMPROMISED);
        default -> Optional.empty();
      };
    }
  }

  /**
   * Called once per successful change, after it was stored.
   *
   * @param username the credential's username; non-blank
   * @param cause    which flow changed the credential; non-null
   * @param at       the instant the calling service stamped on the change; non-null
   */
  void credentialChanged(String username, Cause cause, Instant at);

  /**
   * @return a listener that does nothing — the default of every calling service
   */
  static CredentialChangeListener noop() {
    return (username, cause, at) -> { };
  }
}
