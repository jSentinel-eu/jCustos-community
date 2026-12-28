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
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;

import java.time.Instant;
import java.util.List;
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
 * failure of the flow; both call it after the keys are revoked, and both
 * remove the step-up assurances of the account after it (SC040), because the
 * listener does not touch them. They see a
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
 * <p><strong>Tenant of the change</strong> (SC002, since 00.87.00): the
 * services that take the tenant per call - {@code TotpAdministration#reset},
 * {@code TotpEnrolmentService#remove} and the replacement of a credential,
 * {@code DefaultSecurityKeyAdministration#resetKeys} and {@code #removeKey},
 * the owner's key removal and {@code EnrolmentLinkRedemption#redeem} - call
 * {@link #credentialChanged(TenantId, String, Cause, Instant)} with the tenant
 * of the account they changed. A single instance of these services may serve
 * every tenant of an installation; a listener that ends sessions or revokes
 * tokens has to act in the tenant passed in, because the sessions are checked
 * against the security version of {@code (session tenant, subject)}.
 * Implementations that revoke anything must therefore override the
 * four-argument method; the default passes the change on to the three-argument
 * method and logs {@code credential/change-tenant-ignored} once per listener
 * class when the tenant is not {@link TenantId#DEFAULT}, so that a listener
 * that cannot see the tenant is not silently wrong.
 * {@code PasswordChangeService}, {@code PasswordResetService},
 * {@code CredentialLifecycleService} and {@code MassCredentialStatusChange}
 * know no tenant per call yet and keep calling the three-argument method;
 * once one of them takes a tenant, it has to call the four-argument method.</p>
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
   * Called once per successful change of an account in {@code tenant}, after it
   * was stored (SC002). The services that take the tenant per call use this
   * method; a listener that ends sessions or revokes tokens has to override it
   * and act in {@code tenant}.
   *
   * <p>The default passes the change on to
   * {@link #credentialChanged(String, Cause, Instant)}. When {@code tenant} is
   * not {@link TenantId#DEFAULT} it first logs
   * {@code credential/change-tenant-ignored} once per listener class, with the
   * class name and the cause only: a listener that cannot see the tenant acts
   * in whatever tenant it was built for.</p>
   *
   * @param tenant   the tenant of the account that changed; non-null
   * @param username the credential's username; non-blank
   * @param cause    which flow changed the credential; non-null
   * @param at       the instant the calling service stamped on the change; non-null
   * @since 00.87.00
   */
  default void credentialChanged(TenantId tenant, String username, Cause cause, Instant at) {
    Objects.requireNonNull(tenant, "tenant");
    if (!TenantId.DEFAULT.equals(tenant)) {
      TenantIgnoredWarning.warnOnce(getClass(), cause);
    }
    credentialChanged(username, cause, at);
  }

  /**
   * @return a listener that does nothing — the default of every calling service
   */
  static CredentialChangeListener noop() {
    return NoopCredentialChangeListener.INSTANCE;
  }

  /**
   * A listener that passes every change on to each of {@code listeners}, in
   * order, through the same method it was called with - the tenant of a
   * four-argument call reaches every participant. Every participant is called
   * even when an earlier one throws; the first exception is then rethrown, with
   * the later ones attached as suppressed, so a fail-closed participant still
   * fails the calling flow.
   *
   * @param listeners the participants; non-null, no {@code null} element
   * @return the composite listener
   * @since 00.87.00
   */
  static CredentialChangeListener composite(CredentialChangeListener... listeners) {
    Objects.requireNonNull(listeners, "listeners");
    return new CompositeCredentialChangeListener(List.of(listeners));
  }
}
