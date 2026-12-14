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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

/**
 * Administration of the security keys of other accounts (00.86.00, S6; Architecture-WebAuthn
 * 4.5, 5.6, 5.8): the overview of an account, the removal of one key, the reset of all keys
 * with a one-time enrolment link, and an enrolment link on its own.
 *
 * <p>The rules every implementation keeps:</p>
 * <ul>
 *   <li><strong>Permission.</strong> The caller has checked {@value #PERMISSION}; the
 *       administration does not see the administrator's permissions.</li>
 *   <li><strong>Four-eyes rule.</strong> An administrator never changes the own keys here
 *       ({@link KeyAdministrationError.SelfActionRefused}); another administrator does it, and the
 *       last administrator has the emergency access of Architecture 8.</li>
 *   <li><strong>Fresh proof.</strong> Every change needs a fresh proof of the administrator's
 *       session ({@link #freshProofRequirement()}, by default a security key of the last five
 *       minutes); {@link #confirmFreshProof} records one.</li>
 *   <li><strong>Reason.</strong> Every change names its reason ({@link SecurityKeyAdminAction}),
 *       and the audit record carries it with the administrator as actor.</li>
 *   <li><strong>Last key.</strong> The last key of a requirement and the last key of a
 *       passwordless account are not removed one by one: only {@link #resetKeys}, which issues
 *       the enrolment link in the same step, takes them (Architecture 5.6).</li>
 * </ul>
 *
 * <p>Locks stay with the existing API (Architecture 4.5): the account lock with
 * {@code CredentialLifecycleService}, the counters of the sign-in paths with
 * {@code LoginAttemptAdministration}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SecurityKeyAdministration {

  /** The permission an adapter checks before it offers the administration. */
  String PERMISSION = "admin:security-keys";

  /** @return the fresh proof an administrator's session holds before a change */
  StepUpRequirement freshProofRequirement();

  /**
   * The keys and standing of an account, and its open enrolment link. Reading changes nothing
   * and needs no fresh proof.
   *
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @return the overview, or {@link KeyAdministrationError.Unavailable}
   */
  Result<AccountKeyOverview, KeyAdministrationError> overview(TenantId tenant, SubjectId subject);

  /**
   * Removes one key of an account - for example a key the holder reported lost.
   *
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @param key     the key; non-null
   * @param action  administrator, reason and the administrator's session; non-null
   * @return the removal; or {@link KeyAdministrationError.SelfActionRefused},
   *     {@link KeyAdministrationError.FreshProofRequired},
   *     {@link KeyAdministrationError.KeyNotFound},
   *     {@link KeyAdministrationError.LastRequiredKey},
   *     {@link KeyAdministrationError.LastPasswordlessKey} or
   *     {@link KeyAdministrationError.Unavailable}
   */
  Result<KeyRemoved, KeyAdministrationError> removeKey(TenantId tenant, SubjectId subject,
                                                       CredentialId key,
                                                       SecurityKeyAdminAction action);

  /**
   * Resets all security keys of an account (Architecture 5.8): removes every key, retires the
   * open recovery codes, issues a one-time enrolment link and revokes the sessions, remember-me
   * and refresh tokens of the account (the change listener with {@code SECURITY_KEYS_RESET})
   * together with the step-up assurances of its sessions. An implementation retires the codes
   * unless it was configured explicitly for an application that issues none.
   *
   * <p>The revocation is part of the reset, not an option (RF01): an implementation that has
   * nothing configured to revoke the sessions refuses the reset with
   * {@link KeyAdministrationError.Unavailable} before anything changes, and one whose revocation
   * reports a failure (the change listener throws) reports
   * {@link KeyAdministrationError.Unavailable} as well (fail closed). The revocation runs after
   * the keys are removed, so that a sign-in completed with a key during the reset is revoked
   * too. What the implementation cannot see - a listener that logs its own failure and returns
   * normally - it cannot report.</p>
   *
   * <p>A reset that fails after its link was issued withdraws the link and reports
   * {@link KeyAdministrationError.Unavailable}. That is not a rollback: recovery codes already
   * retired, keys already removed and sessions already revoked stay so (see there), and
   * repeating the reset completes it.</p>
   *
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @param action  administrator, reason and the administrator's session; non-null
   * @return the reset with the link; or {@link KeyAdministrationError.SelfActionRefused},
   *     {@link KeyAdministrationError.FreshProofRequired},
   *     {@link KeyAdministrationError.UnknownAccount} or
   *     {@link KeyAdministrationError.Unavailable}
   */
  Result<KeysReset, KeyAdministrationError> resetKeys(TenantId tenant, SubjectId subject,
                                                      SecurityKeyAdminAction action);

  /**
   * Issues a one-time enrolment link without removing a key - for a first enrolment or a
   * replacement key. A newer link retires the account's open one.
   *
   * @param tenant  the account's tenant; non-null
   * @param subject the account; non-null
   * @param action  administrator, reason and the administrator's session; non-null
   * @return the link; or {@link KeyAdministrationError.SelfActionRefused},
   *     {@link KeyAdministrationError.FreshProofRequired},
   *     {@link KeyAdministrationError.UnknownAccount} or
   *     {@link KeyAdministrationError.Unavailable}
   */
  Result<EnrolmentLink, KeyAdministrationError> issueEnrolmentLink(TenantId tenant,
                                                                   SubjectId subject,
                                                                   SecurityKeyAdminAction action);

  /**
   * Records a verified proof of the administrator - for example the step-up assertion of the
   * administration view - in the administrator's session, checked against
   * {@link #freshProofRequirement()}.
   *
   * @param session     the administrator's session; non-null
   * @param actorTenant the administrator's tenant; non-null
   * @param actor       the administrator; non-null
   * @param proof       the verified proof; non-null
   * @return the check after recording; {@link KeyAdministrationError.Unavailable} when the
   *     proof could not be recorded
   */
  Result<StepUpCheck, KeyAdministrationError> confirmFreshProof(SessionId session,
                                                                TenantId actorTenant,
                                                                SubjectId actor,
                                                                AuthenticationProof proof);
}
