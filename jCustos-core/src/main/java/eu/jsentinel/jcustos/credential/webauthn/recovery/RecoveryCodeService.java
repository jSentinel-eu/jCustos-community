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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

/**
 * Recovery codes for accounts with security keys or TOTP (decision WebAuthn-5, Architecture
 * 3.2, 4.4, 5.7 of 00.86.00): single-use codes that replace the second factor once when it is
 * lost. One generation of codes per account; a new generation retires every older one; the
 * codes are shown exactly once and stored only as KDF hashes; every redemption runs on the
 * recovery-code path with its own attempt counter; and an account whose rule has a hardware
 * requirement holds none.
 *
 * <p>{@link DefaultRecoveryCodeService} is the implementation over the single-use token core of
 * ER07-B.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface RecoveryCodeService {

  /**
   * Issues a new generation of codes for a holder who is signed in, and retires every older
   * one. Requires a fresh proof of {@code freshSession}.
   *
   * @param tenant       the tenant of the subject bound to the session; non-null
   * @param subject      the subject bound to the session; non-null
   * @param freshSession the session that must hold the fresh proof; non-null
   * @return the codes, to be shown once; or {@link RecoveryCodeError.NotAllowedForAccount},
   *     {@link RecoveryCodeError.FreshProofRequired}, {@link RecoveryCodeError.Throttled} (since
   *     00.87.00, SC109: the account regenerated too often) or
   *     {@link RecoveryCodeError.Unavailable}
   */
  Result<IssuedRecoveryCodes, RecoveryCodeError> regenerate(TenantId tenant, SubjectId subject,
                                                            SessionId freshSession);

  /**
   * Redeems a code in place of the second factor: after the password in the two-factor mode,
   * or after the user name in the passwordless mode. The caller has resolved the account; the
   * code is checked against that account only. An implementation answers an unknown, locked or
   * otherwise refused account as it answers a wrong code - with
   * {@link RecoveryCodeError.Rejected} and at the same cost - so that the call reveals neither
   * the existence nor the status of an account (CWE-204, CWE-208).
   *
   * @param tenant  the tenant of the account; non-null
   * @param subject the account; non-null
   * @param attempt the user name and client address the attempt counter of the recovery-code
   *                path is keyed on, and the session, if any, for the audit; non-null
   * @param code    the code as the holder entered it; non-null. The service does not destroy it.
   * @return the redemption with the proof for the session; or
   *     {@link RecoveryCodeError.Rejected}, {@link RecoveryCodeError.Throttled} or
   *     {@link RecoveryCodeError.Unavailable}
   */
  Result<RecoveryRedemption, RecoveryCodeError> redeem(TenantId tenant, SubjectId subject,
                                                       LoginAttemptContext attempt,
                                                       SecretValue code);

  /**
   * How many unused codes of the current generation the account holds.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the number of open, unexpired codes
   */
  int remaining(TenantId tenant, SubjectId subject);

  /**
   * Retires every open code of the account - for the administrative reset (Architecture 5.8),
   * the redemption of an emergency enrolment link (SC040, since 00.87.00), or by the
   * application's admin path after an account takeover (step 3a of the playbook
   * {@code account-takeover.md}, SC169). No status change calls it: an account that is locked,
   * disabled or compromised keeps its codes until this method or a security-key reset retires
   * them. Not audited here; the caller audits what caused it.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @return the number of codes retired
   */
  int retireAll(TenantId tenant, SubjectId subject);
}
