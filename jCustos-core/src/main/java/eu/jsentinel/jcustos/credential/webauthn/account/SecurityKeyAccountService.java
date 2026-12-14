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
 * Self-service of the account holder for the own security keys (Architecture 4.5, 5.6, 7.1 of
 * 00.86.00): list them, rename them, remove them. Registering a key is a ceremony of the
 * {@link eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService}; this service covers
 * everything around it. {@link DefaultSecurityKeyAccountService} is the implementation over the
 * jCustos stores.
 *
 * <p>Every method names the tenant and subject <em>bound to the caller's session</em>; an
 * adapter never takes them from the request. A key of another account is answered as
 * {@link KeyChangeError.KeyNotFound} (CWE-639).</p>
 *
 * <p><strong>The last key.</strong> The holder cannot remove the last key that meets a
 * security-key requirement ({@link KeyChangeError.LastRequiredKey}): only an administrative
 * reset can (Architecture 5.6, 5.8). Any other key can always be removed at once, also when
 * the account falls short of the rule's minimum - a lost key must be revocable without delay.
 * The minimum is then enforced through the replacement period and the withheld roles
 * ({@link KeyRemoved#replacementDeadline()}).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface SecurityKeyAccountService {

  /**
   * The keys of the account and where it stands against its rule.
   *
   * @param tenant  the tenant of the subject bound to the session; non-null
   * @param subject the subject bound to the session; non-null
   * @return the keys, or {@link KeyChangeError.Unavailable} when the key store fails
   */
  Result<AccountKeys, KeyChangeError> myKeys(TenantId tenant, SubjectId subject);

  /**
   * Gives one of the account's keys a new label. Needs a signed-in session, no fresh proof: the
   * label changes nothing about what the key may do.
   *
   * @param tenant  the tenant of the subject bound to the session; non-null
   * @param subject the subject bound to the session; non-null
   * @param key     the key; non-null
   * @param label   the new label, normalised like
   *                {@link eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord#normalizeLabel};
   *                non-null
   * @return the key with its new label; {@link KeyChangeError.InvalidLabel},
   *         {@link KeyChangeError.KeyNotFound} or {@link KeyChangeError.Unavailable}
   */
  Result<SecurityKeySummary, KeyChangeError> rename(TenantId tenant, SubjectId subject,
                                                    CredentialId key, String label);

  /**
   * Removes one of the account's keys. Needs a fresh proof in the session
   * ({@link #removalProof()}) and is refused for the last key of a requirement.
   *
   * @param tenant       the tenant of the subject bound to the session; non-null
   * @param subject      the subject bound to the session; non-null
   * @param key          the key; non-null
   * @param freshSession the session that must hold the fresh proof; non-null
   * @return the removal; {@link KeyChangeError.KeyNotFound},
   *         {@link KeyChangeError.LastRequiredKey}, {@link KeyChangeError.LastPasswordlessKey},
   *         {@link KeyChangeError.FreshProofRequired} or {@link KeyChangeError.Unavailable}
   */
  Result<KeyRemoved, KeyChangeError> remove(TenantId tenant, SubjectId subject, CredentialId key,
                                            SessionId freshSession);

  /**
   * The fresh proof {@link #remove} needs.
   *
   * @return the requirement
   */
  StepUpRequirement removalProof();

  /**
   * Records a verified proof of the holder in the session - the end of the step-up an adapter
   * runs after {@link KeyChangeError.FreshProofRequired} - and checks {@link #removalProof()}
   * again. The proof must come from a verified ceremony (a security-key assertion, a TOTP code);
   * the service never creates one itself.
   *
   * @param session the session; non-null
   * @param tenant  the tenant of the subject bound to the session; non-null
   * @param subject the subject bound to the session; non-null
   * @param proof   the verified proof; non-null
   * @return the check after recording; {@link KeyChangeError.Unavailable} when the proof could
   *         not be recorded
   */
  Result<StepUpCheck, KeyChangeError> confirmFreshProof(SessionId session, TenantId tenant,
                                                        SubjectId subject,
                                                        AuthenticationProof proof);
}
