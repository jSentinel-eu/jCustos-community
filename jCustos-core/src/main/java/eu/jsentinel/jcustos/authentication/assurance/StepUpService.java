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
package eu.jsentinel.jcustos.authentication.assurance;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

/**
 * Step-up on the session's assurance (Architecture 4.3, 5.4 of 00.86.00): whether a session
 * holds a fresh enough proof for a {@link StepUpRequirement}, and the recording of the proofs
 * the ceremony adapters verified. {@link StoreBackedStepUpService} is the implementation over an
 * {@link AuthenticationAssuranceStore}.
 *
 * <p>Every method names the tenant and subject the caller has bound to the session. A stored
 * assurance of anybody else never meets a requirement and never receives a proof (CWE-384);
 * a session without a stored assurance meets nothing (fail closed, see
 * {@link AuthenticationAssuranceStore}).
 *
 * <p>The proofs are verified by the ceremony adapters (security key, TOTP, recovery code,
 * federated login) before they reach this service; the service never creates a proof itself.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface StepUpService {

  /**
   * Checks the session against a requirement at the current time.
   *
   * @param session     the session; non-null
   * @param tenant      the tenant of the subject bound to the session; non-null
   * @param subject     the subject bound to the session; non-null
   * @param requirement the requirement; non-null
   * @return {@link StepUpCheck.Satisfied} with the proof that meets the requirement, otherwise
   *         {@link StepUpCheck.Required} with the methods the account can use
   */
  StepUpCheck check(SessionId session, TenantId tenant, SubjectId subject,
                    StepUpRequirement requirement);

  /**
   * Records a verified proof in the session's assurance - after a sign-in or a second factor.
   *
   * @param session the session; non-null
   * @param tenant  the tenant of the subject; non-null
   * @param subject the subject the proof is of; non-null
   * @param proof   the verified proof; non-null
   * @return the assurance after the change, or the store's refusal
   */
  Result<AuthenticationAssurance, AssuranceStoreRefusal> recordProof(SessionId session,
                                                                     TenantId tenant,
                                                                     SubjectId subject,
                                                                     AuthenticationProof proof);

  /**
   * Completes a step-up: records the verified proof and checks the requirement again. When the
   * session now meets it, a {@code StepUpSatisfied} audit event is published with the
   * requirement's {@linkplain StepUpRequirement#stepUpMethod() method token}.
   *
   * @param session     the session; non-null
   * @param tenant      the tenant of the subject; non-null
   * @param subject     the subject the proof is of; non-null
   * @param proof       the verified proof of the step-up ceremony; non-null
   * @param requirement the requirement the step-up was asked for; non-null
   * @param route       the route or REST path that asked for the step-up, or {@code null}
   * @return the check after recording the proof - {@link StepUpCheck.Required} when the proof
   *         does not meet the requirement (for example a key without user verification) - or
   *         the store's refusal
   */
  Result<StepUpCheck, AssuranceStoreRefusal> completeStepUp(SessionId session, TenantId tenant,
                                                            SubjectId subject,
                                                            AuthenticationProof proof,
                                                            StepUpRequirement requirement,
                                                            String route);

  /**
   * Removes the assurance of every session of a subject, so that no proof recorded before
   * meets a requirement any more - when the subject's sessions are revoked, for example by the
   * administrative reset of its security keys (Architecture 5.8; RF01 of 00.86.00), the
   * redemption of an emergency enrolment link (SC040 of 00.87.00) or the reset of its TOTP
   * credential (SC009 of 00.87.00).
   *
   * @param tenant  the tenant of the subject; non-null
   * @param subject the subject; non-null
   * @return the number of assurances removed; a failing store propagates its exception, so that
   *         the caller can fail closed
   */
  int removeAllFor(TenantId tenant, SubjectId subject);
}
