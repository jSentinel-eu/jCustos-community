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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

/**
 * Ends the sign-ins of a subject that are still waiting for their second factor - for
 * example the open interim tokens of {@code RestSecondFactorTokens} in {@code jCustos-rest}.
 * {@link RevokingCredentialChangeListener} calls it after every credential change
 * ({@link RevokingCredentialChangeListener.Builder#pendingSignIns(PendingSignInRetirer)}), so
 * that a sign-in whose password step predates a password change or reset cannot be finished
 * afterwards (SC016, CWE-613, CWE-367).
 *
 * <p>Both methods are abstract on purpose: a default that retires nothing would let an
 * implementation fall back silently to the behaviour this interface closes.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public interface PendingSignInRetirer {

  /**
   * Retires the subject's pending sign-ins in the implementation's own tenant - for a change
   * reported without a tenant.
   *
   * @param subject the subject; non-null
   * @return the number of pending sign-ins ended, or a failure with a stable code when they
   *         could not be ended (counted as a failed step of the listener)
   */
  Result<Integer, String> retireOpen(SubjectId subject);

  /**
   * Retires the subject's pending sign-ins in {@code tenant} - for a change reported with the
   * tenant of the account (SC002).
   *
   * @param tenant  the tenant of the change; non-null
   * @param subject the subject; non-null
   * @return the number of pending sign-ins ended, or a failure with a stable code when they
   *         could not be ended (counted as a failed step of the listener)
   */
  Result<Integer, String> retireOpen(TenantId tenant, SubjectId subject);
}
