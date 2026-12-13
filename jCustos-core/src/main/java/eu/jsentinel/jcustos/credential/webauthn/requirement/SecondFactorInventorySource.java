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
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecondFactorInventory;
import eu.jsentinel.jcustos.logout.SubjectId;

/**
 * Counts what an account holds of the factors a rule counts - the input of
 * {@link eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator#statusOf}
 * (Architecture-WebAuthn 3.3, 6.4 of 00.86.00). {@link StoreSecondFactorInventorySource} is the
 * implementation over the jCustos stores.
 *
 * <p>An implementation counts only keys that are active and match the rule's key class today. It
 * may throw when its store fails; the callers in this package then treat the account as holding
 * nothing (fail closed).</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface SecondFactorInventorySource {

  /**
   * What the account holds against {@code rule}.
   *
   * @param tenant  the tenant; non-null
   * @param subject the account; non-null
   * @param rule    the account's effective rule; non-null
   * @return the inventory, never {@code null}
   */
  SecondFactorInventory inventoryOf(TenantId tenant, SubjectId subject,
                                    EffectiveSecurityKeyRule rule);
}
