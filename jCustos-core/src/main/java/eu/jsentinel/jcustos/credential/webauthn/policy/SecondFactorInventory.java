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
package eu.jsentinel.jcustos.credential.webauthn.policy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * What an account holds of the factors a rule counts, as the input of
 * {@link SecurityKeyPolicyEvaluator#statusOf(EffectiveSecurityKeyRule, SecondFactorInventory,
 * java.time.Instant)}. The caller counts only keys that are active and match the rule's key
 * class today (Architecture 6.4: a key that no longer matches a tightened allow list does not
 * count).
 *
 * @param compliantActiveKeys the active keys that match the rule's key class; not negative
 * @param totpActive          whether the account has an active TOTP credential
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecondFactorInventory(int compliantActiveKeys, boolean totpActive) {

  /** Validates the key count. */
  public SecondFactorInventory {
    if (compliantActiveKeys < 0) {
      throw new IllegalArgumentException("compliantActiveKeys must not be negative, was "
          + compliantActiveKeys);
    }
  }
}
