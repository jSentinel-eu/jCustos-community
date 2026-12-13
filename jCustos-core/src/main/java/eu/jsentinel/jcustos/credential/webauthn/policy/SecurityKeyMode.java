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
 * How a security key may be used at sign-in (Architecture 4.2 of 00.86.00, decision
 * WebAuthn-2 c). Several roles merge to the intersection of the ways they allow; an empty
 * intersection is a configuration error ({@code webauthn/policy-conflict}).
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum SecurityKeyMode {
  /** After the password, as second factor; the default for roles with a requirement. */
  SECOND_FACTOR,
  /** As the only factor (discoverable credential, user verification always required). */
  PASSWORDLESS,
  /** Both ways; the default for optional roles and the recommendation for administrators. */
  EITHER;

  /**
   * @return {@code true} for {@link #SECOND_FACTOR} and {@link #EITHER}
   */
  public boolean allowsSecondFactor() {
    return this != PASSWORDLESS;
  }

  /**
   * @return {@code true} for {@link #PASSWORDLESS} and {@link #EITHER}
   */
  public boolean allowsPasswordless() {
    return this != SECOND_FACTOR;
  }
}
