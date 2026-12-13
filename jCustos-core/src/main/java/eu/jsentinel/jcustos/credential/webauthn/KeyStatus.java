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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Lifecycle status of a registered security key (Architecture 3.1 of 00.86.00). A key that is
 * no longer usable stays in the store with its status, so that the account holder and the
 * administrator can see what happened to it.
 *
 * <p>{@link #REVOKED} is final: no store accepts a change from it to another status.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum KeyStatus {

  /** The key may be used for every ceremony its account's rule allows. */
  ACTIVE,

  /**
   * The signature counter went backwards although the key counts - a sign of a cloned
   * authenticator (Architecture 6.3). The key is refused until an administrator or the account
   * holder decides.
   */
  SUSPENDED_COUNTER_REGRESSION,

  /** Withdrawn by the account holder or an administrator; never usable again. */
  REVOKED;

  /**
   * Whether a key in this status may sign in.
   *
   * @return {@code true} for {@link #ACTIVE} only
   */
  public boolean usable() {
    return this == ACTIVE;
  }
}
