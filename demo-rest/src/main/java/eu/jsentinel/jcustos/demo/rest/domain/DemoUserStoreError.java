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
package eu.jsentinel.jcustos.demo.rest.domain;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Why {@link DemoUserStore#deleteUser(String, String)} or
 * {@link DemoUserStore#setRole(String, DemoRole, String)} refused an account change (SL076,
 * sibling of JS-SEC-132).
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public enum DemoUserStoreError {
  /** No account of that name exists. */
  UNKNOWN_USER,
  /**
   * The account is the last one holding {@link DemoRole#ROLE_ADMIN}; deleting it or taking the
   * role away would leave nobody able to administer the demo, and the bootstrap cannot recover
   * a running instance (its token was invalidated after the first set-up).
   */
  LAST_ADMINISTRATOR
}
