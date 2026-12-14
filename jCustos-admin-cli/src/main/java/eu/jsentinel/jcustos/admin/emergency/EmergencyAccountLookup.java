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
package eu.jsentinel.jcustos.admin.emergency;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Optional;

/**
 * Finds the account an operator names on the host command (00.86.00, S12). jCustos keeps no
 * directory of accounts of its own; the application answers from its user store, with the
 * account's effective roles and permissions.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface EmergencyAccountLookup {

  /**
   * @param tenant      the tenant; non-null
   * @param accountName the account as the operator typed it, usually the user name; non-blank
   * @return the account, empty when there is none of that name; a failure with a short,
   *     secret-free description when the user store cannot answer - the command then fails
   *     closed
   */
  Result<Optional<EmergencyAccount>, String> find(TenantId tenant, String accountName);
}
