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
package eu.jsentinel.jcustos.authorization.api.roles;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Hears of the role changes made through a {@link VersionBumpingRoleAssignmentStore}
 * (Architecture-WebAuthn 2.2, 5.5 of 00.86.00). The security-key requirement of a newly
 * assigned role is recorded through such a listener.
 *
 * <p>The listeners run on the calling thread after the change was stored and the security
 * version raised. A listener that throws is logged and skipped; the change stands.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface RoleAssignmentChangeListener {

  /**
   * Called once per stored change.
   *
   * @param change the change; non-null
   */
  void onRoleAssignmentChanged(RoleAssignmentChange change);
}
