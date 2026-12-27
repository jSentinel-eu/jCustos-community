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
package eu.jsentinel.jcustos.persistence.testkit;

import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.VersionBumpingRoleAssignmentStore;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;

/**
 * S5c (00.86.00): the version-raising decorator keeps the {@link RoleAssignmentStoreContract}
 * of the in-memory store it wraps.
 */
class VersionBumpingInMemoryRoleAssignmentStoreContractTest implements RoleAssignmentStoreContract {

  /** The store under test lives as long as its process; its restart tests read it again (SL199). */
  @Override
  public boolean processScoped() {
    return true;
  }
  @Override
  public RoleAssignmentStore newStore() {
    return new VersionBumpingRoleAssignmentStore(new InMemoryRoleAssignmentStore(),
        new InMemoryJCustosVersionStore());
  }
}
