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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.persistence.testkit.RememberMeTokenStoreContract;

class EclipseStoreRememberMeTokenStoreContractTest
    extends EclipseStoreContractTestBase
    implements RememberMeTokenStoreContract {

  /** Closes the storage and opens it again at the same directory: a real restart (SL199). */
  @Override
  public RememberMeTokenStore reopen(RememberMeTokenStore store) {
    return restart(EclipseStoreJCustosStorage::rememberMeTokenStore);
  }

  @Override
  public RememberMeTokenStore newStore() {
    return storage.rememberMeTokenStore();
  }
}
