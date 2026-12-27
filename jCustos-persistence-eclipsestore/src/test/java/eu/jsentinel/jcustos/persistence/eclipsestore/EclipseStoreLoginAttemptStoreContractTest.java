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

import eu.jsentinel.jcustos.bruteforce.LoginAttemptStore;
import eu.jsentinel.jcustos.persistence.testkit.AtomicLoginAttemptStoreContract;

import java.util.Optional;

class EclipseStoreLoginAttemptStoreContractTest
    extends EclipseStoreContractTestBase
    implements AtomicLoginAttemptStoreContract {

  /** Closes the storage and opens it again at the same directory: a real restart (SL199). */
  @Override
  public LoginAttemptStore reopen(LoginAttemptStore store) {
    return restart(EclipseStoreJCustosStorage::loginAttemptStore);
  }

  @Override
  public LoginAttemptStore newStore() {
    return storage.loginAttemptStore();
  }

  /** SB89: a storage of its own whose login-attempt table holds at most {@code maxKeys} keys. */
  @Override
  public Optional<LoginAttemptStore> newBoundedStore(int maxKeys) {
    return Optional.of(boundedStorage(maxKeys).loginAttemptStore());
  }

  /** JS-SEC-166: node B gets an adapter of its own over the same storage. */
  @Override
  public LoginAttemptStore secondNodeStore(LoginAttemptStore store) {
    return storage.loginAttemptStore();
  }
}
