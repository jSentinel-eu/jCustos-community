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

import eu.jsentinel.jcustos.authentication.RefreshTokenStore;
import eu.jsentinel.jcustos.persistence.testkit.RefreshTokenStoreContract;
import org.junit.jupiter.api.AfterEach;

import java.util.Optional;

class EclipseStoreRefreshTokenStoreContractTest
    extends EclipseStoreContractTestBase
    implements RefreshTokenStoreContract {

  /** Closes the storage and opens it again at the same directory: a real restart (SL199). */
  @Override
  public RefreshTokenStore reopen(RefreshTokenStore store) {
    return restart(EclipseStoreJCustosStorage::refreshTokenStore);
  }

  @Override
  public RefreshTokenStore newStore() {
    return storage.refreshTokenStore();
  }

  /** A second storage with an explicit bound, opened by {@link #newBoundedStore}. */
  private EclipseStoreJCustosStorage boundedStorage;

  @Override
  public Optional<RefreshTokenStore> newBoundedStore(int maxEntries) {
    boundedStorage = EclipseStoreJCustosStorage.openAt(tempDir.resolve("bounded"), maxEntries);
    return Optional.of(boundedStorage.refreshTokenStore());
  }

  @AfterEach
  void closeBoundedStorage() {
    if (boundedStorage != null) {
      boundedStorage.close();
    }
  }
}
