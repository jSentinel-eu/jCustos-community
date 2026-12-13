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

import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;

import java.util.Optional;

/** Runs {@link TotpCredentialStoreContract} against {@link InMemoryTotpCredentialStore} (T2). */
class InMemoryTotpCredentialStoreContractTest implements TotpCredentialStoreContract {

  @Override
  public TotpCredentialStore newStore() {
    return new InMemoryTotpCredentialStore();
  }

  @Override
  public Optional<TotpCredentialStore> newBoundedStore(int maxEntries) {
    return Optional.of(new InMemoryTotpCredentialStore(maxEntries));
  }

  @Override
  public boolean processScoped() {
    return true;
  }
}
