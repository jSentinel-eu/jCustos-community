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

import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;

import java.time.Duration;
import java.util.Optional;

/**
 * Runs {@link AuthenticationAssuranceStoreContract} against
 * {@link InMemoryAuthenticationAssuranceStore} (S2b).
 */
class InMemoryAuthenticationAssuranceStoreContractTest
    implements AuthenticationAssuranceStoreContract {

  @Override
  public AuthenticationAssuranceStore newStore() {
    return new InMemoryAuthenticationAssuranceStore();
  }

  @Override
  public Optional<AuthenticationAssuranceStore> newBoundedStore(int maxEntries) {
    return Optional.of(new InMemoryAuthenticationAssuranceStore(maxEntries));
  }

  @Override
  public Optional<AuthenticationAssuranceStore> newBoundedStore(int maxEntries,
                                                                Duration maxSessionLifetime) {
    return Optional.of(new InMemoryAuthenticationAssuranceStore(maxEntries, maxSessionLifetime));
  }

  /** The in-memory store lives as long as its process. */
  @Override
  public boolean processScoped() {
    return true;
  }
}
