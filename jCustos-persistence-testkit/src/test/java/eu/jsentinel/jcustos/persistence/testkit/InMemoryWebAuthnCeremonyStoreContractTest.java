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

import eu.jsentinel.jcustos.credential.token.single.InMemorySingleUseTokenStore;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;

import java.util.Optional;

/**
 * Runs {@link WebAuthnCeremonyStoreContract} over {@link InMemorySingleUseTokenStore}, the store
 * {@code WebAuthnCeremonyStore.inMemory} uses (S2b).
 */
class InMemoryWebAuthnCeremonyStoreContractTest implements WebAuthnCeremonyStoreContract {

  @Override
  public SingleUseTokenStore<CeremonyRecord> newTokenStore(int maxPendingPerBinding) {
    return new InMemorySingleUseTokenStore<>(10_000, maxPendingPerBinding);
  }

  @Override
  public Optional<SingleUseTokenStore<CeremonyRecord>> newBoundedTokenStore(
      int maxPendingPerBinding, int maxRecords) {
    return Optional.of(new InMemorySingleUseTokenStore<>(maxRecords, maxPendingPerBinding));
  }
}
