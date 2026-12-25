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

import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenStore;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.persistence.testkit.WebAuthnCeremonyStoreContract;

import java.util.Optional;

/**
 * Runs {@link WebAuthnCeremonyStoreContract} over the Eclipse-Store single-use table that
 * {@code EclipseStoreJCustosStorage.webAuthnCeremonyStore(Clock)} uses (S7): single consumption,
 * binding and tenant checks, the bound per binding under 32 real threads, and since 00.87.00 the
 * two capacity budgets of WA-CAP.
 */
class EclipseStoreWebAuthnCeremonyStoreContractTest extends EclipseStoreContractTestBase
    implements WebAuthnCeremonyStoreContract {

  @Override
  public SingleUseTokenStore<CeremonyRecord> newTokenStore(int maxPendingPerBinding) {
    return storage.singleUseTokenStore(CeremonyRecord.class, maxPendingPerBinding);
  }

  /**
   * A view with a bound of its own on the records of a purpose (WA-CAP). Two views share the
   * storage; the budgets stay apart because each purpose is a table of its own.
   */
  @Override
  public Optional<SingleUseTokenStore<CeremonyRecord>> newBoundedTokenStore(
      int maxPendingPerBinding, int maxRecords) {
    return Optional.of(new EclipseStoreSingleUseTokenStore<>(storage, CeremonyRecord.class,
        maxPendingPerBinding, maxRecords));
  }
}
