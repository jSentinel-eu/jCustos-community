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

import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionStore;

import java.util.Optional;

/**
 * Runs every default test in {@link SessionStoreContract} against the
 * {@link InMemorySessionStore} default.
 */
class InMemorySessionStoreContractTest implements SessionStoreContract {

  /** The store under test lives as long as its process; its restart tests read it again (SL199). */
  @Override
  public boolean processScoped() {
    return true;
  }

  @Override
  public SessionStore newStore() {
    return new InMemorySessionStore();
  }

  /** SB89: the in-memory session store has no bound on its records. */
  @Override
  public Optional<SessionStore> newBoundedStore(int maxRecords) {
    return Optional.empty();
  }
}
