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
package eu.jsentinel.jcustos.session.vaadin;

import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;

/**
 * SL212: a real in-memory version store whose reads fail while {@link #unavailable} is set - a
 * database that cannot be reached, for instance. Writes always reach the delegate. Synthetic
 * data only; shared by the tests of the login, the drift check and the change bridge.
 */
public final class InterruptibleVersionStore implements JCustosVersionStore {

  /** The store behind; tests raise versions through it directly. */
  public final InMemoryJCustosVersionStore delegate = new InMemoryJCustosVersionStore();

  /** While {@code true}, {@link #current(JCustosVersionKey)} throws. */
  public volatile boolean unavailable;

  @Override
  public JCustosVersion current(JCustosVersionKey key) {
    if (unavailable) {
      throw new IllegalStateException("version store unreachable while reading " + key);
    }
    return delegate.current(key);
  }

  @Override
  public JCustosVersion increment(JCustosVersionKey key) {
    return delegate.increment(key);
  }

  @Override
  public void reset(JCustosVersionKey key) {
    delegate.reset(key);
  }
}
