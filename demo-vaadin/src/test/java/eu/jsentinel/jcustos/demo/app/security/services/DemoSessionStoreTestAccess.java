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
package eu.jsentinel.jcustos.demo.app.security.services;

import eu.jsentinel.jcustos.session.SessionStore;

/**
 * Test-only bridge to the package-private seam of {@link DemoSessionStoreProvider} (SL106):
 * lets tests in other packages install a store whose {@code save} fails. It lives in the test
 * sources, so the demo's main code offers no way to swap the inventory store.
 */
public final class DemoSessionStoreTestAccess {

  private DemoSessionStoreTestAccess() {
  }

  /**
   * Installs {@code store} as the shared inventory store; put the returned store back
   * afterwards.
   *
   * @param store the store to hand out; must not be {@code null}
   * @return the store handed out until now
   */
  public static SessionStore replaceSessionStore(SessionStore store) {
    return DemoSessionStoreProvider.replaceForTest(store);
  }
}
