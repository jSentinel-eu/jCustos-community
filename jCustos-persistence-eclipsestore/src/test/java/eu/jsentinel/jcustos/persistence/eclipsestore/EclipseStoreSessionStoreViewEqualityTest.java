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

import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

/**
 * ER43 (CWE-1108): {@link EclipseStoreJCustosStorage#sessionStore()} returns a new view on
 * every call. Views onto the same storage are equal, so the process-global Vaadin holders
 * accept the store of the same storage again; views onto different storages are not.
 */
@DisplayName("ER43 - session store views of the same storage are equal")
class EclipseStoreSessionStoreViewEqualityTest {

  @TempDir
  Path first;

  @TempDir
  Path second;

  @Test
  @DisplayName("two views of one storage are equal, views of two storages are not")
  void viewsOfTheSameStorageAreEqual() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(first);
         EclipseStoreJCustosStorage other = EclipseStoreJCustosStorage.openAt(second)) {
      SessionStore view = storage.sessionStore();
      SessionStore again = storage.sessionStore();

      assertNotSame(view, again);
      assertEquals(view, again);
      assertEquals(view.hashCode(), again.hashCode());
      assertNotEquals(view, other.sessionStore());
      assertNotEquals(view, storage.auditEventStore());
    }
  }
}
