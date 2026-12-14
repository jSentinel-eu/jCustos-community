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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RF02 (exit review of 00.86.00): {@link EclipseStoreJCustosStorage#authenticationAssuranceStore(
 * Duration)} checks the lifetime before it touches the storage. An invalid lifetime used to
 * create the assurance table first and only then fail in the store's constructor. Real storage
 * in a temporary directory; no mocks.
 */
@DisplayName("RF02 - an invalid session lifetime leaves the storage untouched")
class EclipseStoreAuthenticationAssuranceLifetimeTest {

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("zero, negative and null lifetimes are refused before the table is created")
  void invalidLifetimeCreatesNoTable() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      IllegalArgumentException zero = assertThrows(IllegalArgumentException.class,
          () -> storage.authenticationAssuranceStore(Duration.ZERO));
      assertEquals("maxSessionLifetime must be positive: PT0S", zero.getMessage());
      assertThrows(IllegalArgumentException.class,
          () -> storage.authenticationAssuranceStore(Duration.ofSeconds(-1)));
      assertThrows(NullPointerException.class,
          () -> storage.authenticationAssuranceStore(null));
      assertNull(storage.read(() -> storage.tables().authenticationAssurances),
          "no table for a refused lifetime");

      assertNotNull(storage.authenticationAssuranceStore(Duration.ofHours(1)));
      assertNotNull(storage.read(() -> storage.tables().authenticationAssurances),
          "a valid lifetime creates the table as before");
    }
  }
}
