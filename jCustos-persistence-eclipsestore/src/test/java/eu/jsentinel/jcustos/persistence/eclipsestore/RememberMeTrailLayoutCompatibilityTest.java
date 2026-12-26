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

import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL020: a storage written by 00.86.00, whose remember-me rotation trail has no successor
 * component, opens with the three-component {@link RememberMeTokenStore.RotatedToken}; the old
 * trail reads back without a successor, and a sign-out with the rotated-away cookie revokes every
 * token of the subject (fail closed) and nobody else's. The storage is a test resource written
 * with the released 00.86.00 artefacts (RememberMeTrailFixtureWriter).
 */
@DisplayName("SL020 - a remember-me trail written by 00.86.00 opens and its revoke fails closed")
class RememberMeTrailLayoutCompatibilityTest {

  private static final Instant AFTER_FIXTURE = LegacyStorageFixtures.T0.plusSeconds(3600);
  private static final Sha256TokenHasher HASHER = new Sha256TokenHasher();

  @TempDir
  Path tempDir;

  private static StoreBackedRememberMeService service(EclipseStoreJCustosStorage storage) {
    return new StoreBackedRememberMeService(storage.rememberMeTokenStore(), HASHER,
        TenantId.DEFAULT, Clock.fixed(AFTER_FIXTURE, ZoneOffset.UTC), () -> "unused-token");
  }

  @Test
  @DisplayName("the old trail reads back without a successor, and the live tokens are kept")
  void oldTrailHasNoSuccessor() throws Exception {
    LegacyStorageFixtures.copyTo(LegacyStorageFixtures.REMEMBER_ME_TRAIL_WRITTEN_BY_00_86_00,
        tempDir);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RememberMeTokenStore store = storage.rememberMeTokenStore();
      RememberMeTokenStore.RotatedToken trail =
          store.findRotated(HASHER.hash("fixture-alice-laptop".toCharArray())).orElseThrow();
      assertEquals(Optional.empty(), trail.successor());
      assertEquals(LegacyStorageFixtures.T0, trail.rotatedAt());
      StoreBackedRememberMeService service = service(storage);
      assertTrue(service.validate("fixture-alice-laptop-rotated").isPresent());
      assertTrue(service.validate("fixture-alice-tablet").isPresent());
      assertTrue(service.validate("fixture-bob-laptop").isPresent());
    }
  }

  @Test
  @DisplayName("revoke with the rotated-away cookie ends every token of alice, keeps bob's, and survives a restart")
  void revokeFallsBackToTheSubject() throws Exception {
    LegacyStorageFixtures.copyTo(LegacyStorageFixtures.REMEMBER_ME_TRAIL_WRITTEN_BY_00_86_00,
        tempDir);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      StoreBackedRememberMeService service = service(storage);
      assertTrue(service.revoke("fixture-alice-laptop"));
      assertTrue(service.validate("fixture-alice-laptop-rotated").isEmpty());
      assertTrue(service.validate("fixture-alice-tablet").isEmpty());
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      StoreBackedRememberMeService service = service(reopened);
      assertTrue(service.validate("fixture-alice-laptop-rotated").isEmpty());
      assertTrue(service.validate("fixture-bob-laptop").isPresent(), "another subject is untouched");
    }
  }
}
