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

import eu.jsentinel.jcustos.authentication.RememberMeTokenRecord;
import eu.jsentinel.jcustos.authentication.RememberMeTokenStore;
import eu.jsentinel.jcustos.authentication.StoreBackedRememberMeService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL020 (CWE-613): the successor's hash in the trail of a remember-me rotation survives a
 * restart of the Eclipse-Store storage, and a sign-out with the old cookie after the restart
 * still revokes the successor. Real storage in a temporary directory, closed and reopened.
 */
@DisplayName("SL020 - EclipseStoreRememberMeTokenStore keeps the successor of a rotation across a restart")
class EclipseStoreRememberMeTrailRestartTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final Instant EXPIRY = T0.plus(Duration.ofDays(14));
  private static final SubjectId ALICE = SubjectId.of("alice");

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("findRotated names the successor after a close/reopen")
  void successorSurvivesRestart() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      RememberMeTokenStore store = storage.rememberMeTokenStore();
      store.save(new RememberMeTokenRecord("old", TenantId.DEFAULT, ALICE, T0, EXPIRY));
      assertTrue(store.rotate("old", new RememberMeTokenRecord("next", TenantId.DEFAULT, ALICE,
          T0.plusSeconds(1), EXPIRY), T0.plusSeconds(1)));
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      assertEquals(Optional.of("next"),
          reopened.rememberMeTokenStore().findRotated("old").orElseThrow().successor());
    }
  }

  @Test
  @DisplayName("revoke with the old cookie after a restart revokes the successor")
  void revokeAfterRestartReachesTheSuccessor() {
    Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
    AtomicLong counter = new AtomicLong();
    String oldCookie;
    String successor;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      StoreBackedRememberMeService service = new StoreBackedRememberMeService(
          storage.rememberMeTokenStore(), new Sha256TokenHasher(), TenantId.DEFAULT, clock,
          () -> "remember-me-" + counter.incrementAndGet());
      oldCookie = service.issue(ALICE, Duration.ofDays(14)).plainToken();
      successor = service.rotate(oldCookie).orElseThrow().plainToken();
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      StoreBackedRememberMeService service = new StoreBackedRememberMeService(
          reopened.rememberMeTokenStore(), new Sha256TokenHasher(), TenantId.DEFAULT, clock,
          () -> "remember-me-" + counter.incrementAndGet());
      assertTrue(service.validate(successor).isPresent());
      assertTrue(service.revoke(oldCookie));
      assertTrue(service.validate(successor).isEmpty(), "the successor ends with the sign-out");
    }
  }
}
