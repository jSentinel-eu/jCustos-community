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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB26 (CWE-613): a logout of all sessions through {@link StoreBackedSubjectSessionRegistry}
 * over the Eclipse-Store session store leaves {@code REVOKED} records, not gaps - so a node that
 * never saw a session, or that restarted, still refuses it. Real storage on a temp directory.
 */
@DisplayName("SB26 - clearAll over the Eclipse-Store session store keeps REVOKED records across a restart")
class EclipseStoreLogoutAllSessionsTest {

  private static final Instant T0 = Instant.parse("2026-12-08T10:00:00Z");
  private static final SubjectId ALICE = new SubjectId("alice");
  private static final SubjectId BOB = new SubjectId("bob");

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("alice's records are REVOKED and still there after a restart; bob's stays ACTIVE; register does not revive")
  void clearAllRevokesPersistently() {
    Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      StoreBackedSubjectSessionRegistry registry = new StoreBackedSubjectSessionRegistry(
          storage.sessionStore(), TenantId.DEFAULT, clock);
      registry.register(ALICE, "ref-alice-1");
      registry.register(ALICE, "ref-alice-2");
      registry.register(BOB, "ref-bob-1");

      assertEquals(Set.of("ref-alice-1", "ref-alice-2"), Set.copyOf(registry.clearAll(ALICE)));
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      SessionStore store = reopened.sessionStore();
      for (String id : Set.of("ref-alice-1", "ref-alice-2")) {
        assertEquals(SessionStatus.REVOKED, store.findById(new SessionId(id)).orElseThrow(
            () -> new AssertionError("a revocation is a record, not a deletion: " + id)).status());
      }
      assertEquals(SessionStatus.ACTIVE, store.findById(new SessionId("ref-bob-1")).orElseThrow().status());

      StoreBackedSubjectSessionRegistry registry = new StoreBackedSubjectSessionRegistry(
          store, TenantId.DEFAULT, clock);
      registry.register(ALICE, "ref-alice-1");
      assertEquals(SessionStatus.REVOKED, store.findById(new SessionId("ref-alice-1")).orElseThrow().status(),
          "a request of the revoked session must not revive its record (JS-SEC-131)");
      assertTrue(registry.sessionsOf(ALICE).isEmpty());
    }
  }
}
