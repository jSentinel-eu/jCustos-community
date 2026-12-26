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

import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * SL009 (JS-SEC-117, CWE-532): a {@link LoginSucceeded} with a raw session id, published through
 * the real store-backed audit service into the real Eclipse-Store audit store, is on disk with
 * the {@link SessionRef} only - also after a restart. Until 00.87.00 the record kept the raw id,
 * and the store wrote it to disk.
 */
@DisplayName("EclipseStoreAuditEventStore - only the session reference reaches the disk (SL009)")
class EclipseStoreAuditSessionRefTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  /** A synthetic raw session id. */
  private static final String RAW = "node0x3f9a1c7e2b4d5e6f708192a3b4c5d6e7";

  @TempDir
  Path tempDir;

  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a raw session id is stored and read back as its reference")
  void rawSessionIdIsStoredAsReference() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(tempDir)) {
      new StoreBackedJCustosAuditService(storage.auditEventStore())
          .publish(new LoginSucceeded(T0, "alice", "127.0.0.1", RAW));
    }

    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(tempDir)) {
      List<AuditEnvelope> stored =
          reopened.auditEventStore().query(TenantId.DEFAULT, AuditQuery.all());
      assertEquals(1, stored.size());
      LoginSucceeded event = (LoginSucceeded) stored.getFirst().event();
      assertEquals(SessionRef.of(RAW), event.sessionId());
      assertFalse(event.toString().contains(RAW));
    }
  }
}
