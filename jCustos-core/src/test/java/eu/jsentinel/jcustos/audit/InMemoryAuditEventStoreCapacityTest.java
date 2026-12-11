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
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB66 (CWE-770, CWE-400): the explicit capacity of {@link InMemoryAuditEventStore},
 * driven through a real {@link StoreBackedJCustosAuditService}. No mocks.
 */
@DisplayName("InMemoryAuditEventStore capacity (SB66)")
class InMemoryAuditEventStoreCapacityTest {

  private static final Instant T0 = Instant.parse("2026-12-01T00:00:00Z");

  private static LoginFailed failedLogin(int i) {
    return new LoginFailed(T0.plusMillis(i), "user-" + i, "203.0.113.7", "Unknown user");
  }

  @Test
  @DisplayName("a store with capacity 1000 keeps the newest 1000 of 200 000 events and counts the rest")
  void boundedStoreEvictsOldest() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore(1000);
    StoreBackedJCustosAuditService service = new StoreBackedJCustosAuditService(store);

    for (int i = 0; i < 200_000; i++) {
      service.publish(failedLogin(i));
    }

    assertEquals(1000, store.size());
    assertEquals(199_000L, store.evictedCount());
    List<AuditEvent> all = service.query(AuditQuery.all());
    assertTrue(all.contains(failedLogin(199_999)), "the newest event must be kept");
    assertFalse(all.contains(failedLogin(0)), "the oldest event must be evicted");
    assertEquals(failedLogin(199_000), all.getFirst(), "insertion order is kept");
    assertEquals(1000, store.capacity().orElseThrow());
  }

  @Test
  @DisplayName("the no-argument store stays unbounded: no silent truncation")
  void defaultStoreIsUnbounded() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    StoreBackedJCustosAuditService service = new StoreBackedJCustosAuditService(store);

    for (int i = 0; i < 5000; i++) {
      service.publish(failedLogin(i));
    }

    assertEquals(5000, store.size());
    assertEquals(0L, store.evictedCount());
    assertTrue(store.capacity().isEmpty());
  }

  @Test
  @DisplayName("purgeOlderThan still works on a bounded store and is not counted as eviction")
  void purgeIsNotEviction() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore(10);
    for (int i = 0; i < 10; i++) {
      store.append(TenantId.DEFAULT, failedLogin(i));
    }

    assertEquals(5, store.purgeOlderThan(T0.plusMillis(5)));
    assertEquals(5, store.size());
    assertEquals(0L, store.evictedCount());
  }

  @Test
  @DisplayName("a capacity of zero or below is refused")
  void nonPositiveCapacityIsRefused() {
    assertThrows(IllegalArgumentException.class, () -> new InMemoryAuditEventStore(0));
    assertThrows(IllegalArgumentException.class, () -> new InMemoryAuditEventStore(-1));
  }
}
