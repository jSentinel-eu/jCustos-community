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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * S12 (00.86.00): the default bound of the in-memory store. The store contract itself runs in
 * {@code jCustos-persistence-testkit} ({@code EmergencyAccessStoreContract}).
 */
@DisplayName("S12 - InMemoryEmergencyAccessStore")
class InMemoryEmergencyAccessStoreTest {

  static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final EmergencyAttemptLimit LIMIT = EmergencyAttemptLimit.DEFAULT;

  @Test
  @DisplayName("a new host beyond the default bound is refused (CWE-770)")
  void bounded() {
    EmergencyAccessStore store = new InMemoryEmergencyAccessStore();
    for (int i = 0; i < InMemoryEmergencyAccessStore.MAX_COUNTERS; i++) {
      store.admitAttempt(TENANT, "host-" + i, T0, LIMIT);
    }
    store.admitAttempt(TENANT, "host-0", T0, LIMIT);
    assertThrows(IllegalStateException.class,
        () -> store.admitAttempt(TENANT, "one-too-many", T0, LIMIT));
  }

  @Test
  @DisplayName("a bound outside 1 to MAX_COUNTERS is refused")
  void boundRange() {
    assertThrows(IllegalArgumentException.class, () -> new InMemoryEmergencyAccessStore(0));
    assertThrows(IllegalArgumentException.class,
        () -> new InMemoryEmergencyAccessStore(InMemoryEmergencyAccessStore.MAX_COUNTERS + 1));
  }
}
