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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * SC011 (00.87.00): the emergency access records carry the tenant they were made in, so that a
 * shared sink attributes them correctly. The forms up to 00.86.00 still construct and carry no
 * tenant field, which keeps the bytes of existing chain entries.
 */
@DisplayName("SC011 - tenant of the emergency access records")
class EmergencyAccessRecordTenantTest {

  static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");
  static final Instant LATER = T0.plusSeconds(1800);

  @Test
  @DisplayName("the forms up to 00.86.00 carry no tenant and no tenant field")
  void oldConstructors_noTenant() {
    EmergencyAccessIssued issued =
        new EmergencyAccessIssued(T0, "bob", "selector-1", LATER, "host-a");
    EmergencyAccessRejected single =
        new EmergencyAccessRejected(T0, "bob", EmergencyAccessRejected.Reason.PUK_INVALID, null);
    EmergencyAccessRejected counted = new EmergencyAccessRejected(T0, "bob",
        EmergencyAccessRejected.Reason.PUK_INVALID, null, 3);
    EmergencyAccessRedeemed redeemed =
        new EmergencyAccessRedeemed(T0, "bob", "selector-1", 2, "sid-1");

    for (MultiFactorAuditEvent event : List.of(issued, single, counted, redeemed)) {
      assertFalse(event.auditFields().containsKey("tenant"), event.toString());
    }
    assertNull(issued.tenant());
    assertNull(single.tenant());
    assertNull(counted.tenant());
    assertEquals(3, counted.refusals());
    assertNull(redeemed.tenant());
  }

  @Test
  @DisplayName("the tenant is the last audit field, a blank one is stored as null")
  void tenantLast_blankIsNull() {
    EmergencyAccessIssued issued =
        new EmergencyAccessIssued(T0, "bob", "selector-1", LATER, "host-a", "tenant-b");
    EmergencyAccessRejected rejected = new EmergencyAccessRejected(T0, "bob",
        EmergencyAccessRejected.Reason.PUK_INVALID, null, 1, "tenant-b");
    EmergencyAccessRedeemed redeemed =
        new EmergencyAccessRedeemed(T0, "bob", "selector-1", 2, null, "tenant-b");

    for (MultiFactorAuditEvent event : List.of(issued, rejected, redeemed)) {
      assertEquals("tenant", event.auditFields().lastEntry().getKey(), event.toString());
      assertEquals("tenant-b", event.auditFields().get("tenant"));
    }
    assertEquals(List.of("subject", "selector", "expiresAt", "host", "tenant"),
        List.copyOf(issued.auditFields().keySet()));
    assertNull(new EmergencyAccessIssued(T0, "bob", "selector-1", LATER, "host-a", " ")
        .tenant());
    assertNull(new EmergencyAccessRejected(T0, null, EmergencyAccessRejected.Reason.MALFORMED,
        null, 1, "").tenant());
    assertNull(new EmergencyAccessRedeemed(T0, "bob", "selector-1", 0, null, "\t").tenant());
  }
}
