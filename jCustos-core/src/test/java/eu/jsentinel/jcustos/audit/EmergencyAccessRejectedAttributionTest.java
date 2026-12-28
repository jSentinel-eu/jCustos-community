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
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC066 (00.87.00, CWE-778, CWE-223): a refusal of the emergency host command names the host it
 * ran on and the account the operator asked for. The forms without them still construct - the
 * redemption in the web path uses them - and carry neither field, which keeps the bytes of
 * existing chain entries.
 */
@DisplayName("SC066 - host and requested account of EmergencyAccessRejected")
class EmergencyAccessRejectedAttributionTest {

  static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");

  @Test
  @DisplayName("the full form lists host and requested account before the tenant, which stays last")
  void fullForm() {
    EmergencyAccessRejected refusal = new EmergencyAccessRejected(T0, null,
        EmergencyAccessRejected.Reason.PUK_INVALID, null, 1, "tenant-a", "host-a", "alice");

    assertEquals("host-a", refusal.host());
    assertEquals("alice", refusal.requestedAccount());
    assertNull(refusal.subjectId(), "the requested account is no resolved account");
    assertEquals(List.of(Map.entry("reason", "PUK_INVALID"), Map.entry("refusals", "1"),
            Map.entry("host", "host-a"), Map.entry("requestedAccount", "alice"),
            Map.entry("tenant", "tenant-a")),
        List.copyOf(refusal.auditFields().entrySet()));
  }

  @Test
  @DisplayName("the older forms carry neither host nor requested account")
  void olderForms() {
    for (EmergencyAccessRejected refusal : List.of(
        new EmergencyAccessRejected(T0, "bob", EmergencyAccessRejected.Reason.PASSWORD_INVALID,
            "sid-1"),
        new EmergencyAccessRejected(T0, "bob", EmergencyAccessRejected.Reason.PASSWORD_INVALID,
            "sid-1", 2),
        new EmergencyAccessRejected(T0, "bob", EmergencyAccessRejected.Reason.PASSWORD_INVALID,
            "sid-1", 2, "tenant-b"))) {
      assertNull(refusal.host(), refusal.toString());
      assertNull(refusal.requestedAccount(), refusal.toString());
      assertFalse(refusal.auditFields().containsKey("host"), refusal.toString());
      assertFalse(refusal.auditFields().containsKey("requestedAccount"), refusal.toString());
      assertEquals(SessionRef.of("sid-1"), refusal.sessionRef());
    }
  }

  @Test
  @DisplayName("blank host and requested account become absent")
  void blankBecomesAbsent() {
    EmergencyAccessRejected refusal = new EmergencyAccessRejected(T0, null,
        EmergencyAccessRejected.Reason.MALFORMED, null, 1, null, " ", "\t");
    assertNull(refusal.host());
    assertNull(refusal.requestedAccount());
  }

  @Test
  @DisplayName("the requested account is scrubbed and bounded to 128 characters")
  void requestedAccountIsScrubbedAndBounded() {
    String typed = "alice\n[main] INFO FORGED‮" + "x".repeat(300);
    EmergencyAccessRejected refusal = new EmergencyAccessRejected(T0, null,
        EmergencyAccessRejected.Reason.PUK_INVALID, null, 1, null, "host-a", typed);

    String recorded = refusal.requestedAccount();
    assertEquals(LogFieldScrubber.MAX_BOUNDED_LENGTH, recorded.length());
    assertTrue(recorded.startsWith("alice?[main]"), recorded);
    assertFalse(recorded.contains("\n") || recorded.contains("‮"), recorded);
  }
}
