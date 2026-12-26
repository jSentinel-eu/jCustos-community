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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SL206 (CWE-779, CWE-400): {@link AccessDenied}, {@link SessionInvalidated} and
 * {@link SessionExpired} carry an optional bundle count, like {@link ApiKeyDenied} since SL011.
 * A single refusal keeps the shape of 00.86.00 - no count, no {@code refusals} field - so its
 * canonical bytes and its sink line stay as they were; a bundle names its count.
 */
@DisplayName("SL206 - AccessDenied, SessionInvalidated and SessionExpired carry a bundle count")
class BundledRefusalRecordsTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final String REF = SessionRef.of("sid-1");

  @Test
  @DisplayName("the 4-argument constructors stand for one refusal and equal an explicit 1")
  void singleRefusal_keepsTheOldShape() {
    AccessDenied denied = new AccessDenied(T0, null, "/r", "Unauthenticated:x");
    assertNull(denied.refusals());
    assertEquals(1, denied.refusalCount());
    assertEquals(denied, new AccessDenied(T0, null, "/r", "Unauthenticated:x", 1));

    SessionInvalidated invalidated = new SessionInvalidated(T0, "alice", REF, "revoked");
    assertNull(invalidated.refusals());
    assertEquals(1, invalidated.refusalCount());
    assertEquals(invalidated, new SessionInvalidated(T0, "alice", REF, "revoked", 1));

    SessionExpired expired = new SessionExpired(T0, "alice", null, "absolute-lifetime");
    assertNull(expired.refusals());
    assertEquals(1, expired.refusalCount());
    assertEquals(expired, new SessionExpired(T0, "alice", null, "absolute-lifetime", 1));
  }

  @Test
  @DisplayName("a bundle keeps its count; a count below 1 is refused")
  void bundle_keepsItsCount() {
    assertEquals(1000, new AccessDenied(T0, null, null, "r", 1000).refusalCount());
    assertEquals(7, new SessionInvalidated(T0, "", REF, "revoked", 7).refusalCount());
    assertEquals(2, new SessionExpired(T0, "", null, "idle", 2).refusalCount());
    assertThrows(IllegalArgumentException.class, () -> new AccessDenied(T0, null, null, "r", 0));
    assertThrows(IllegalArgumentException.class,
        () -> new SessionInvalidated(T0, "", REF, "revoked", -1));
    assertThrows(IllegalArgumentException.class,
        () -> new SessionExpired(T0, "", null, "idle", 0));
  }

  @Test
  @DisplayName("the sink fields name the count of a bundle only")
  void fields_nameTheCountOfABundleOnly() {
    assertFalse(AuditEventFields.of(new AccessDenied(T0, null, "/r", "r")).fields()
        .containsKey(AuditEventFields.REFUSALS));
    assertEquals("1000", AuditEventFields.of(new AccessDenied(T0, null, null, "r", 1000)).fields()
        .get(AuditEventFields.REFUSALS));
    assertFalse(AuditEventFields.of(new SessionInvalidated(T0, "a", REF, "revoked")).fields()
        .containsKey(AuditEventFields.REFUSALS));
    assertEquals("3", AuditEventFields.of(new SessionInvalidated(T0, "a", REF, "revoked", 3))
        .fields().get(AuditEventFields.REFUSALS));
    assertFalse(AuditEventFields.of(new SessionExpired(T0, "a", null, "idle")).fields()
        .containsKey(AuditEventFields.REFUSALS));
    assertEquals("2", AuditEventFields.of(new SessionExpired(T0, "a", null, "idle", 2)).fields()
        .get(AuditEventFields.REFUSALS));
  }
}
