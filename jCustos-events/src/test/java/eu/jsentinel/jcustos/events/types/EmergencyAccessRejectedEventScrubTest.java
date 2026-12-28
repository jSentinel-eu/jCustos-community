package eu.jsentinel.jcustos.events.types;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */


import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * SC066 (CWE-117, CWE-779), defence in depth: an {@link EmergencyAccessRejectedEvent} built by
 * hand, not through {@link EmergencyAccessRejectedEvent#from}, treats the requested account like
 * the audit record does - scrubbed and bounded - so that no control character reaches the
 * canonical payload, the SIEM or a webhook.
 */
@DisplayName("SC066 - the requested account of a hand-built emergency refusal event is bounded")
class EmergencyAccessRejectedEventScrubTest {

  private static final Instant T0 = Instant.parse("2026-12-28T10:15:30Z");

  @Test
  @DisplayName("control characters are replaced and the length is bounded in the canonical form")
  void handBuiltEventIsScrubbed() {
    String forged = "alice\r\nINFO forged‮" + "x".repeat(300);
    EmergencyAccessRejectedEvent event = new EmergencyAccessRejectedEvent(meta(), "MALFORMED",
        null, null, "host-a", forged);
    assertEquals(LogFieldScrubber.MAX_BOUNDED_LENGTH, event.requestedAccount().length());
    assertFalse(event.requestedAccount().chars().anyMatch(Character::isISOControl),
        event.requestedAccount());
    assertFalse(event.requestedAccount().contains("‮"), event.requestedAccount());
    String payload = new String(new CanonicalJsonPayloadCodec().encode(
        new RecordReflectionCanonicalizer().canonicalize(event)), StandardCharsets.UTF_8);
    assertFalse(payload.contains("‮") || payload.contains("x".repeat(129)), payload);
  }

  @Test
  @DisplayName("an event made from the audit record keeps the value the record carries")
  void fromIsUnchanged() {
    EmergencyAccessRejected audit = new EmergencyAccessRejected(T0, null,
        EmergencyAccessRejected.Reason.NOT_ELIGIBLE, null, 1, TenantId.DEFAULT.value(), "host-a",
        "alice‮" + "y".repeat(200));
    EmergencyAccessRejectedEvent event = EmergencyAccessRejectedEvent.from(meta(), audit, null);
    assertEquals(audit.requestedAccount(), event.requestedAccount());
    assertEquals("host-a", event.host());
  }

  @Test
  @DisplayName("a blank requested account stays null")
  void blankIsNull() {
    assertNull(new EmergencyAccessRejectedEvent(meta(), "MALFORMED", null, null, " ", " ")
        .requestedAccount());
  }

  private static EventMetadata meta() {
    return EventMetadata.create(TenantId.DEFAULT, SubjectId.of("system"), T0, JCustosEventSeverity.CRITICAL);
  }
}
