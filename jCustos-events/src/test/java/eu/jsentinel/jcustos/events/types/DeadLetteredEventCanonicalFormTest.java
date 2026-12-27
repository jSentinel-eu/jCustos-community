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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL156: the flag added to {@link DeadLetteredEvent} in 00.87.00 must not change
 * the canonical form - and with it the signatures and audit-chain hashes - of a
 * dead letter about an authenticated envelope. The expected bytes were taken
 * from the 00.86.00 release of jCustos-events. Real canonicaliser and codec.
 */
@DisplayName("DeadLetteredEvent — canonical form (SL156)")
class DeadLetteredEventCanonicalFormTest {

  private static final String BEFORE_00_87 = "{\"attributes\":{\"envelopeId\":\"env-1\","
      + "\"reason\":\"EXPIRED\"},\"category\":\"INTEGRITY\",\"eventId\":\"evt-sl156\","
      + "\"eventType\":\"DeadLettered\",\"occurredAt\":\"2026-06-24T10:00:00Z\","
      + "\"schemaVersion\":1,\"severity\":\"ERROR\",\"subjectId\":\"system\","
      + "\"tenantId\":\"acme\"}";

  private static final EventMetadata META = new EventMetadata(EventId.of("evt-sl156"),
      TenantId.of("acme"), JCustosEvent.SYSTEM_SUBJECT, Instant.parse("2026-06-24T10:00:00Z"),
      JCustosEventSeverity.ERROR);

  private static String canonical(DeadLetteredEvent event) {
    return new String(new CanonicalJsonPayloadCodec().encode(
        new RecordReflectionCanonicalizer().canonicalize(event)), StandardCharsets.UTF_8);
  }

  @Test
  @DisplayName("a dead letter of an authenticated envelope canonicalises byte for byte as in 00.86.00")
  void authenticatedDeadLetterKeepsItsCanonicalForm() {
    assertEquals(BEFORE_00_87, canonical(new DeadLetteredEvent(META, "env-1", "EXPIRED")));
    assertEquals(BEFORE_00_87, canonical(new DeadLetteredEvent(META, "env-1", "EXPIRED", null)));
    assertEquals(BEFORE_00_87,
        canonical(new DeadLetteredEvent(META, "env-1", "EXPIRED", Boolean.FALSE)));
  }

  @Test
  @DisplayName("a dead letter of an unauthenticated envelope carries the flag in its signed form")
  void unauthenticatedDeadLetterCarriesTheFlag() {
    String flagged = canonical(new DeadLetteredEvent(META, "unverified:env-1", "UNKNOWN_KEY",
        Boolean.TRUE));
    assertEquals("{\"attributes\":{\"envelopeId\":\"unverified:env-1\",\"reason\":\"UNKNOWN_KEY\","
        + "\"unauthenticated\":\"true\"},\"category\":\"INTEGRITY\",\"eventId\":\"evt-sl156\","
        + "\"eventType\":\"DeadLettered\",\"occurredAt\":\"2026-06-24T10:00:00Z\","
        + "\"schemaVersion\":1,\"severity\":\"ERROR\",\"subjectId\":\"system\","
        + "\"tenantId\":\"acme\"}", flagged);
  }
}
