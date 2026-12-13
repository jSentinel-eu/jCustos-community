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

import eu.jsentinel.jcustos.audit.EmergencyAccessIssued;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;

import java.util.Objects;

/**
 * Bus counterpart of the audit record {@link EmergencyAccessIssued}. The host command issued an
 * emergency enrolment link for the last administrator with the PUK (Architecture 8, decision
 * WebAuthn-7 a).
 *
 * <p>Recommended severity: CRITICAL (see {@code MultiFactorEvents}).</p>
 *
 * <p>The selector of the link stays in the audit trail and is left out of the event, because
 * the bus forwards events to external receivers (SIEM, webhook); the password-reset events
 * keep their selector off the bus in the same way (Architecture 6.8).</p>
 *
 * <p>No {@code sessionRef}: the host command runs outside any session.</p>
 *
 * @param metadata variable per-instance metadata
 * @param expiresAt the value of {@link EmergencyAccessIssued#expiresAt()} as text
 * @param host the host the command ran on, or {@code null}
 * @param correlationId the correlation id of the request the audit record was made in, or
 *                      {@code null} outside a request
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyAccessIssuedEvent(
    EventMetadata metadata,
    String expiresAt,
    String host,
    String correlationId)
    implements JCustosEvent {

  public static final EventType TYPE = EventType.of("EmergencyAccessIssued");

  public EmergencyAccessIssuedEvent {
    Objects.requireNonNull(metadata, "metadata");
    correlationId = correlationId == null || correlationId.isBlank() ? null : correlationId;
  }

  /**
   * Builds the event from its audit record.
   *
   * @param metadata the metadata of the event; non-null
   * @param audit    the audit record; non-null
   * @param correlationId the correlation id of the request the audit record was made in,
   *                      or {@code null}
   * @return the event
   */
  public static EmergencyAccessIssuedEvent from(
      EventMetadata metadata, EmergencyAccessIssued audit, String correlationId) {
    Objects.requireNonNull(audit, "audit");
    return new EmergencyAccessIssuedEvent(metadata,
        audit.expiresAt().toString(),
        audit.host(),
        correlationId);
  }

  @Override
  public EventType eventType() {
    return TYPE;
  }

  @Override
  public JCustosEventCategory category() {
    return JCustosEventCategory.ADMIN;
  }
}
