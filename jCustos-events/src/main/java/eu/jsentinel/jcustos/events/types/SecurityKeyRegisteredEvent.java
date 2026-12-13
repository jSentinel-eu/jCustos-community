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

import eu.jsentinel.jcustos.audit.SecurityKeyRegistered;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;

import java.util.Objects;

/**
 * Bus counterpart of the audit record {@link SecurityKeyRegistered}. A security key or passkey
 * was registered for an account (Architecture 5.1).
 *
 * <p>Recommended severity: INFO (see {@code MultiFactorEvents}).</p>
 *
 * @param metadata variable per-instance metadata
 * @param keyRef the {@code SecurityKeyRef} of the new key; never the raw credential id
 * @param aaguid the value of {@link SecurityKeyRegistered#aaguid()} as text, or {@code null}
 * @param attestationTrust the value of {@link SecurityKeyRegistered#attestationTrust()} as text
 * @param backupEligible the backup-eligible flag (BE): {@code true} for a synchronised passkey
 * @param sessionRef the {@code SessionRef} of the session or sign-in transaction the audit
 *                   record names, or {@code null}; never a raw session identifier
 * @param correlationId the correlation id of the request the audit record was made in, or
 *                      {@code null} outside a request
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyRegisteredEvent(
    EventMetadata metadata,
    String keyRef,
    String aaguid,
    String attestationTrust,
    boolean backupEligible,
    String sessionRef,
    String correlationId)
    implements JCustosEvent {

  public static final EventType TYPE = EventType.of("SecurityKeyRegistered");

  public SecurityKeyRegisteredEvent {
    Objects.requireNonNull(metadata, "metadata");
    // A session id is a credential (JS-SEC-117): the event carries the reference only,
    // whoever built it; SessionRef.of is idempotent.
    sessionRef = sessionRef == null || sessionRef.isBlank() ? null : SessionRef.of(sessionRef);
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
  public static SecurityKeyRegisteredEvent from(
      EventMetadata metadata, SecurityKeyRegistered audit, String correlationId) {
    Objects.requireNonNull(audit, "audit");
    return new SecurityKeyRegisteredEvent(metadata,
        audit.keyRef(),
        audit.aaguid(),
        audit.attestationTrust().name(),
        audit.backupEligible(),
        audit.sessionRef(),
        correlationId);
  }

  @Override
  public EventType eventType() {
    return TYPE;
  }

  @Override
  public JCustosEventCategory category() {
    return JCustosEventCategory.DEVICE;
  }
}
