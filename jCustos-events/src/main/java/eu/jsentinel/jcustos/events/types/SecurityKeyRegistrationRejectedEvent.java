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

import eu.jsentinel.jcustos.audit.SecurityKeyRegistrationRejected;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;

import java.util.Objects;

/**
 * Bus counterpart of the audit record {@link SecurityKeyRegistrationRejected}. A registration
 * was refused: attestation or key class not accepted, duplicate key, invalid or expired
 * challenge (Architecture 6.4, 6.5).
 *
 * <p>Recommended severity: WARNING (see {@code MultiFactorEvents}).</p>
 *
 * @param metadata variable per-instance metadata
 * @param failureCode the stable code of the refusal, for example
 *                    {@code webauthn/key-class-rejected}
 * @param aaguid the value of {@link SecurityKeyRegistrationRejected#aaguid()} as text, or
 *               {@code null}
 * @param sessionRef the {@code SessionRef} of the session or sign-in transaction the audit
 *                   record names, or {@code null}; never a raw session identifier
 * @param correlationId the correlation id of the request the audit record was made in, or
 *                      {@code null} outside a request
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyRegistrationRejectedEvent(
    EventMetadata metadata,
    String failureCode,
    String aaguid,
    String sessionRef,
    String correlationId)
    implements JCustosEvent {

  public static final EventType TYPE = EventType.of("SecurityKeyRegistrationRejected");

  public SecurityKeyRegistrationRejectedEvent {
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
  public static SecurityKeyRegistrationRejectedEvent from(
      EventMetadata metadata, SecurityKeyRegistrationRejected audit, String correlationId) {
    Objects.requireNonNull(audit, "audit");
    return new SecurityKeyRegistrationRejectedEvent(metadata,
        audit.failureCode(),
        audit.aaguid(),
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
