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
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;

import java.util.Objects;

/**
 * Bus counterpart of the audit record {@link EmergencyAccessRejected}. An emergency access
 * attempt was refused (Architecture 8).
 *
 * <p>Recommended severity: CRITICAL (see {@code MultiFactorEvents}).</p>
 *
 * @param metadata variable per-instance metadata
 * @param reason the value of {@link EmergencyAccessRejected#reason()} as text
 * @param sessionRef the {@code SessionRef} of the session or sign-in transaction the audit
 *                   record names, or {@code null}; never a raw session identifier
 * @param correlationId the correlation id of the request the audit record was made in, or
 *                      {@code null} outside a request
 * @param host the value of {@link EmergencyAccessRejected#host()}: the host the host command
 *             ran on, or {@code null} for a refusal outside the host command (SC066, since
 *             00.87.00)
 * @param requestedAccount the value of {@link EmergencyAccessRejected#requestedAccount()}: the
 *                         account name the operator gave, a claim, not a resolved account; it
 *                         never becomes the subject of the metadata and is
 *                         {@linkplain LogFieldScrubber#scrubAndBound scrubbed and bounded} here
 *                         as well (SC066, since 00.87.00)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyAccessRejectedEvent(
    EventMetadata metadata,
    String reason,
    String sessionRef,
    String correlationId,
    String host,
    String requestedAccount)
    implements JCustosEvent {

  public static final EventType TYPE = EventType.of("EmergencyAccessRejected");

  public EmergencyAccessRejectedEvent {
    Objects.requireNonNull(metadata, "metadata");
    // A session id is a credential (JS-SEC-117): the event carries the reference only,
    // whoever built it; SessionRef.of is idempotent.
    sessionRef = sessionRef == null || sessionRef.isBlank() ? null : SessionRef.of(sessionRef);
    correlationId = correlationId == null || correlationId.isBlank() ? null : correlationId;
    host = host == null || host.isBlank() ? null : host;
    // SC066, defence in depth: an event built by hand gets the same treatment as the audit
    // record, so no control character reaches the canonical payload or the SIEM; idempotent for
    // an event made by from()
    requestedAccount = requestedAccount == null || requestedAccount.isBlank()
        ? null : LogFieldScrubber.scrubAndBound(requestedAccount);
  }

  /**
   * An event without host and requested account, the form of 00.86.00.
   *
   * @param metadata see the record description
   * @param reason see the record description
   * @param sessionRef see the record description
   * @param correlationId see the record description
   * @since 00.87.00
   */
  public EmergencyAccessRejectedEvent(EventMetadata metadata, String reason, String sessionRef,
                                      String correlationId) {
    this(metadata, reason, sessionRef, correlationId, null, null);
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
  public static EmergencyAccessRejectedEvent from(
      EventMetadata metadata, EmergencyAccessRejected audit, String correlationId) {
    Objects.requireNonNull(audit, "audit");
    return new EmergencyAccessRejectedEvent(metadata,
        audit.reason().name(),
        audit.sessionRef(),
        correlationId,
        audit.host(),
        audit.requestedAccount());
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
