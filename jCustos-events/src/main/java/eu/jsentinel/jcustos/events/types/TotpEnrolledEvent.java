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

import eu.jsentinel.jcustos.audit.TotpEnrolled;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;

import java.util.Objects;

/**
 * Bus counterpart of the audit record {@link TotpEnrolled}. A TOTP authenticator was activated
 * for an account with a valid code (TOTP concept A.4).
 *
 * <p>Recommended severity: INFO (see {@code MultiFactorEvents}).</p>
 *
 * @param metadata variable per-instance metadata
 * @param algorithm the value of {@link TotpEnrolled#algorithm()} as text
 * @param digits the code length; at least six
 * @param replacedExisting whether an older TOTP credential of the account was replaced
 * @param sessionRef the {@code SessionRef} of the session or sign-in transaction the audit
 *                   record names, or {@code null}; never a raw session identifier
 * @param correlationId the correlation id of the request the audit record was made in, or
 *                      {@code null} outside a request
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpEnrolledEvent(
    EventMetadata metadata,
    String algorithm,
    int digits,
    boolean replacedExisting,
    String sessionRef,
    String correlationId)
    implements JCustosEvent {

  public static final EventType TYPE = EventType.of("TotpEnrolled");

  public TotpEnrolledEvent {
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
  public static TotpEnrolledEvent from(
      EventMetadata metadata, TotpEnrolled audit, String correlationId) {
    Objects.requireNonNull(audit, "audit");
    return new TotpEnrolledEvent(metadata,
        audit.algorithm().name(),
        audit.digits(),
        audit.replacedExisting(),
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
