package eu.jsentinel.jcustos.events.integration;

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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.types.LoginFailedEvent;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.events.types.PermissionDeniedEvent;

import java.util.Optional;

/**
 * Maps a bus {@link JCustosEvent} to the core {@link AuditEvent} model where a
 * direct counterpart exists (Konzept §1033). Audit is a separate <em>consumer</em>
 * of the bus — the bus does not hard-wire it (Konzept §30, §143).
 *
 * <p>Events without an audit counterpart map to {@link Optional#empty()} and are
 * skipped by the listener; the audit model can grow counterparts over time.
 *
 * <p>The mapped {@link AuditEvent} does not carry the bus event's
 * {@link JCustosEvent#tenantId() tenant} — the core audit model has no tenant
 * field. The tenant assignment is made by {@link AuditEventBusListener}, which
 * hands each mapped event to the audit service of the event's own tenant
 * (SB52).
 *
 * <p>A mapped {@link LoginSucceeded} carries no session ({@code sessionId}
 * {@code null}): the bus event names none. Until 00.87.00 the placeholder
 * {@code "unknown"} was passed, which the record reduces to one and the same
 * {@code SessionRef} for every mapped sign-in and so suggested a shared session
 * (SC068). The client address keeps the placeholder {@code "unknown"}.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class AuditEventMapper {

  private static final String UNKNOWN = "unknown";

  /**
   * @param event the bus event
   * @return the mapped audit event, if a counterpart exists
   */
  public Optional<AuditEvent> toAuditEvent(JCustosEvent event) {
    return switch (event) {
      case LoginSucceededEvent e -> Optional.of(new LoginSucceeded(
          // SC068: no session rather than a placeholder that every sign-in would share
          e.occurredAt(), e.subjectId().value(), UNKNOWN, null));
      case LoginFailedEvent e -> Optional.of(new LoginFailed(
          e.occurredAt(), e.subjectId().value(), UNKNOWN, e.failureCode()));
      case PermissionDeniedEvent e -> Optional.of(new AccessDenied(
          e.occurredAt(), e.subjectId().value(), e.permission(), "permission-denied"));
      default -> Optional.empty();
    };
  }
}
