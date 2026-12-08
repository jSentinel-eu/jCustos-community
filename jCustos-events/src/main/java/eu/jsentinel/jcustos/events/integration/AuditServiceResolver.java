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

import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Optional;

/**
 * Resolves the {@link JCustosAuditService} that records the audit trail of one
 * tenant — the multi-tenant wiring of {@link AuditEventBusListener} (SB52,
 * CWE-668).
 *
 * <p>The event bus delivers the events of every tenant to every listener, and
 * neither {@link JCustosAuditService#publish} nor the core
 * {@link eu.jsentinel.jcustos.audit.AuditEvent} model carries a tenant. The
 * listener therefore asks this resolver, per event, for the service bound to
 * the event's own {@link eu.jsentinel.jcustos.events.api.JCustosEvent#tenantId()
 * tenant} — typically one {@link eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService}
 * per tenant:
 *
 * <pre>{@code
 * Map<TenantId, JCustosAuditService> auditByTenant = ...;
 * AuditEventBusListener
 *     .resolving(tenant -> Optional.ofNullable(auditByTenant.get(tenant)))
 *     .subscribeTo(bus);
 * }</pre>
 *
 * <p>Contract: return the service of exactly the given tenant, or
 * {@link Optional#empty()} when that tenant has no audit trail here. Never fall
 * back to the service of another tenant — the listener drops and counts an
 * unresolved event precisely so it is not recorded under a foreign tenant. A
 * resolver that throws is isolated like a failing audit sink. The resolver is
 * called on the publishing thread and should be cheap.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface AuditServiceResolver {

  /**
   * Returns the audit service of the given tenant.
   *
   * @param tenant the tenant the bus event belongs to; never {@code null}
   * @return that tenant's audit service, or empty when the tenant is not
   *         audited by this resolver
   */
  Optional<JCustosAuditService> serviceFor(TenantId tenant);
}
