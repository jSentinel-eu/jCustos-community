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

import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.util.Optional;

/**
 * Resolves the tenant of one multi-factor audit record - the multi-tenant wiring of
 * {@link MultiFactorAuditBusBridge} (SC022, CWE-668), the counterpart of
 * {@link AuditServiceResolver} for the direction audit to bus.
 *
 * <p>Neither {@link eu.jsentinel.jcustos.audit.JCustosAuditService#publish} nor the core
 * {@link MultiFactorAuditEvent} records carry a tenant, and the security flows publish through
 * the one process-wide {@code JCustosServiceResolver.securityAuditService()}. A bridge built with
 * {@link MultiFactorAuditBusBridge#installResolving(
 * eu.jsentinel.jcustos.events.bus.JCustosEventBus, MultiFactorTenantResolver)} therefore asks this resolver, per record, for the tenant the bus
 * event is published under. {@link #auditTenant()} - the default - reads the
 * {@link AuditTenant} scope the producers open around every record:</p>
 *
 * <pre>{@code
 * MultiFactorAuditBusBridge.installResolving(bus, MultiFactorTenantResolver.auditTenant());
 * }</pre>
 *
 * <p>Contract: return the tenant the record belongs to, or {@link Optional#empty()} when it is
 * not known. Never fall back to a fixed tenant - the bridge drops and counts a record without a
 * tenant precisely so that it is not published under a foreign one. A resolver that throws or
 * returns {@code null} is treated like one that answers empty. The resolver is called on the
 * publishing thread, inside the scope of the producer, and should be cheap.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface MultiFactorTenantResolver {

  /**
   * Returns the tenant of the given record.
   *
   * @param record the multi-factor audit record about to be forwarded; never {@code null}
   * @return the tenant of the record, or empty when it is not known
   */
  Optional<TenantId> tenantOf(MultiFactorAuditEvent record);

  /**
   * The default resolver: the tenant of the innermost open {@link AuditTenant} scope of the
   * publishing thread ({@link AuditTenant#current()}).
   *
   * @return a resolver that reads {@link AuditTenant#current()}
   */
  static MultiFactorTenantResolver auditTenant() {
    return record -> AuditTenant.current();
  }
}
