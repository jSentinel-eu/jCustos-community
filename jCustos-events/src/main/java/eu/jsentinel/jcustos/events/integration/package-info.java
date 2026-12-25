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

/**
 * V00.75 integration building blocks (Konzept §1029-§1068):
 *
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.events.integration.AuditEventBusListener}
 *       + {@link eu.jsentinel.jcustos.events.integration.AuditEventMapper}
 *       — audit as a separate bus <em>consumer</em>, mapping bus events to the
 *       core audit model with sink-failure isolation. Since 00.84.30 (SB52)
 *       each event is audited by the service of its own tenant
 *       ({@link eu.jsentinel.jcustos.events.integration.AuditServiceResolver},
 *       {@code resolving(...)}, {@code forTenant(...)}).</li>
 *   <li>{@link eu.jsentinel.jcustos.events.integration.JCustosEventBusFeatureFlag}
 *       + {@link eu.jsentinel.jcustos.events.integration.FeatureFlaggedEventPublisher}
 *       — gate event emission behind {@code jcustos.events.bus.enabled} so
 *       legacy direct-audit deployments are unaffected.</li>
 *   <li>{@link eu.jsentinel.jcustos.events.integration.MultiFactorEvents}
 *       + {@link eu.jsentinel.jcustos.events.integration.MultiFactorAuditBusBridge}
 *       — since 00.86.00 the opposite direction for the multi-factor audit
 *       records: the bridge decorates the audit service the security flows
 *       publish to and forwards every {@code MultiFactorAuditEvent} as its bus
 *       event (severity, correlation id, {@code SessionRef}), behind the same
 *       flag and failure-isolated. Install it with
 *       {@code MultiFactorAuditBusBridge.install(bus)} (one tenant) or, since
 *       00.87.00, {@code installResolving(bus, MultiFactorTenantResolver.auditTenant())}
 *       (several tenants, each record under the tenant of its account, SC022)
 *       after the audit service is set; without one it refuses, so the
 *       {@code audit/noop-fallback} diagnostics stay visible.</li>
 * </ul>
 *
 * <p>These live in {@code jCustos-events} rather than {@code jCustos-core}
 * because the dependency direction is events → core; core must not depend on
 * the events module. A host wires these blocks into its session / token /
 * rate-limit code paths.
 *
 * @since 00.75.00
 */
package eu.jsentinel.jcustos.events.integration;
