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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.bus.JCustosEventBus;
import eu.jsentinel.jcustos.events.bus.JCustosEventListener;
import eu.jsentinel.jcustos.events.bus.Registration;
import org.slf4j.Logger;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bus listener that forwards mapped events to the audit service (Konzept §1031).
 * Audit sits <em>on top of</em> the bus as a consumer; this listener is the
 * bridge.
 *
 * <p><b>Tenant separation (SB52, CWE-668).</b> The bus delivers the events of
 * every tenant to every listener, and neither the {@link AuditEventMapper} nor
 * the core {@link AuditEvent} model carries the tenant. The tenant assignment is
 * therefore made here: each mapped event goes to the audit service of the
 * event's own {@link JCustosEvent#tenantId() tenant}, never to the service of
 * another tenant. Three wirings exist:
 * <ul>
 *   <li>{@link #resolving(AuditServiceResolver)} — one listener for all tenants;
 *       the resolver supplies the service per tenant. An event whose tenant the
 *       resolver cannot resolve is dropped, counted
 *       ({@link #unresolvedTenantDrops()}) and reported once per tenant at
 *       {@code WARN} ({@code events/audit-tenant-unresolved}).</li>
 *   <li>{@link #forTenant(TenantId, JCustosAuditService)} — one listener per
 *       tenant; events of other tenants are ignored silently, they belong to
 *       another listener.</li>
 *   <li>The single-service constructors — single-tenant installations. They
 *       audit only the tenant the service is bound to:
 *       {@link StoreBackedJCustosAuditService#tenant()} for that service (also
 *       when a {@link MultiFactorAuditBusBridge} wraps it, since 00.86.00), and
 *       {@link TenantId#DEFAULT} for any other implementation. Events of other
 *       tenants are dropped, counted and reported like unresolved events. A
 *       multi-tenant {@link MultiFactorAuditBusBridge} is refused (since 00.87.00,
 *       SC022).
 *       <b>Behaviour change in 00.84.30:</b> until then these constructors
 *       recorded the events of every tenant in the one service.</li>
 * </ul>
 *
 * <p>Audit-sink failures are isolated (Konzept §779): a throwing
 * {@link JCustosAuditService} or {@link AuditServiceResolver} is caught and
 * logged, never propagated back into the dispatch loop. The WARN line
 * {@code events/audit-sink-failed} names the exception class and the event
 * type only - not the exception message, which a sink may fill with the
 * values of the event it was given - and is logged at most once per
 * {@link SafeAuditPublisher#WARNING_INTERVAL} with the number of failures so
 * far (since 00.87.00, SC065, CWE-532, CWE-779).
 *
 * <p>Lives in {@code jCustos-events} (not {@code jCustos-core}) because it
 * must see both the bus event types and the core audit model, and
 * {@code jCustos-core} must not depend on the events module — the dependency
 * runs events → core only.
 *
 * @since 00.75.00
 */
@ExperimentalJCustosApi
public final class AuditEventBusListener
    implements JCustosEventListener<JCustosEvent>, HasLogger {

  /**
   * Upper bound of the tenants whose first unresolved event is reported at
   * {@code WARN}; beyond it unresolved events are only counted, so a stream of
   * distinct tenant ids cannot grow the set without limit.
   */
  static final int MAX_REPORTED_TENANTS = 1024;

  private static final String RESOLVER_HINT = "the resolver has no audit service for this tenant";

  private final AuditServiceResolver resolver;
  private final AuditEventMapper mapper;
  private final boolean reportUnresolved;
  private final String unresolvedHint;
  private final Logger log;
  private final AtomicLong unresolvedTenantDrops = new AtomicLong();
  private final Set<TenantId> reportedTenants = ConcurrentHashMap.newKeySet();
  /** SC065: counts failing audit services and throttles their WARN line. */
  private final RateLimitedWarning sinkFailures =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /**
   * Single-tenant wiring: audits the events of the tenant the service is bound
   * to ({@link StoreBackedJCustosAuditService#tenant()}, also behind a
   * {@link MultiFactorAuditBusBridge}, otherwise {@link TenantId#DEFAULT}) and drops, counts and reports the events of every
   * other tenant. Multi-tenant hosts use {@link #resolving(AuditServiceResolver)}
   * or {@link #forTenant(TenantId, JCustosAuditService)}.
   *
   * @param auditService the audit service; must not be {@code null}
   * @throws IllegalArgumentException if {@code auditService} is a multi-tenant
   *     {@link MultiFactorAuditBusBridge} (since 00.87.00, SC022)
   */
  public AuditEventBusListener(JCustosAuditService auditService) {
    this(auditService, new AuditEventMapper());
  }

  /**
   * Single-tenant wiring with a custom mapper; see
   * {@link #AuditEventBusListener(JCustosAuditService)}.
   *
   * @param auditService the audit service; must not be {@code null}
   * @param mapper       the event mapper; must not be {@code null}
   * @throws IllegalArgumentException if {@code auditService} is a multi-tenant
   *     {@link MultiFactorAuditBusBridge} (since 00.87.00, SC022)
   */
  public AuditEventBusListener(JCustosAuditService auditService, AuditEventMapper mapper) {
    this(auditService, mapper, null);
  }

  private AuditEventBusListener(JCustosAuditService auditService, AuditEventMapper mapper,
      Logger logger) {
    this(onlyTenant(boundTenant(auditService), auditService), mapper, true,
        "this listener audits only tenant "
            + LogFieldScrubber.scrub(boundTenant(auditService).value())
            + "; wire AuditEventBusListener.resolving(...) or forTenant(...) to audit it",
        logger);
  }

  private AuditEventBusListener(AuditServiceResolver resolver, AuditEventMapper mapper,
      boolean reportUnresolved, String unresolvedHint, Logger logger) {
    this.resolver = Objects.requireNonNull(resolver, "resolver");
    this.mapper = Objects.requireNonNull(mapper, "mapper");
    this.reportUnresolved = reportUnresolved;
    this.unresolvedHint = unresolvedHint;
    this.log = logger != null ? logger : logger();
  }

  /**
   * Multi-tenant wiring: one listener for all tenants, each event audited by
   * the service the resolver supplies for the event's tenant.
   *
   * @param resolver resolves the audit service per tenant; must not be
   *                 {@code null}
   * @return the listener; subscribe it with {@link #subscribeTo(JCustosEventBus)}
   * @since 00.84.30
   */
  public static AuditEventBusListener resolving(AuditServiceResolver resolver) {
    return resolving(resolver, new AuditEventMapper());
  }

  /**
   * Multi-tenant wiring with a custom mapper; see
   * {@link #resolving(AuditServiceResolver)}.
   *
   * @param resolver resolves the audit service per tenant; must not be
   *                 {@code null}
   * @param mapper   the event mapper; must not be {@code null}
   * @return the listener
   * @since 00.84.30
   */
  public static AuditEventBusListener resolving(AuditServiceResolver resolver,
      AuditEventMapper mapper) {
    return resolving(resolver, mapper, null);
  }

  /**
   * Per-tenant wiring: audits only the events of {@code tenant} and ignores the
   * events of every other tenant silently (they are meant for another
   * listener, so they are neither counted nor reported).
   *
   * @param tenant  the tenant to audit; must not be {@code null}
   * @param service the audit service of that tenant; must not be {@code null}
   * @return the listener
   * @since 00.84.30
   */
  public static AuditEventBusListener forTenant(TenantId tenant, JCustosAuditService service) {
    return forTenant(tenant, service, new AuditEventMapper());
  }

  /**
   * Per-tenant wiring with a custom mapper; see
   * {@link #forTenant(TenantId, JCustosAuditService)}.
   *
   * @param tenant  the tenant to audit; must not be {@code null}
   * @param service the audit service of that tenant; must not be {@code null}
   * @param mapper  the event mapper; must not be {@code null}
   * @return the listener
   * @since 00.84.30
   */
  public static AuditEventBusListener forTenant(TenantId tenant, JCustosAuditService service,
      AuditEventMapper mapper) {
    Objects.requireNonNull(tenant, "tenant");
    return new AuditEventBusListener(onlyTenant(tenant, service), mapper, false, null, null);
  }

  /** Test seam: {@link #resolving(AuditServiceResolver, AuditEventMapper)} with a logger. */
  static AuditEventBusListener resolving(AuditServiceResolver resolver, AuditEventMapper mapper,
      Logger logger) {
    return new AuditEventBusListener(resolver, mapper, true, RESOLVER_HINT, logger);
  }

  /** Test seam: the single-service constructor with a logger. */
  static AuditEventBusListener singleService(JCustosAuditService auditService, Logger logger) {
    return new AuditEventBusListener(auditService, new AuditEventMapper(), logger);
  }

  private static TenantId boundTenant(JCustosAuditService auditService) {
    Objects.requireNonNull(auditService, "auditService");
    // RF04: after MultiFactorAuditBusBridge.install(...) the resolver hands out the bridge. The
    // listener binds to the tenant of the service the bridge wraps, exactly as it did before the
    // bridge was installed; the bridge does not change which events reach the audit trail.
    if (auditService instanceof MultiFactorAuditBusBridge bridge && bridge.isMultiTenant()) {
      // SC022: a multi-tenant bridge serves every tenant; binding this listener to one of them
      // would record the bus events of that tenant only, or of the wrong one
      throw new IllegalArgumentException("events/audit-listener-multi-tenant: the audit service is"
          + " a multi-tenant MultiFactorAuditBusBridge; wire AuditEventBusListener.resolving(...)"
          + " or forTenant(...) instead of the single-service constructor");
    }
    JCustosAuditService base = auditService instanceof MultiFactorAuditBusBridge bridge
        ? bridge.delegate()
        : auditService;
    return base instanceof StoreBackedJCustosAuditService storeBacked
        ? storeBacked.tenant()
        : TenantId.DEFAULT;
  }

  private static AuditServiceResolver onlyTenant(TenantId tenant, JCustosAuditService service) {
    Objects.requireNonNull(service, "service");
    Optional<JCustosAuditService> resolved = Optional.of(service);
    return candidate -> tenant.equals(candidate) ? resolved : Optional.empty();
  }

  @Override
  public void onJCustosEvent(JCustosEvent event) {
    Optional<AuditEvent> audit = mapper.toAuditEvent(event);
    if (audit.isEmpty()) {
      return;
    }
    TenantId tenant = event.tenantId();
    Optional<JCustosAuditService> service;
    try {
      service = resolver.serviceFor(tenant);
    } catch (RuntimeException resolverFailure) {
      // Isolated like a sink failure; the event is not recorded under any
      // other tenant. Only the exception class, never its message: a resolver
      // message may carry tenant data of its own.
      log.warn("events/audit-resolver-failed: {} while resolving the audit service of tenant {} for {}",
          resolverFailure.getClass().getSimpleName(),
          LogFieldScrubber.scrub(tenant.value()), event.eventType().value());
      return;
    }
    if (service == null || service.isEmpty()) {
      dropUnresolved(event, tenant);
      return;
    }
    try {
      service.get().publish(audit.get());
    } catch (RuntimeException sinkFailure) {
      // SC065 (CWE-532, CWE-117, CWE-779): the exception class only, like the resolver failure
      // above - the message may quote the event the service was given - and throttled, because
      // the event rate is set by whoever triggers the events.
      String failure = sinkFailure.getClass().getSimpleName();
      String eventType = event.eventType().value();
      sinkFailures.occurred(failed -> log.warn(
          "events/audit-sink-failed: {} while auditing {} ({} failed audit(s) so far)",
          failure, eventType, failed));
    }
  }

  private void dropUnresolved(JCustosEvent event, TenantId tenant) {
    if (!reportUnresolved) {
      return;
    }
    unresolvedTenantDrops.incrementAndGet();
    if (reportedTenants.size() < MAX_REPORTED_TENANTS && reportedTenants.add(tenant)) {
      // Event type and tenant id only — never field values of the event.
      log.warn("events/audit-tenant-unresolved: {} event of tenant {} was not audited - {};"
              + " further events of this tenant are only counted",
          event.eventType().value(), LogFieldScrubber.scrub(tenant.value()), unresolvedHint);
    }
  }

  /**
   * Returns how many mapped events were dropped because no audit service was
   * found for their tenant. A {@link #forTenant(TenantId, JCustosAuditService)}
   * listener does not count the events of other tenants and always returns 0.
   *
   * @return the number of dropped events since construction
   * @since 00.84.30
   */
  public long unresolvedTenantDrops() {
    return unresolvedTenantDrops.get();
  }

  /**
   * Subscribes this listener to the bus for all events. The subscription is
   * not filtered by tenant: the listener receives the events of every tenant
   * and separates them itself (see the class documentation).
   *
   * @param bus the event bus
   * @return the subscription registration
   */
  public Registration subscribeTo(JCustosEventBus bus) {
    return bus.subscribe(JCustosEvent.class, this);
  }
}
