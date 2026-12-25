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
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosContext;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.bus.JCustosEventBus;
import org.slf4j.Logger;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;

/**
 * Audit-to-bus bridge for the multi-factor audit records of 00.86.00 (RF04): a
 * {@link JCustosAuditService} decorator that records every audit event in the wrapped service and,
 * for every {@link MultiFactorAuditEvent}, additionally publishes the bus event
 * {@link MultiFactorEvents#from(MultiFactorAuditEvent, TenantId)} builds - with the severity of
 * Architecture 6.9 ({@code CRITICAL} for {@code FederatedStepUpSubjectMismatch},
 * {@code SecurityKeySignCountRegressed} and the emergency access records), the
 * {@code SessionRef} of the record and the correlation id of the request.
 *
 * <p>The security flows (WebAuthn, TOTP, recovery codes, enrolment links, emergency access,
 * federated step-up) audit through {@link JCustosServiceResolver#securityAuditService()} only;
 * {@code jCustos-core} does not know the event bus. Without this bridge those records reach the
 * audit sinks and the integrity chain but no SIEM or webhook subscriber of the bus. A host that
 * runs a bus installs the bridge once, after its audit service is in place (after the DX
 * bootstrap, where one is used):</p>
 *
 * <pre>{@code
 * JCustosEventBus bus = ...;                       // producer policy allows eventTypes()
 * MultiFactorAuditBusBridge.install(bus, tenant);  // wraps securityAuditService()
 * // and -Djcustos.events.bus.enabled=true
 * }</pre>
 *
 * <p><b>Order.</b> {@link #install(JCustosEventBus)} wraps the audit service that is registered
 * at that moment and refuses when none is: wrapping the {@link NoopJCustosAuditService}
 * fallback would register the bridge as a configured service and hide the "no audit configured"
 * diagnostics (JS-SEC-080, {@code audit/noop-fallback}). An audit service registered after
 * {@code install(...)} replaces the bridge, so install after the audit service is set. The
 * producers of the multi-factor records resolve the audit service per record and see the bridge
 * whenever they were built; a component that was handed a fixed audit service instead (a
 * constructor argument, {@code withAudit(...)}, {@code Builder.auditService(...)}) keeps that
 * service and must be given the bridge itself - {@code install(...)} returns it.</p>
 *
 * <p><b>Gate.</b> Forwarding follows {@link JCustosEventBusFeatureFlag} like every other emission
 * from existing services ({@link FeatureFlaggedEventPublisher}): with the flag off - the
 * default - the bridge records in the wrapped service only, and says so once at {@code INFO}
 * ({@code events/mfa-bridge-disabled}).</p>
 *
 * <p><b>Failure isolation.</b> The audit trail comes first: the wrapped service is called before
 * the bus. A bus that refuses or fails the event (for example a producer policy that does not
 * allow the type, see {@link MultiFactorEvents#eventTypes()}, or a critical listener that throws)
 * never reaches the security flow: the failure is counted ({@link #forwardFailures()}) and logged
 * at {@code WARN} with the exception class and the record type only
 * ({@code events/mfa-bridge-failed}), never with field values. A multi-factor record published
 * from inside a bus listener while the same thread is forwarding is recorded but not forwarded:
 * with a custom {@link AuditEventMapper}
 * that maps the events back to their records and this bridge as the audit service of an
 * {@link AuditEventBusListener}, the two bridges would otherwise call each other without end.</p>
 *
 * <p><b>Tenant (SC022, CWE-668).</b> The core audit records carry no tenant, but the tenant of a
 * bus event decides who receives it: the SSE stream of the Enterprise Edition, webhook and SIEM
 * forwarding per tenant all filter on it. The producers of the multi-factor records therefore
 * publish inside an {@link AuditTenant} scope for the tenant of the account (the federated
 * step-up callbacks excepted, which know no tenant), and the bridge comes in two forms:</p>
 * <ul>
 *   <li><b>Multi-tenant</b> - {@link #installResolving(JCustosEventBus, MultiFactorTenantResolver)}
 *       and {@link #wrapResolving(JCustosAuditService, JCustosEventBus, MultiFactorTenantResolver)}
 *       (since 00.87.00). Each record is published under the tenant the
 *       {@link MultiFactorTenantResolver} names for it - by default
 *       {@link MultiFactorTenantResolver#auditTenant()}, the producer's scope. A record whose
 *       tenant cannot be resolved is not published under any other tenant: it is counted
 *       ({@link #unresolvedTenantDrops()}) and reported once per record type at {@code WARN}
 *       ({@value #TENANT_UNRESOLVED_CODE}, record type only). It stays in the audit trail.</li>
 *   <li><b>Single-tenant</b> - {@link #install(JCustosEventBus)},
 *       {@link #install(JCustosEventBus, TenantId)} and the {@code wrap(...)} factories. Every
 *       record is published under the one tenant the bridge was built for;
 *       {@link #wrap(JCustosAuditService, JCustosEventBus)} takes the tenant the wrapped service is
 *       bound to ({@link StoreBackedJCustosAuditService#tenant()}, otherwise
 *       {@link TenantId#DEFAULT}), the same rule as the single-service
 *       {@link AuditEventBusListener}. For installations with one tenant only. <b>Since
 *       00.87.00</b> a record raised in an {@link AuditTenant} scope of another tenant is not
 *       forwarded: it is counted ({@link #tenantMismatchDrops()}) and reported once per record
 *       type at {@code WARN} ({@value #TENANT_MISMATCH_CODE}), so that a single-tenant bridge in a
 *       multi-tenant installation shows up instead of handing the events of one tenant to the
 *       subscribers of another. Records without a scope are forwarded under the bridge's tenant
 *       as before.</li>
 * </ul>
 *
 * <p>A host that builds one {@code DefaultWebAuthnCeremonyService} per tenant may instead hand
 * each instance its own single-tenant bridge ({@code Builder.audit(wrap(auditOfTenant, bus,
 * tenant))}). The single-service {@link AuditEventBusListener}, built from a single-tenant
 * bridge, binds to the tenant of the wrapped service, so installing the bridge does not change
 * which bus events reach the audit trail; it refuses a multi-tenant bridge, whose audit trail it
 * cannot attribute - use {@link AuditEventBusListener#resolving(AuditServiceResolver)}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class MultiFactorAuditBusBridge implements JCustosAuditService, HasLogger {

  /**
   * Key of the WARN line of a multi-tenant bridge that cannot resolve the tenant of a record
   * (SC022).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String TENANT_UNRESOLVED_CODE = "events/mfa-bridge-tenant-unresolved";

  /**
   * Key of the WARN line of a single-tenant bridge that refuses a record raised for another
   * tenant (SC022).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String TENANT_MISMATCH_CODE = "events/mfa-bridge-tenant-mismatch";

  /** Marks the thread that is forwarding a record, so a re-entrant publish is not forwarded. */
  private static final ThreadLocal<Boolean> FORWARDING = new ThreadLocal<>();

  private final JCustosAuditService delegate;
  private final JCustosEventBus bus;
  /** The tenant of a single-tenant bridge; {@code null} for a multi-tenant one. */
  private final TenantId tenant;
  /** The resolver of a multi-tenant bridge; {@code null} for a single-tenant one. */
  private final MultiFactorTenantResolver resolver;
  private final BooleanSupplier enabled;
  private final Logger log;
  private final AtomicLong forwarded = new AtomicLong();
  private final AtomicLong forwardFailures = new AtomicLong();
  private final AtomicLong unresolvedTenantDrops = new AtomicLong();
  private final AtomicLong tenantMismatchDrops = new AtomicLong();
  private final AtomicBoolean disabledReported = new AtomicBoolean();
  /** Record types already reported; bounded by the sealed set of multi-factor records. */
  private final Set<Class<?>> reportedUnresolved = ConcurrentHashMap.newKeySet();
  private final Set<Class<?>> reportedMismatch = ConcurrentHashMap.newKeySet();

  private MultiFactorAuditBusBridge(JCustosAuditService delegate, JCustosEventBus bus,
                                    TenantId tenant, MultiFactorTenantResolver resolver,
                                    BooleanSupplier enabled, Logger logger) {
    this.delegate = Objects.requireNonNull(delegate, "delegate");
    this.bus = Objects.requireNonNull(bus, "bus");
    if ((tenant == null) == (resolver == null)) {
      throw new IllegalArgumentException("a bridge has either a tenant or a tenant resolver");
    }
    this.tenant = tenant;
    this.resolver = resolver;
    this.enabled = Objects.requireNonNull(enabled, "enabled");
    this.log = logger != null ? logger : logger();
  }

  /**
   * Single-tenant: wraps an audit service for the tenant it is bound to
   * ({@link StoreBackedJCustosAuditService#tenant()}, otherwise {@link TenantId#DEFAULT}), gated
   * by {@link JCustosEventBusFeatureFlag}.
   *
   * @param delegate the audit service that keeps the audit trail; non-null and not a
   *                 {@link NoopJCustosAuditService}
   * @param bus      the bus the multi-factor events go to; non-null
   * @return the bridge; register it as the audit service
   * @throws IllegalArgumentException if {@code delegate} is a {@link NoopJCustosAuditService}
   */
  public static MultiFactorAuditBusBridge wrap(JCustosAuditService delegate, JCustosEventBus bus) {
    return wrap(delegate, bus, boundTenant(delegate));
  }

  /**
   * Single-tenant: wraps an audit service for the given tenant, gated by
   * {@link JCustosEventBusFeatureFlag}.
   *
   * @param delegate the audit service that keeps the audit trail; non-null and not a
   *                 {@link NoopJCustosAuditService}
   * @param bus      the bus the multi-factor events go to; non-null
   * @param tenant   the tenant of the events; non-null
   * @return the bridge; register it as the audit service
   * @throws IllegalArgumentException if {@code delegate} is a {@link NoopJCustosAuditService}
   */
  public static MultiFactorAuditBusBridge wrap(JCustosAuditService delegate, JCustosEventBus bus,
                                               TenantId tenant) {
    return wrap(delegate, bus, tenant, JCustosEventBusFeatureFlag::enabled);
  }

  /**
   * Single-tenant: wraps an audit service for the given tenant with its own gate (for example
   * per-deployment configuration instead of the system property). A record raised in an
   * {@link AuditTenant} scope of another tenant is not forwarded (since 00.87.00, see the class
   * documentation).
   *
   * <p>The {@link NoopJCustosAuditService} is refused: a bridge around it would discard every
   * record while counting as a configured audit service once registered, which hides the
   * {@code audit/noop-fallback} diagnostics (JS-SEC-080).</p>
   *
   * @param delegate the audit service that keeps the audit trail; non-null and not a
   *                 {@link NoopJCustosAuditService}
   * @param bus      the bus the multi-factor events go to; non-null
   * @param tenant   the tenant of the events; non-null
   * @param enabled  whether events are forwarded; asked per record; non-null
   * @return the bridge; register it as the audit service
   * @throws IllegalArgumentException if {@code delegate} is a {@link NoopJCustosAuditService}
   */
  public static MultiFactorAuditBusBridge wrap(JCustosAuditService delegate, JCustosEventBus bus,
                                               TenantId tenant, BooleanSupplier enabled) {
    return wrap(delegate, bus, tenant, enabled, null);
  }

  /** Test seam: the single-tenant bridge with a logger. */
  static MultiFactorAuditBusBridge wrap(JCustosAuditService delegate, JCustosEventBus bus,
                                        TenantId tenant, BooleanSupplier enabled, Logger logger) {
    Objects.requireNonNull(tenant, "tenant");
    return new MultiFactorAuditBusBridge(configured(delegate), bus, tenant, null, enabled, logger);
  }

  /**
   * Multi-tenant: wraps an audit service and publishes each record under the tenant
   * {@code resolver} names for it, gated by {@link JCustosEventBusFeatureFlag}. A record without
   * a resolvable tenant is dropped from the bus, counted and reported (see the class
   * documentation); the wrapped service records it either way.
   *
   * @param delegate the audit service that keeps the audit trail; non-null and not a
   *                 {@link NoopJCustosAuditService}
   * @param bus      the bus the multi-factor events go to; non-null
   * @param resolver the tenant of each record, usually
   *                 {@link MultiFactorTenantResolver#auditTenant()}; non-null
   * @return the bridge; register it as the audit service
   * @throws IllegalArgumentException if {@code delegate} is a {@link NoopJCustosAuditService}
   * @since 00.87.00
   */
  public static MultiFactorAuditBusBridge wrapResolving(JCustosAuditService delegate,
                                                        JCustosEventBus bus,
                                                        MultiFactorTenantResolver resolver) {
    return wrapResolving(delegate, bus, resolver, JCustosEventBusFeatureFlag::enabled);
  }

  /**
   * Multi-tenant with its own gate; see
   * {@link #wrapResolving(JCustosAuditService, JCustosEventBus, MultiFactorTenantResolver)}.
   *
   * @param delegate the audit service that keeps the audit trail; non-null and not a
   *                 {@link NoopJCustosAuditService}
   * @param bus      the bus the multi-factor events go to; non-null
   * @param resolver the tenant of each record; non-null
   * @param enabled  whether events are forwarded; asked per record; non-null
   * @return the bridge; register it as the audit service
   * @throws IllegalArgumentException if {@code delegate} is a {@link NoopJCustosAuditService}
   * @since 00.87.00
   */
  public static MultiFactorAuditBusBridge wrapResolving(JCustosAuditService delegate,
                                                        JCustosEventBus bus,
                                                        MultiFactorTenantResolver resolver,
                                                        BooleanSupplier enabled) {
    return wrapResolving(delegate, bus, resolver, enabled, null);
  }

  /** Test seam: the multi-tenant bridge with a logger. */
  static MultiFactorAuditBusBridge wrapResolving(JCustosAuditService delegate,
                                                 JCustosEventBus bus,
                                                 MultiFactorTenantResolver resolver,
                                                 BooleanSupplier enabled, Logger logger) {
    Objects.requireNonNull(resolver, "resolver");
    return new MultiFactorAuditBusBridge(configured(delegate), bus, null, resolver, enabled,
        logger);
  }

  private static JCustosAuditService configured(JCustosAuditService delegate) {
    JCustosAuditService base = unwrapped(delegate);
    if (base instanceof NoopJCustosAuditService) {
      throw new IllegalArgumentException("events/mfa-bridge-no-audit: the multi-factor audit bus"
          + " bridge needs a configured audit service, not the NoopJCustosAuditService");
    }
    return base;
  }

  /**
   * Single-tenant: installs the bridge in the process-wide default context: wraps
   * {@link JCustosServiceResolver#securityAuditService()} and registers the bridge with
   * {@link JCustosServiceResolver#setJCustosAuditService(JCustosAuditService)}. The tenant is the
   * one the current service is bound to; every record is published under it. For installations
   * with one tenant: a multi-tenant installation uses
   * {@link #installResolving(JCustosEventBus, MultiFactorTenantResolver)}.
   *
   * <p>Call it after the audit service is set (after the DX bootstrap, where one is used); a
   * service registered later replaces the bridge. Without a configured audit service - nothing
   * set through the resolver and nothing in {@code META-INF/services} - it refuses and registers
   * nothing, so the {@code audit/noop-fallback} diagnostics keep reporting the missing audit
   * trail and a service that becomes visible later is still picked up. Installing again replaces
   * the earlier bridge instead of stacking a second one, so every record is forwarded exactly
   * once.</p>
   *
   * @param bus the bus the multi-factor events go to; non-null
   * @return the installed bridge
   * @throws IllegalStateException if no audit service is configured
   */
  public static MultiFactorAuditBusBridge install(JCustosEventBus bus) {
    return install(JCustosServiceResolver.current(), bus, null);
  }

  /**
   * Single-tenant: installs the bridge for the given tenant in the process-wide default context;
   * see {@link #install(JCustosEventBus)}.
   *
   * @param bus    the bus the multi-factor events go to; non-null
   * @param tenant the tenant of the events; non-null
   * @return the installed bridge
   * @throws IllegalStateException if no audit service is configured
   */
  public static MultiFactorAuditBusBridge install(JCustosEventBus bus, TenantId tenant) {
    return install(JCustosServiceResolver.current(), bus, Objects.requireNonNull(tenant, "tenant"));
  }

  /**
   * Single-tenant: installs the bridge in the given context; see
   * {@link #install(JCustosEventBus)}.
   *
   * @param context the context whose audit service is wrapped; non-null
   * @param bus     the bus the multi-factor events go to; non-null
   * @param tenant  the tenant of the events, or {@code null} for the tenant the current service
   *                is bound to
   * @return the installed bridge
   * @throws IllegalStateException if no audit service is configured in {@code context}
   */
  public static MultiFactorAuditBusBridge install(JCustosContext context, JCustosEventBus bus,
                                                  TenantId tenant) {
    Objects.requireNonNull(bus, "bus");
    JCustosAuditService current = registeredService(context);
    MultiFactorAuditBusBridge bridge = tenant == null
        ? wrap(current, bus)
        : wrap(current, bus, tenant);
    context.setJCustosAuditService(bridge);
    return bridge;
  }

  /**
   * Multi-tenant: installs the bridge in the process-wide default context. Wraps
   * {@link JCustosServiceResolver#securityAuditService()} like {@link #install(JCustosEventBus)}
   * and publishes each record under the tenant {@code resolver} names for it - with
   * {@link MultiFactorTenantResolver#auditTenant()} the tenant the producer was called for.
   *
   * @param bus      the bus the multi-factor events go to; non-null
   * @param resolver the tenant of each record; non-null
   * @return the installed bridge
   * @throws IllegalStateException if no audit service is configured
   * @since 00.87.00
   */
  public static MultiFactorAuditBusBridge installResolving(JCustosEventBus bus,
                                                           MultiFactorTenantResolver resolver) {
    return installResolving(JCustosServiceResolver.current(), bus, resolver);
  }

  /**
   * Multi-tenant: installs the bridge in the given context; see
   * {@link #installResolving(JCustosEventBus, MultiFactorTenantResolver)}.
   *
   * @param context  the context whose audit service is wrapped; non-null
   * @param bus      the bus the multi-factor events go to; non-null
   * @param resolver the tenant of each record; non-null
   * @return the installed bridge
   * @throws IllegalStateException if no audit service is configured in {@code context}
   * @since 00.87.00
   */
  public static MultiFactorAuditBusBridge installResolving(JCustosContext context,
                                                           JCustosEventBus bus,
                                                           MultiFactorTenantResolver resolver) {
    Objects.requireNonNull(bus, "bus");
    Objects.requireNonNull(resolver, "resolver");
    MultiFactorAuditBusBridge bridge = wrapResolving(registeredService(context), bus, resolver);
    context.setJCustosAuditService(bridge);
    return bridge;
  }

  private static JCustosAuditService registeredService(JCustosContext context) {
    Objects.requireNonNull(context, "context");
    // JS-SEC-080: findJCustosAuditService() answers empty for the Noop fallback, which
    // securityAuditService() would hand out (and which must stay uncached).
    Optional<JCustosAuditService> registered = context.findJCustosAuditService();
    if (registered.isEmpty()) {
      throw new IllegalStateException("events/mfa-bridge-no-audit: no JCustosAuditService is"
          + " configured; set the audit service (for example through the DX bootstrap) before"
          + " installing the multi-factor audit bus bridge");
    }
    return unwrapped(registered.get());
  }

  private static JCustosAuditService unwrapped(JCustosAuditService service) {
    Objects.requireNonNull(service, "delegate");
    return service instanceof MultiFactorAuditBusBridge bridge ? bridge.delegate : service;
  }

  private static TenantId boundTenant(JCustosAuditService service) {
    JCustosAuditService base = unwrapped(service);
    return base instanceof StoreBackedJCustosAuditService storeBacked
        ? storeBacked.tenant()
        : TenantId.DEFAULT;
  }

  /**
   * Records the event in the wrapped service and, for a multi-factor record with forwarding
   * enabled, publishes its bus event. Never throws on account of the bus.
   *
   * @param event the audit event; non-null
   */
  @Override
  public void publish(AuditEvent event) {
    try {
      delegate.publish(event);
    } finally {
      if (event instanceof MultiFactorAuditEvent record) {
        forward(record);
      }
    }
  }

  private void forward(MultiFactorAuditEvent record) {
    if (FORWARDING.get() != null) {
      return;
    }
    if (!enabled.getAsBoolean()) {
      if (disabledReported.compareAndSet(false, true)) {
        log.info("events/mfa-bridge-disabled: multi-factor audit records are not forwarded"
            + " to the event bus while {} is not true", JCustosEventBusFeatureFlag.PROPERTY);
      }
      return;
    }
    Optional<TenantId> target = targetTenant(record);
    if (target.isEmpty()) {
      return;
    }
    FORWARDING.set(Boolean.TRUE);
    try {
      JCustosEvent event = MultiFactorEvents.from(record, target.get());
      bus.publish(event);
      forwarded.incrementAndGet();
    } catch (RuntimeException failure) {
      forwardFailures.incrementAndGet();
      // Exception class and record type only - never field values of the record.
      log.warn("events/mfa-bridge-failed: {} while forwarding {} to the event bus",
          failure.getClass().getSimpleName(), record.getClass().getSimpleName());
    } finally {
      FORWARDING.remove();
    }
  }

  /**
   * The tenant the record is published under, or empty when it must not be published (SC022):
   * a multi-tenant bridge without a resolvable tenant, a single-tenant bridge for a record raised
   * in the scope of another tenant. Both are counted and reported once per record type, with the
   * record type only - never field values or tenant ids, which the record would otherwise leak to
   * the log of a shared installation.
   */
  private Optional<TenantId> targetTenant(MultiFactorAuditEvent record) {
    if (resolver == null) {
      Optional<TenantId> raisedFor = AuditTenant.current();
      if (raisedFor.isPresent() && !raisedFor.get().equals(tenant)) {
        tenantMismatchDrops.incrementAndGet();
        if (reportedMismatch.add(record.getClass())) {
          log.warn("{}: a {} raised for another tenant was not forwarded by the single-tenant"
                  + " bridge; install the bridge with installResolving(...) in a multi-tenant"
                  + " installation; further records of this type are only counted",
              TENANT_MISMATCH_CODE, record.getClass().getSimpleName());
        }
        return Optional.empty();
      }
      return Optional.of(tenant);
    }
    Optional<TenantId> resolved;
    try {
      resolved = resolver.tenantOf(record);
    } catch (RuntimeException resolverFailure) {
      resolved = null;
    }
    if (resolved == null || resolved.isEmpty()) {
      unresolvedTenantDrops.incrementAndGet();
      if (reportedUnresolved.add(record.getClass())) {
        log.warn("{}: the tenant of a {} could not be resolved; it was recorded in the audit trail"
                + " but not forwarded to the event bus; further records of this type are only"
                + " counted", TENANT_UNRESOLVED_CODE, record.getClass().getSimpleName());
      }
      return Optional.empty();
    }
    return resolved;
  }

  /**
   * Delegates to the wrapped service; the bus is not consulted.
   *
   * @param query filter; non-null
   * @return the retained events of the wrapped service
   */
  @Override
  public List<AuditEvent> query(AuditQuery query) {
    return delegate.query(query);
  }

  /**
   * @return the wrapped audit service that keeps the audit trail
   */
  public JCustosAuditService delegate() {
    return delegate;
  }

  /**
   * The tenant of a single-tenant bridge.
   *
   * @return the tenant the forwarded events carry; for a multi-tenant bridge
   *     ({@link #isMultiTenant()}) {@link TenantId#DEFAULT}, which no forwarded event carries
   *     unless its record was raised for that tenant
   */
  public TenantId tenant() {
    return tenant != null ? tenant : TenantId.DEFAULT;
  }

  /**
   * Whether the bridge resolves the tenant per record
   * ({@link #installResolving(JCustosEventBus, MultiFactorTenantResolver)}).
   *
   * @return {@code true} for a multi-tenant bridge
   * @since 00.87.00
   */
  public boolean isMultiTenant() {
    return resolver != null;
  }

  /**
   * @return the number of records a multi-tenant bridge did not forward because their tenant
   *     could not be resolved, since construction
   * @since 00.87.00
   */
  public long unresolvedTenantDrops() {
    return unresolvedTenantDrops.get();
  }

  /**
   * @return the number of records a single-tenant bridge did not forward because they were raised
   *     for another tenant, since construction
   * @since 00.87.00
   */
  public long tenantMismatchDrops() {
    return tenantMismatchDrops.get();
  }

  /**
   * @return the number of multi-factor events published on the bus since construction
   */
  public long forwardedCount() {
    return forwarded.get();
  }

  /**
   * @return the number of multi-factor events the bus refused or failed since construction
   */
  public long forwardFailures() {
    return forwardFailures.get();
  }
}
