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

import java.util.List;
import java.util.Objects;
import java.util.Optional;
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
 * <p><b>Tenant.</b> The core audit model carries no tenant. The bridge assigns the tenant it was
 * built for; {@link #wrap(JCustosAuditService, JCustosEventBus)} takes the tenant the wrapped
 * service is bound to ({@link StoreBackedJCustosAuditService#tenant()}, otherwise
 * {@link TenantId#DEFAULT}), the same rule as the single-service {@link AuditEventBusListener}.
 * That listener, built from the bridge, binds to the tenant of the wrapped service, so installing
 * the bridge does not change which bus events reach the audit trail.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class MultiFactorAuditBusBridge implements JCustosAuditService, HasLogger {

  /** Marks the thread that is forwarding a record, so a re-entrant publish is not forwarded. */
  private static final ThreadLocal<Boolean> FORWARDING = new ThreadLocal<>();

  private final JCustosAuditService delegate;
  private final JCustosEventBus bus;
  private final TenantId tenant;
  private final BooleanSupplier enabled;
  private final AtomicLong forwarded = new AtomicLong();
  private final AtomicLong forwardFailures = new AtomicLong();
  private final AtomicBoolean disabledReported = new AtomicBoolean();

  private MultiFactorAuditBusBridge(JCustosAuditService delegate, JCustosEventBus bus,
                                    TenantId tenant, BooleanSupplier enabled) {
    this.delegate = Objects.requireNonNull(delegate, "delegate");
    this.bus = Objects.requireNonNull(bus, "bus");
    this.tenant = Objects.requireNonNull(tenant, "tenant");
    this.enabled = Objects.requireNonNull(enabled, "enabled");
  }

  /**
   * Wraps an audit service for the tenant it is bound to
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
   * Wraps an audit service for the given tenant, gated by {@link JCustosEventBusFeatureFlag}.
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
   * Wraps an audit service for the given tenant with its own gate (for example per-deployment
   * configuration instead of the system property).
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
    JCustosAuditService base = unwrapped(delegate);
    if (base instanceof NoopJCustosAuditService) {
      throw new IllegalArgumentException("events/mfa-bridge-no-audit: the multi-factor audit bus"
          + " bridge needs a configured audit service, not the NoopJCustosAuditService");
    }
    return new MultiFactorAuditBusBridge(base, bus, tenant, enabled);
  }

  /**
   * Installs the bridge in the process-wide default context: wraps
   * {@link JCustosServiceResolver#securityAuditService()} and registers the bridge with
   * {@link JCustosServiceResolver#setJCustosAuditService(JCustosAuditService)}. The tenant is the
   * one the current service is bound to.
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
   * Installs the bridge for the given tenant in the process-wide default context; see
   * {@link #install(JCustosEventBus)}.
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
   * Installs the bridge in the given context; see {@link #install(JCustosEventBus)}.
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
    Objects.requireNonNull(context, "context");
    Objects.requireNonNull(bus, "bus");
    // JS-SEC-080: findJCustosAuditService() answers empty for the Noop fallback, which
    // securityAuditService() would hand out (and which must stay uncached).
    Optional<JCustosAuditService> registered = context.findJCustosAuditService();
    if (registered.isEmpty()) {
      throw new IllegalStateException("events/mfa-bridge-no-audit: no JCustosAuditService is"
          + " configured; set the audit service (for example through the DX bootstrap) before"
          + " installing the multi-factor audit bus bridge");
    }
    JCustosAuditService current = unwrapped(registered.get());
    MultiFactorAuditBusBridge bridge = tenant == null
        ? wrap(current, bus)
        : wrap(current, bus, tenant);
    context.setJCustosAuditService(bridge);
    return bridge;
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
        logger().info("events/mfa-bridge-disabled: multi-factor audit records are not forwarded"
            + " to the event bus while {} is not true", JCustosEventBusFeatureFlag.PROPERTY);
      }
      return;
    }
    FORWARDING.set(Boolean.TRUE);
    try {
      JCustosEvent event = MultiFactorEvents.from(record, tenant);
      bus.publish(event);
      forwarded.incrementAndGet();
    } catch (RuntimeException failure) {
      forwardFailures.incrementAndGet();
      // Exception class and record type only - never field values of the record.
      logger().warn("events/mfa-bridge-failed: {} while forwarding {} to the event bus",
          failure.getClass().getSimpleName(), record.getClass().getSimpleName());
    } finally {
      FORWARDING.remove();
    }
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
   * @return the tenant the forwarded events carry
   */
  public TenantId tenant() {
    return tenant;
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
