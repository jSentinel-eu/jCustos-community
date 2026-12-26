/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.audit;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.slf4j.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.function.LongSupplier;

import static java.util.Objects.requireNonNull;

/**
 * {@link JCustosAuditService} that persists events through an
 * {@link AuditEventStore} (Phase 2). Complementary to
 * {@link CompositeAuditService}, which writes to a
 * {@link RingBufferAuditSink} and any extra {@link AuditSink}s but
 * never persists.
 * <p>
 * The service is bound to one {@link TenantId} at construction time —
 * single-tenant applications use the no-argument constructor and the
 * resolved tenant defaults to {@link TenantId#DEFAULT}. Multi-tenant
 * applications instantiate one service per tenant. Note that a
 * tenant-resolving facade behind {@link JCustosAuditService#publish(AuditEvent)}
 * cannot work on its own: neither that method nor {@link AuditEvent} carries
 * the tenant. Events from the security event bus are routed per tenant by
 * {@code AuditEventBusListener.resolving(...)} or
 * {@code AuditEventBusListener.forTenant(...)} in {@code jCustos-events}
 * (SB52); the single-service {@code AuditEventBusListener} audits only the
 * tenant returned by {@link #tenant()}.
 *
 * <p>Failures propagating from the underlying store are swallowed in
 * {@link #publish(AuditEvent)} so audit failure cannot break the
 * security flow that emitted the event — but they are logged at
 * {@code WARN} ({@value #STORE_APPEND_FAILURE_CODE}) because a failing
 * store is a persistent-audit-trail gap. Since 00.87.00
 * {@link #query(AuditQuery)} keeps the {@link JCustosAuditService} contract
 * as well: a store that fails on the read side is logged at {@code WARN}
 * ({@value #STORE_QUERY_FAILURE_CODE}, exception class only) and the query
 * answers an empty list.
 * Until then the exception reached the caller - an audit view, for example
 * - although the interface forbids it (ER33, CWE-755). An empty answer is
 * therefore not proof that nothing was recorded; the WARN line tells the two
 * apart. The {@code (Logger)} constructor is a test / injection seam
 * mirroring {@link LoggingAuditSink}.
 *
 * <p>SL003 (CWE-779, CWE-117, since 00.87.00): a failing store is reported at
 * most once per {@link SafeAuditPublisher#WARNING_INTERVAL}, with the number of
 * events lost so far, the store class, the event type and the exception class -
 * never the exception message and never the stack trace, because a store may
 * echo the event, and with it a user name an attacker typed, in its message
 * (decision ER33-D1). {@link #failureCount()} reports the events that were not
 * persisted. Until then every lost event wrote its own WARN line with the raw
 * exception text and a stack trace, so anonymous requests could flood the log
 * while the store was down. Log evaluations that counted one line per lost
 * event read the number in the line or {@link #failureCount()} instead.
 *
 * <p>R5 (JS-SEC-066, CWE-778): every event is appended with the correlation id
 * of the request it was recorded in ({@link AuditCorrelation#current()}), or
 * without one outside a request.
 *
 * <p>Retention (SB66): this service appends every event on the calling thread
 * and never removes one, and many events can be triggered by unauthenticated
 * requests. The supplied store therefore needs a retention: the application
 * schedules {@link AuditEventStore#purgeOlderThan(java.time.Instant)}, or uses a
 * store with an explicit bound such as {@link InMemoryAuditEventStore#InMemoryAuditEventStore(int)}.
 */
@ExperimentalJCustosApi
public final class StoreBackedJCustosAuditService implements JCustosAuditService {

  /**
   * Key of the WARN line logged when the store fails to append an event.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String STORE_APPEND_FAILURE_CODE = "audit/store-append-failure";

  /**
   * Key of the WARN line logged when the store fails to answer a query (ER33).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String STORE_QUERY_FAILURE_CODE = "audit/store-query-failure";

  private static final Logger DEFAULT_LOGGER = HasLogger.staticLogger();

  private final AuditEventStore store;
  private final TenantId tenant;
  private final Logger logger;
  /** SL003: counts append failures and throttles their WARN line. */
  private final RateLimitedWarning appendFailures;

  /**
   * Builds a service that operates against {@link TenantId#DEFAULT}.
   *
   * @param store backing store; must not be {@code null}
   */
  public StoreBackedJCustosAuditService(AuditEventStore store) {
    this(store, TenantId.DEFAULT);
  }

  /**
   * Builds a service that operates against the supplied tenant.
   *
   * @param store  backing store; must not be {@code null}
   * @param tenant tenant scope for every published / queried event;
   *               {@code null} becomes {@link TenantId#DEFAULT}
   */
  public StoreBackedJCustosAuditService(AuditEventStore store, TenantId tenant) {
    this(store, tenant, DEFAULT_LOGGER);
  }

  /**
   * Test / injection seam mirroring the {@link LoggingAuditSink}
   * {@code (Logger)} constructor: routes the
   * {@value #STORE_APPEND_FAILURE_CODE} and {@value #STORE_QUERY_FAILURE_CODE}
   * WARN lines through the supplied logger.
   *
   * @param store  backing store; must not be {@code null}
   * @param tenant tenant scope for every published / queried event;
   *               {@code null} becomes {@link TenantId#DEFAULT}
   * @param logger receiver of the store-failure WARN; must not be {@code null}
   */
  public StoreBackedJCustosAuditService(AuditEventStore store, TenantId tenant, Logger logger) {
    this(store, tenant, logger, System::nanoTime);
  }

  /** Test seam (SL003): as the {@code (Logger)} constructor, on the given monotonic clock. */
  StoreBackedJCustosAuditService(AuditEventStore store, TenantId tenant, Logger logger,
                                 LongSupplier nanoTime) {
    this.store = requireNonNull(store, "store must not be null");
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    this.logger = requireNonNull(logger, "logger must not be null");
    this.appendFailures = new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL, nanoTime);
  }

  /**
   * Number of events this service could not persist because the store threw,
   * counted since construction (SL003). A value that grows means the
   * persistent audit trail has a gap; monitoring can alert on it.
   *
   * @return the number of failed appends, {@code 0} if none
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public long failureCount() {
    return appendFailures.occurrences();
  }

  @Override
  public void publish(AuditEvent event) {
    if (event == null) {
      return;
    }
    try {
      store.append(tenant, event, AuditCorrelation.current().orElse(null));
    } catch (RuntimeException ex) {
      // R036: never propagate — audit failure must not interrupt the security
      // flow — but a failing store is a persistent-audit-trail gap, so log it
      // at WARN. SL003 (CWE-779, CWE-117): counted and throttled, and only the
      // store class, the event type and the exception class - no message and no
      // stack trace, which may echo event field values (ER33-D1).
      String eventType = event.getClass().getSimpleName();
      String failure = ex.getClass().getName();
      appendFailures.occurred(lost -> logger.warn(
          "{}: store {} threw on a {} event; the event was not persisted ({} event(s) not"
              + " persisted so far; {})",
          STORE_APPEND_FAILURE_CODE, store.getClass().getName(), eventType, lost, failure));
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>Never throws on a failing store (since 00.87.00, ER33): a {@link RuntimeException} of
   * {@link AuditEventStore#query(TenantId, AuditQuery)} is logged at {@code WARN}
   * ({@value #STORE_QUERY_FAILURE_CODE}, with the store class and the exception class only - not
   * the message or the stack trace, which may echo the query's subject filter, decision ER33-D1)
   * and the answer is an empty list. A {@code null} query is still rejected.</p>
   */
  @Override
  public List<AuditEvent> query(AuditQuery query) {
    requireNonNull(query, "query must not be null");
    List<AuditEnvelope> envelopes;
    try {
      envelopes = store.query(tenant, query);
    } catch (RuntimeException ex) {
      // ER33 (CWE-755): the interface forbids throwing; an audit view shows nothing rather than
      // failing, and the WARN keeps the read-side gap visible. ER33-D1 (CWE-532): the exception
      // class only - no message and no stack trace, because a JDBC or Eclipse-Store store may
      // echo the query, and with it the subject filter, in its message.
      logger.warn("{}: store {} threw on a query; the answer is empty ({})",
          STORE_QUERY_FAILURE_CODE, store.getClass().getName(), ex.getClass().getName());
      return List.of();
    }
    List<AuditEvent> events = new ArrayList<>(envelopes.size());
    for (AuditEnvelope envelope : envelopes) {
      events.add(envelope.event());
    }
    return List.copyOf(events);
  }

  /**
   * Returns the tenant this service is bound to. Also read by the
   * single-service {@code AuditEventBusListener}, which audits only the
   * bus events of this tenant (SB52).
   *
   * @return tenant scope
   */
  public TenantId tenant() {
    return tenant;
  }
}
