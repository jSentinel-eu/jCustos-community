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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * {@link JCustosAuditService} that fans every published event out to:
 * <ul>
 *   <li>a primary {@link RingBufferAuditSink} used as the query backend, and</li>
 *   <li>zero or more additional {@link AuditSink}s (logging, file, SIEM, …).</li>
 * </ul>
 * Every sink runs independently — a failing extra sink does not stop the
 * fan-out and never causes {@code publish(...)} to throw.
 * <p>
 * Queries always read from the ring buffer. Applications that need a
 * different query backend can wrap this class.
 * <p>
 * SL008 (CWE-778, since 00.87.00): the ring buffer is no audit trail - it is
 * in memory, and any client can fill it without signing in. Compose it with at
 * least one durable extra sink (a {@link LoggingAuditSink} with {@code INFO}
 * enabled, a SIEM forwarder) or use a store-backed audit service; the DX
 * bootstrap reports a composition without one as {@code audit/volatile-only}.
 * The buffer keeps privileged events apart from request-driven noise and counts
 * what it evicts: {@link #ringBuffer()}{@code .evictedCount()} and
 * {@code .evictedUpTo()} tell a view how much of the history is missing.
 * <p>
 * SL003 (CWE-779, CWE-117, since 00.87.00): a failing sink is reported as
 * {@value SafeAuditPublisher#SINK_FAILURE_CODE} at most once per
 * {@link SafeAuditPublisher#WARNING_INTERVAL} and sink, with the number of
 * events it dropped so far, the sink class, the event type and the exception
 * class - no exception message and no stack trace, which may echo event field
 * values (decision ER33-D1). {@link #failureCount()} reports all dropped
 * deliveries. Until then every dropped event wrote its own WARN line with a
 * stack trace.
 */
public final class CompositeAuditService implements JCustosAuditService, HasLogger {

  private final RingBufferAuditSink ringBuffer;
  private final List<AuditSink> extraSinks;
  /** SL003: one counter and throttle per sink; the map is never modified after construction. */
  private final Map<AuditSink, RateLimitedWarning> failures = new IdentityHashMap<>();

  /**
   * @param ringBuffer  query-backing in-memory buffer, never {@code null}
   * @param extraSinks  additional write-only sinks; may be empty
   */
  public CompositeAuditService(RingBufferAuditSink ringBuffer, AuditSink... extraSinks) {
    this(System::nanoTime, ringBuffer, extraSinks);
  }

  /** Test seam (SL003): as the public constructor, on the given monotonic clock. */
  CompositeAuditService(LongSupplier nanoTime, RingBufferAuditSink ringBuffer,
                        AuditSink... extraSinks) {
    Objects.requireNonNull(nanoTime, "nanoTime");
    this.ringBuffer = Objects.requireNonNull(ringBuffer, "ringBuffer");
    this.extraSinks = extraSinks == null ? List.of() : List.copyOf(Arrays.asList(extraSinks));
    failures.put(this.ringBuffer,
        new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL, nanoTime));
    for (AuditSink sink : this.extraSinks) {
      failures.computeIfAbsent(sink,
          ignored -> new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL, nanoTime));
    }
  }

  /**
   * Number of deliveries to a sink that failed, over all sinks, since
   * construction (SL003). A value that grows means at least one sink misses
   * events; monitoring can alert on it.
   *
   * @return the number of failed deliveries, {@code 0} if none
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public long failureCount() {
    long total = 0L;
    for (RateLimitedWarning warning : failures.values()) {
      total += warning.occurrences();
    }
    return total;
  }

  @Override
  public void publish(AuditEvent event) {
    if (event == null) return;
    safeAccept(ringBuffer, event);
    for (AuditSink sink : extraSinks) {
      safeAccept(sink, event);
    }
  }

  private void safeAccept(AuditSink sink, AuditEvent event) {
    try {
      sink.accept(event);
    } catch (RuntimeException ex) {
      // R036: never propagate — audit failure must not interrupt the security
      // flow — but a failing sink is a security-relevant blind spot, so log it
      // at WARN. SL003: counted and throttled per sink; only the sink class, the
      // event type and the exception class (ER33-D1).
      String eventType = event.getClass().getSimpleName();
      String failure = ex.getClass().getName();
      failures.get(sink).occurred(dropped -> logger().warn(
          "{}: sink {} threw on a {} event; it was dropped from that sink only ({} event(s)"
              + " dropped by this sink so far; {})",
          SafeAuditPublisher.SINK_FAILURE_CODE, sink.getClass().getName(), eventType, dropped,
          failure));
    }
  }

  @Override
  public List<AuditEvent> query(AuditQuery query) {
    Objects.requireNonNull(query, "query");
    return ringBuffer.query(query);
  }

  /**
   * Visible for application setup code that wants to consult the buffer directly - for
   * example its {@link RingBufferAuditSink#evictedCount()} and
   * {@link RingBufferAuditSink#evictedUpTo()} (SL008).
   *
   * @return the query-backing ring buffer
   */
  public RingBufferAuditSink ringBuffer() {
    return ringBuffer;
  }

  /** Returns an unmodifiable snapshot of the configured extra sinks. */
  public List<AuditSink> extraSinks() {
    return new ArrayList<>(extraSinks);
  }
}
