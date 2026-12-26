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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.List;

/**
 * No-arg {@link JCustosAuditService} suitable for {@code META-INF/services}
 * registration. Combines a default-sized {@link RingBufferAuditSink} (for
 * {@link #query(AuditQuery)}) with a {@link LoggingAuditSink} that mirrors
 * every event to the SLF4J logger {@code eu.jsentinel.jcustos.audit}
 * ({@link LoggingAuditSink#AUDIT_LOGGER_NAME}) at {@code INFO}.
 * <p>
 * That logger is the only durable channel of this service: the ring buffer
 * lives in memory, keeps the latest {@value RingBufferAuditSink#DEFAULT_CAPACITY}
 * ordinary and {@value RingBufferAuditSink#DEFAULT_PRIVILEGED_CAPACITY} privileged
 * events (SL008) and is gone after a restart. {@code INFO} must therefore be enabled
 * for {@code eu.jsentinel.jcustos.audit} - ideally on a dedicated appender with
 * {@code additivity="false"}. With a {@code WARN} threshold the logging sink
 * reports {@code audit/logging-sink-disabled} instead of writing lines (SB67);
 * {@link #isLoggingEffective()} tells whether it writes, and the DX bootstrap
 * reports a registered instance that does not.
 * <p>
 * Applications that want different retention or additional sinks should
 * register their own {@code JCustosAuditService} implementation instead
 * of this default.
 */
public final class DefaultCompositeAuditService implements JCustosAuditService {

  private final CompositeAuditService delegate;
  private final LoggingAuditSink loggingSink;

  public DefaultCompositeAuditService() {
    this.loggingSink = new LoggingAuditSink();
    this.delegate = new CompositeAuditService(
        new RingBufferAuditSink(),
        loggingSink);
  }

  @Override
  public void publish(AuditEvent event) {
    delegate.publish(event);
  }

  @Override
  public List<AuditEvent> query(AuditQuery query) {
    return delegate.query(query);
  }

  /**
   * Exposed so a Vaadin {@code /audit}-route can read the ring buffer directly, including
   * how many events it evicted ({@link RingBufferAuditSink#evictedCount()},
   * {@link RingBufferAuditSink#evictedUpTo()}, SL008).
   *
   * @return the query-backing ring buffer
   */
  public RingBufferAuditSink ringBuffer() {
    return delegate.ringBuffer();
  }

  /**
   * The logging sink of this service, the only durable channel (SB67).
   *
   * @return the {@link LoggingAuditSink} every event is mirrored to
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public LoggingAuditSink loggingSink() {
    return loggingSink;
  }

  /**
   * Whether the logging sink currently writes audit lines, that is whether
   * {@code INFO} is enabled for {@code eu.jsentinel.jcustos.audit} (SB67). When
   * it returns {@code false}, only the in-memory ring buffer records events.
   *
   * @return {@link LoggingAuditSink#isEffective()} of {@link #loggingSink()}
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public boolean isLoggingEffective() {
    return loggingSink.isEffective();
  }
}
