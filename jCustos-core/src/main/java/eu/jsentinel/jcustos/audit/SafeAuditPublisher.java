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
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import org.slf4j.Logger;

import java.time.Duration;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Publishes the audit events of one security component so that a failing audit sink can neither
 * break the security decision that emitted the event nor go unnoticed (ER33, CWE-778, CWE-755).
 *
 * <p>Until 00.87.00 the components of {@code jCustos-core} - API-key authentication, refresh-token
 * rotation, rate limiting, abuse detection, the credential lifecycle, action authorisation, the
 * first-administrator bootstrap, logout and the session policies - caught a failing
 * {@link JCustosAuditService#publish(AuditEvent)} and dropped it without a trace: a sink that
 * failed for hours left no event in the audit trail and nothing in the log. Each component now
 * holds one publisher. {@link #publish(JCustosAuditService, AuditEvent)} still never throws,
 * but every failure is counted and a WARN with the key {@value #SINK_FAILURE_CODE} is logged - at
 * most once per {@link #WARNING_INTERVAL} and publisher, carrying the number of failures so far.</p>
 *
 * <p>The line names the component, the event type ({@link Class#getSimpleName()}) and the
 * exception class - never a field value of the event and not the exception message either:
 * events carry user names, client addresses and token hashes, and a sink may echo them in its
 * message (decision ER33-D1). The stack trace stays out of the line for the same reason.</p>
 *
 * <p>The login attempt policies of {@code eu.jsentinel.jcustos.bruteforce} keep their own
 * {@code bruteforce/audit-sink-failed} key (JS-SEC-123); {@link StoreBackedJCustosAuditService}
 * logs a failing store as {@code audit/store-append-failure}.</p>
 *
 * <p>Thread-safe; one instance per component instance.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SafeAuditPublisher implements HasLogger {

  /** Key of the WARN line that reports a failed publication. */
  public static final String SINK_FAILURE_CODE = "audit/sink-failure";

  /** At most one {@value #SINK_FAILURE_CODE} line per publisher and this interval. */
  public static final Duration WARNING_INTERVAL = Duration.ofMinutes(1);

  /** Event type the WARN line names when the event could not even be built. */
  static final String UNBUILT_EVENT_TYPE = "audit";

  private final String component;
  private final Logger logger;
  private final RateLimitedWarning warnings;

  /**
   * Builds a publisher for the given component that logs through the component's own logger.
   *
   * @param component the class whose events this publisher sends; its simple name appears in
   *                  the WARN line, and the line is logged through its logger
   */
  public SafeAuditPublisher(Class<?> component) {
    requireNonNull(component, "component must not be null");
    this.component = component.getSimpleName();
    this.logger = logger(component);
    this.warnings = new RateLimitedWarning(WARNING_INTERVAL);
  }

  /**
   * Test / injection seam mirroring the {@code (Logger)} constructor of
   * {@link StoreBackedJCustosAuditService}: routes the {@value #SINK_FAILURE_CODE} WARN through
   * the supplied logger.
   *
   * @param component the class whose events this publisher sends
   * @param logger    receiver of the WARN line; must not be {@code null}
   */
  public SafeAuditPublisher(Class<?> component, Logger logger) {
    this(component, logger, System::nanoTime);
  }

  /** Test seam: as {@link #SafeAuditPublisher(Class, Logger)}, on the given monotonic clock. */
  SafeAuditPublisher(Class<?> component, Logger logger, LongSupplier nanoTime) {
    requireNonNull(component, "component must not be null");
    this.component = component.getSimpleName();
    this.logger = requireNonNull(logger, "logger must not be null");
    this.warnings = new RateLimitedWarning(WARNING_INTERVAL, nanoTime);
  }

  /**
   * Publishes the event. Never throws: a {@link RuntimeException} of the sink - or of the
   * resolver when {@code sink} is {@code null} - is counted and reported as described above.
   *
   * @param sink  the component's audit service, or {@code null} for
   *              {@link JCustosServiceResolver#securityAuditService()}, resolved on every call
   * @param event the event; {@code null} is ignored
   * @return {@code true} if the sink accepted the event, {@code false} if it was not published
   */
  public boolean publish(JCustosAuditService sink, AuditEvent event) {
    if (event == null) {
      return false;
    }
    return publish(sink, () -> event);
  }

  /**
   * Builds and publishes the event. Never throws: the event is built inside the guard, so a
   * {@link RuntimeException} of its constructor - an event that rejects a blank field, for
   * example - is counted and reported like a failing sink instead of breaking the caller.
   *
   * @param sink  the component's audit service, or {@code null} for
   *              {@link JCustosServiceResolver#securityAuditService()}, resolved on every call
   * @param event builds the event; must not be {@code null}, may return {@code null} to
   *              publish nothing
   * @return {@code true} if the sink accepted the event, {@code false} if it was not published
   */
  public boolean publish(JCustosAuditService sink, Supplier<? extends AuditEvent> event) {
    requireNonNull(event, "event must not be null");
    String type = UNBUILT_EVENT_TYPE;
    try {
      AuditEvent built = event.get();
      if (built == null) {
        return false;
      }
      type = built.getClass().getSimpleName();
      JCustosAuditService target = sink != null ? sink : JCustosServiceResolver.securityAuditService();
      target.publish(built);
      return true;
    } catch (RuntimeException failure) {
      // never block a security decision because the audit failed - but say so
      failed(type, failure);
      return false;
    }
  }

  /** @return publications this publisher could not deliver since it was built */
  public long failures() {
    return warnings.occurrences();
  }

  /** @return {@value #SINK_FAILURE_CODE} lines this publisher logged since it was built */
  public long warningsLogged() {
    return warnings.warningsLogged();
  }

  private void failed(String eventType, RuntimeException failure) {
    warnings.occurred(failed -> logger.warn("{}: a {} event of {} was not audited ({} failed"
            + " publication(s) so far); the security decision is unaffected, the audit trail is"
            + " not: {}",
        SINK_FAILURE_CODE, eventType, component, failed, failure.getClass().getName()));
  }
}
