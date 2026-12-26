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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * {@link AuditSink} that writes a single {@link Logger SLF4J Logger} line per
 * event at {@code INFO} level. Never throws.
 * <p>
 * The line format is intentionally compact and stable so it can be
 * grepped from a deployment log:
 * {@code AUDIT type=… field=value … ts=<ISO-8601 instant> [corr=…]}.
 * <p>
 * SL006 (CWE-778, CWE-223, since 00.87.00): the line carries the moment the event
 * was created, {@link AuditEvent#timestamp()} as ISO-8601 in UTC
 * ({@link java.time.Instant#toString()}, for example {@code ts=2026-01-02T03:04:05Z}),
 * after the fields of the record and before {@code corr=}. Until then the line
 * relied on the logging backend for its time, and slf4j-simple in its default
 * configuration - the backend of the demos - writes none, so the durable audit
 * channel recorded no time at all. The fields before {@code ts=} keep their
 * positions, and {@code corr=} stays the last field.
 * <p>
 * SL007 (CWE-770, CWE-779, since 00.87.00): every field is bounded to
 * {@link AuditFieldLimits#MAX_FIELD_LENGTH} code units after scrubbing; a longer
 * value is cut and ends with {@code ~(len=<original length>)}, so the cut is
 * visible and the fields after it - {@code ts=} and {@code corr=} included -
 * survive a collector that drops over-long lines.
 * <p>
 * ER34 (CWE-1041): the fields come from one projection shared with
 * {@link AuditQuery}. The account an event is about is always the first field and
 * always named {@code subject=} - for a login or credential check the name it was
 * attempted for, for {@code UserCreated}, {@code UserDeleted} and
 * {@code BootstrapAdminCreated} the account concerned. Until 00.87.00 these records
 * wrote {@code user=} or {@code username=} instead. A session appears only as
 * {@code sessionRef=} ({@link SessionRef}, JS-SEC-079), never as the raw id.
 * <p>
 * R037: the audit stream is a named SLF4J logger
 * ({@code eu.jsentinel.jcustos.audit}) — the {@code HasLogger} Shape-4
 * "audit/metrics stream" pattern — so operators can route it to its own
 * appender. The {@code (Logger)} constructor remains a test/injection seam.
 * <p>
 * R5 (JS-SEC-066, CWE-778): inside a request the line ends with
 * {@code corr=<correlation id>} ({@link AuditCorrelation#current()}), scrubbed
 * like every other field, so it can be matched with the reverse proxy's log
 * line for the same request. Outside a request the field is absent.
 * <p>
 * SB67 (CWE-778): the sink only records anything while {@code INFO} is enabled
 * for its logger. In the default composition ({@link DefaultCompositeAuditService},
 * the DX bootstrap's {@code .audit(a -> a.logging())}) it is the only durable
 * channel next to an in-memory ring buffer, so a logging configuration that sets
 * the root logger, {@code eu.jsentinel} or {@link #AUDIT_LOGGER_NAME} to
 * {@code WARN} would otherwise drop every audit line without a trace. The sink
 * therefore checks the level:
 * <ul>
 *   <li>on construction and, because levels can change at run time (JMX,
 *       Logback {@code scan}), again on every event. While {@code INFO} is off
 *       the line is not formatted, the event is counted
 *       ({@link #suppressedEvents()}) and the framework logger reports
 *       {@code audit/logging-sink-disabled} at {@code WARN} - at most once a
 *       minute, with the number of events suppressed so far;</li>
 *   <li>when {@code INFO} comes back, the audit logger itself writes one
 *       {@code audit/logging-sink-enabled} line at {@code WARN} naming the
 *       number of events that were not written, so the gap is documented in
 *       the audit trail.</li>
 * </ul>
 * {@link #isEffective()} reports the current state; the DX bootstrap turns an
 * ineffective sink without a store-backed audit service into the finding
 * {@code audit/logging-sink-disabled}. Recommended configuration: a dedicated
 * appender with {@code additivity="false"}, so a {@code WARN} threshold on the
 * root logger does not reach the audit stream, for example in Logback
 * {@code <logger name="eu.jsentinel.jcustos.audit" level="INFO" additivity="false">
 * <appender-ref ref="AUDIT"/></logger>}.
 * <p>
 * SL003 (CWE-779, since 00.87.00): when the audit logger itself throws, the
 * dropped line is reported as {@value SafeAuditPublisher#SINK_FAILURE_CODE}
 * through the framework logger at most once per
 * {@link SafeAuditPublisher#WARNING_INTERVAL}, with the number of lines dropped
 * so far and the exception class - no message and no stack trace.
 * {@link #failureCount()} reports the dropped lines. Until then every dropped
 * line wrote its own WARN line with a stack trace.
 */
public final class LoggingAuditSink implements AuditSink {

  /**
   * Audit stream name; route this to a dedicated appender in logback/simplelogger.
   * {@code INFO} must be enabled for it (SB67): with a {@code WARN} threshold the
   * sink records nothing and reports {@code audit/logging-sink-disabled} instead.
   */
  public static final String AUDIT_LOGGER_NAME = "eu.jsentinel.jcustos.audit";

  /**
   * Key of the event time on every audit line (SL006): {@value}, followed by
   * {@link AuditEvent#timestamp()} as ISO-8601 in UTC.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String TIMESTAMP_FIELD = "ts";

  /** Shortest interval between two {@code audit/logging-sink-disabled} warnings (SB67). */
  static final Duration DISABLED_WARNING_INTERVAL = Duration.ofMinutes(1);

  private static final long NO_WARNING_YET = Long.MIN_VALUE;

  private static final Logger DEFAULT_LOGGER = LoggerFactory.getLogger(AUDIT_LOGGER_NAME);

  private final Logger logger;
  private final Clock clock;
  /** SB67: every event dropped because INFO was off, since construction. */
  private final AtomicLong suppressedEvents = new AtomicLong();
  /** SB67: events dropped since the audit logger last wrote a line. */
  private final AtomicLong suppressedSinceLastLine = new AtomicLong();
  /** SB67: clock millis of the last {@code audit/logging-sink-disabled} warning. */
  private final AtomicLong lastDisabledWarning = new AtomicLong(NO_WARNING_YET);
  /** SL003: lines dropped because the audit logger threw, and the throttle of their WARN. */
  private final RateLimitedWarning loggerFailures;

  public LoggingAuditSink() {
    this(DEFAULT_LOGGER);
  }

  public LoggingAuditSink(Logger logger) {
    this(logger, Clock.systemUTC());
  }

  /**
   * Test seam (SB67): the clock that throttles the
   * {@code audit/logging-sink-disabled} warning.
   */
  LoggingAuditSink(Logger logger, Clock clock) {
    this.logger = Objects.requireNonNull(logger, "logger");
    this.clock = Objects.requireNonNull(clock, "clock");
    this.loggerFailures = new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL,
        () -> TimeUnit.MILLISECONDS.toNanos(this.clock.millis()));
    if (!logger.isInfoEnabled()) {
      lastDisabledWarning.set(clock.millis());
      warnDisabled(0L);
    }
  }

  /**
   * Whether the sink currently writes audit lines, that is whether {@code INFO}
   * is enabled for its logger (SB67). Asked anew on every call, so it follows a
   * level changed at run time.
   *
   * @return {@code true} while {@code INFO} is enabled for the audit logger
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public boolean isEffective() {
    return logger.isInfoEnabled();
  }

  /**
   * Number of events this sink dropped because {@code INFO} was disabled for
   * its logger (SB67), counted since construction; it is not reset when the
   * level comes back.
   *
   * @return the number of suppressed audit events, {@code 0} if none
   * @since 00.85.00
   */
  @ExperimentalJCustosApi
  public long suppressedEvents() {
    return suppressedEvents.get();
  }

  /**
   * Number of audit lines this sink dropped because its logger threw (SL003),
   * counted since construction. Lines suppressed because {@code INFO} was off
   * are counted by {@link #suppressedEvents()} instead.
   *
   * @return the number of dropped lines, {@code 0} if none
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public long failureCount() {
    return loggerFailures.occurrences();
  }

  @Override
  public void accept(AuditEvent event) {
    if (event == null) return;
    try {
      if (!logger.isInfoEnabled()) {
        suppress();
        return;
      }
      long gap = suppressedSinceLastLine.getAndSet(0L);
      if (gap > 0L) {
        // SB67: document the gap in the audit trail itself, at WARN so it
        // also passes a filter that keeps only the more severe audit lines
        lastDisabledWarning.set(NO_WARNING_YET);
        logger.warn("audit/logging-sink-enabled: INFO is enabled again for logger '{}'; "
            + "{} audit event(s) were not written while it was disabled", logger.getName(), gap);
      }
      logger.info(format(event));
    } catch (RuntimeException ex) {
      // R036: sinks must never throw, but a failing audit sink is a
      // security-relevant blind spot — log the swallowed failure at WARN via a
      // separate framework logger (the event's audit logger just failed). SL003:
      // counted and throttled; only the event type and the exception class.
      String eventType = event.getClass().getSimpleName();
      String failure = ex.getClass().getName();
      loggerFailures.occurred(dropped -> HasLogger.staticLogger().warn(
          "{}: dropped a {} audit line because the audit logger threw ({} line(s) dropped so far;"
              + " {})", SafeAuditPublisher.SINK_FAILURE_CODE, eventType, dropped, failure));
    }
  }

  /**
   * SB67: counts the dropped event and reports {@code audit/logging-sink-disabled}
   * at most once per {@link #DISABLED_WARNING_INTERVAL}.
   */
  private void suppress() {
    long total = suppressedEvents.incrementAndGet();
    suppressedSinceLastLine.incrementAndGet();
    long now = clock.millis();
    long last = lastDisabledWarning.get();
    if ((last == NO_WARNING_YET || now - last >= DISABLED_WARNING_INTERVAL.toMillis())
        && lastDisabledWarning.compareAndSet(last, now)) {
      warnDisabled(total);
    }
  }

  /**
   * SB67: through the framework logger, a different logger name than the audit
   * stream, so the warning passes the WARN threshold that silenced the stream.
   */
  private void warnDisabled(long suppressed) {
    HasLogger.staticLogger().warn(
        "audit/logging-sink-disabled: INFO is disabled for logger '{}'; audit events reach "
            + "no durable channel through this sink ({} event(s) suppressed so far)",
        logger.getName(), suppressed);
  }

  private static String format(AuditEvent event) {
    StringBuilder sb = new StringBuilder("AUDIT ");
    sb.append("type=").append(event.getClass().getSimpleName());
    // ER34: one projection for every record - the principal first as subject=, a session
    // only as sessionRef= (JS-SEC-079, JS-SEC-117); scrubbed here, field by field
    AuditEventFields.of(event).fields().forEach((key, value) -> appendField(sb, key, value));
    // SL006 (CWE-778): the event's own time, so the line does not depend on the backend's
    // pattern; after the record's fields so their positions stay as they were
    appendField(sb, TIMESTAMP_FIELD, event.timestamp().toString());
    // R5 (JS-SEC-066): last, so the fields before it keep their positions
    appendField(sb, "corr", AuditCorrelation.current().orElse(null));
    return sb.toString();
  }

  /**
   * Correlation reference for a session id, as this sink writes it after
   * {@code sessionRef=}: {@link SessionRef#of(String)}, the marker
   * {@value SessionRef#PREFIX} and 16 hex characters of the SHA-256.
   * Idempotent — a value that already is a reference comes back unchanged
   * (JS-SEC-117).
   *
   * @param sessionId the raw session id, or a reference; non-null
   * @return the reference, never the id itself
   * @since 00.84.00
   */
  public static String sessionRef(String sessionId) {
    return SessionRef.of(sessionId);
  }

  private static void appendField(StringBuilder sb, String key, String value) {
    if (value == null) return;
    // SL007 (CWE-770, CWE-779): bounded after scrubbing, so no field can inflate the line
    sb.append(' ').append(key).append('=').append(AuditFieldLimits.bound(scrub(value)));
  }

  /**
   * JS-SEC-031 (CWE-117): replace CR / LF / other ISO control chars in a logged
   * value so an attacker-influenced field (e.g. a request-path-derived route)
   * cannot forge a second log line.
   *
   * <p>RF (exit-review, same-line field spoofing): the audit line is a
   * space-separated sequence of {@code key=value} tokens, so a value that contains
   * a raw space can forge a <em>second field</em> on the same line even with no
   * control char — a username like {@code "alice subject=admin"} (spaces only, passing
   * the control-char filter unchanged) would make a whitespace-splitting SIEM parser
   * attribute the event to {@code admin}. The space (0x20) — the field delimiter — is
   * therefore neutralized alongside control chars; identifiers carried in audit fields
   * (user / client / session / route) have no semantic need for embedded spaces, and a
   * space in one is itself suspicious. Applied to every field this sink emits; only
   * allocates when a disallowed char is actually present.
   */
  static String scrub(String value) {
    // JS-SEC-045: delegate to the single shared LogFieldScrubber so this sink and
    // LoggingNotificationSender / RestAccessContextFactory cannot drift.
    return LogFieldScrubber.scrub(value);
  }
}
