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
import java.util.concurrent.atomic.AtomicLong;

/**
 * {@link AuditSink} that writes a single {@link Logger SLF4J Logger} line per
 * event at {@code INFO} level. Never throws.
 * <p>
 * The line format is intentionally compact and stable so it can be
 * grepped from a deployment log: {@code AUDIT type=… field=value …}.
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
 */
public final class LoggingAuditSink implements AuditSink {

  /**
   * Audit stream name; route this to a dedicated appender in logback/simplelogger.
   * {@code INFO} must be enabled for it (SB67): with a {@code WARN} threshold the
   * sink records nothing and reports {@code audit/logging-sink-disabled} instead.
   */
  public static final String AUDIT_LOGGER_NAME = "eu.jsentinel.jcustos.audit";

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
      // separate framework logger (the event's audit logger just failed). No
      // secrets in the message: only the event type.
      HasLogger.staticLogger().warn(
          "audit/sink-failure: dropped a {} audit line because the audit logger threw",
          event.getClass().getSimpleName(), ex);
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
    switch (event) {
      case LoginSucceeded e -> appendLogin(sb, e.username(), e.clientAddress(), e.sessionId());
      case LoginFailed e -> {
        appendLogin(sb, e.username(), e.clientAddress(), null);
        appendField(sb, "reason", e.reason());
      }
      case LogoutPerformed e -> {
        appendField(sb, "subject", e.subjectId());
        appendSessionRef(sb, e.sessionId());
        appendField(sb, "scope", e.scope().name());
      }
      case AccessGranted e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "route", e.route());
      }
      case AccessDenied e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "route", e.route());
        appendField(sb, "reason", e.reason());
      }
      case ActionDenied e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "action", e.action());
      }
      case BruteForceLimitReached e -> {
        appendLogin(sb, e.username(), e.clientAddress(), null);
        appendField(sb, "failedAttempts", String.valueOf(e.failedAttempts()));
        appendField(sb, "lockoutSeconds",
            String.valueOf(e.lockoutDuration().toSeconds()));
      }
      case SessionCreated e -> {
        appendField(sb, "subject", e.subjectId());
        appendSessionRef(sb, e.sessionId());
      }
      case SessionExpired e -> {
        appendField(sb, "subject", e.subjectId());
        appendSessionRef(sb, e.sessionId());
        appendField(sb, "reason", e.reason());
      }
      case SessionInvalidated e -> {
        appendField(sb, "subject", e.subjectId());
        appendSessionRef(sb, e.sessionId());
        appendField(sb, "reason", e.reason());
      }
      case RoleAssigned e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "role", e.role());
        appendField(sb, "by", e.assignedBy());
      }
      case RoleRevoked e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "role", e.role());
        appendField(sb, "by", e.revokedBy());
      }
      case BootstrapAdminCreated e -> {
        appendField(sb, "username", e.username());
        appendField(sb, "client", e.clientAddress());
      }
      case BootstrapTokenRejected e -> {
        appendField(sb, "reason", e.reason());
        appendField(sb, "client", e.clientAddress());
      }
      case BootstrapStateReset e -> {
        appendField(sb, "tenant", e.tenant());
        appendField(sb, "recordRemoved", String.valueOf(e.recordRemoved()));
      }
      case UserCreated e -> {
        appendField(sb, "username", e.username());
        appendField(sb, "role", e.role());
        appendField(sb, "by", e.createdBy());
      }
      case UserDeleted e -> {
        appendField(sb, "username", e.username());
        appendField(sb, "by", e.deletedBy());
      }
      case PolicyEvaluated e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "policy", e.policyName());
        appendField(sb, "decision", e.decision());
        appendField(sb, "reason", e.reason());
      }
      case StepUpChallenged e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "route", e.route());
        appendField(sb, "method", e.method());
        appendField(sb, "reason", e.reason());
      }
      case SessionStale e -> {
        appendField(sb, "subject", e.subjectId());
        appendSessionRef(sb, e.sessionId());
        appendField(sb, "route", e.route());
        appendField(sb, "snapshot", String.valueOf(e.snapshotVersion()));
        appendField(sb, "current", String.valueOf(e.currentVersion()));
      }
      case PasswordResetRequested e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "tokenHash", e.tokenHash());
      }
      case PasswordResetCompleted e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "tokenHash", e.tokenHash());
      }
      case PasswordResetRejected e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "selector", e.selector());
        appendField(sb, "reason", e.reason().name());
        appendField(sb, "refusals", String.valueOf(e.refusals()));
      }
      case PasswordChanged e -> appendField(sb, "subject", e.subjectId());
      case PasswordChangeRejected e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "reason", e.reason().name());
        appendField(sb, "violation", e.violation() == null ? null : e.violation().name());
      }
      case EmailVerificationRequested e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "email", e.email());
        appendField(sb, "tokenHash", e.tokenHash());
      }
      case EmailVerified e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "email", e.email());
        appendField(sb, "tokenHash", e.tokenHash());
      }
      case EmailVerificationRejected e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "tokenHash", e.tokenHash());
        appendField(sb, "reason", e.reason().name());
        appendField(sb, "refusals", String.valueOf(e.refusals()));
      }
      case ApiKeyUsed e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "keyName", e.keyName());
        appendField(sb, "keyHash", e.keyHash());
      }
      case ApiKeyDenied e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "keyHash", e.keyHash());
        appendField(sb, "reason", e.reason());
      }
      case TokenRotated e -> {
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "oldHash", e.oldHash());
        appendField(sb, "newHash", e.newHash());
      }
      case RateLimitExceeded e -> {
        appendField(sb, "scope", e.scope());
        appendField(sb, "subject", e.subjectId());
        appendField(sb, "limit", String.valueOf(e.limit()));
        appendField(sb, "windowSeconds", String.valueOf(e.window().toSeconds()));
        appendField(sb, "eventsInWindow", String.valueOf(e.eventsInWindow()));
      }
      case CredentialVerificationSucceeded e -> {
        appendField(sb, "user", e.username());
        appendField(sb, "client", e.clientAddress());
        appendField(sb, "algorithm", e.algorithm());
        appendField(sb, "provider", e.providerId());
        appendField(sb, "policyVersion", String.valueOf(e.policyVersion()));
        appendField(sb, "pepper", String.valueOf(e.pepperKeyIdPresent()));
        appendField(sb, "rehashRequired", String.valueOf(e.rehashRequired()));
      }
      case CredentialVerificationFailed e -> {
        appendField(sb, "user", e.username());
        appendField(sb, "client", e.clientAddress());
        appendField(sb, "internalReason", e.internalAuditEventType().name());
      }
      case CredentialRehashed e -> {
        appendField(sb, "user", e.username());
        appendField(sb, "from", e.fromAlgorithm());
        appendField(sb, "to", e.toAlgorithm());
        appendField(sb, "reason", e.reason().name());
        appendField(sb, "targetPolicyVersion",
            String.valueOf(e.targetPolicyVersion()));
      }
      case CredentialStatusChanged e -> {
        appendField(sb, "user", e.username());
        appendField(sb, "from", e.fromStatus().name());
        appendField(sb, "to", e.toStatus().name());
        appendField(sb, "reason", e.reason());
      }
      // 00.86.00: every record of the group lists its own fields in a fixed order; the
      // session is already a SessionRef and a key only a SecurityKeyRef
      case MultiFactorAuditEvent e ->
          e.auditFields().forEach((key, value) -> appendField(sb, key, value));
    }
    // R5 (JS-SEC-066): last, so the fields before it keep their positions
    appendField(sb, "corr", AuditCorrelation.current().orElse(null));
    return sb.toString();
  }

  private static void appendLogin(
      StringBuilder sb, String username, String clientAddress, String sessionId) {
    appendField(sb, "user", username);
    appendField(sb, "client", clientAddress);
    appendSessionRef(sb, sessionId);
  }

  /**
   * JS-SEC-079 (CWE-532): the session id in these events is the live servlet
   * session cookie value. Written as-is, anyone who reads the audit log — log
   * shipping, SIEM, support — can take over a running session. The line
   * therefore carries {@code sessionRef=}, the {@link SessionRef} of the id:
   * stable for correlation across events, useless for hijacking. Tokens and
   * API keys already follow the same hash convention.
   *
   * <p>JS-SEC-117: an event whose producer already reduced the id — the REST
   * filters do, because there the id is the bearer token — carries a
   * reference. {@link SessionRef#of(String)} returns it unchanged, so the
   * line shows the very value the event holds instead of a hash of a hash.
   */
  private static void appendSessionRef(StringBuilder sb, String sessionId) {
    if (sessionId == null) return;
    appendField(sb, "sessionRef", SessionRef.of(sessionId));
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
    sb.append(' ').append(key).append('=').append(scrub(value));
  }

  /**
   * JS-SEC-031 (CWE-117): replace CR / LF / other ISO control chars in a logged
   * value so an attacker-influenced field (e.g. a request-path-derived route)
   * cannot forge a second log line.
   *
   * <p>RF (exit-review, same-line field spoofing): the audit line is a
   * space-separated sequence of {@code key=value} tokens, so a value that contains
   * a raw space can forge a <em>second field</em> on the same line even with no
   * control char — a username like {@code "alice user=admin"} (spaces only, passing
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
