package eu.jsentinel.jcustos.events.bus;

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
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.store.DeadLetterRecorder;
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetterStore;
import eu.jsentinel.jcustos.events.store.RejectionReason;
import org.slf4j.Logger;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * The ONE place a consume-side verification failure becomes observable
 * (Konzept goal 10 subset: Signature/Key/Replay/Sequence → Reject + Event
 * + Metrik): publishes the P004 self-observability event (the metric seam —
 * the monitoring bridge counts the event stream, so no
 * events→monitoring dependency ever exists), optionally dead-letters per
 * {@link ConsumeFailurePolicy}, and writes ONE operator-facing log line
 * with a stable {@code events/...} code and an actionable second sentence.
 * <p>
 * Total and never-throwing (audit-sink posture): a failing observability
 * publisher or dead-letter store is caught and logged, never propagated
 * into the transport. Misconfiguration fails at WIRING time: a policy that
 * dead-letters anything without a store is rejected in the constructor —
 * operators see it at startup, not at the first attack.
 * <p>
 * Failures of envelopes that were never authenticated are throttled
 * (JS-SEC-104, CWE-770): no key is needed to cause an unknown-key or
 * invalid-signature rejection, so without a limit every caller of the ingest
 * path could raise an alert and an audit entry per request. Within one
 * window at most {@link #DEFAULT_UNAUTHENTICATED_EVENT_LIMIT} such failures
 * produce their event and their log line; the rest are counted
 * ({@link #suppressedUnauthenticatedCount()}) and summarised in one
 * {@code events/unauthenticated-rejections-throttled} line. The limit is
 * global — this handler has no trustworthy notion of a source; a transport
 * that knows the authenticated caller should throttle per caller before the
 * envelope gets here.
 * <p>
 * A {@link JCustosEventVerificationResult.KeyNotAuthorizedForProducer}
 * rejection has a budget of its own
 * ({@link #DEFAULT_KEY_NOT_AUTHORIZED_EVENT_LIMIT} per
 * {@link #DEFAULT_KEY_NOT_AUTHORIZED_EVENT_WINDOW}, counted in
 * {@link #suppressedKeyNotAuthorizedCount()}): its signature verified under a
 * trusted key, so only a key holder can cause it, and it reports an attempt
 * to sign in another producer's name. Sharing the keyless budget let a key
 * holder spend that budget with unsigned junk first and then impersonate
 * another producer unreported.
 * <p>
 * Failures of authenticated envelopes — replay, expiry, acceptance window,
 * sequence, producer policy, payload mismatch — are throttled as well (SB55,
 * CWE-770, CWE-779). Their first submission needs the producer's key, but
 * anybody holding a copy of a signed envelope (every stream subscriber, every
 * relay) can submit it again without one. They are counted per scope — the
 * kind of the result, the envelope's tenant and its producer, which are
 * signed facts here — with at most {@link #DEFAULT_AUTHENTICATED_EVENT_LIMIT}
 * reports per {@link #DEFAULT_AUTHENTICATED_EVENT_WINDOW} and scope; the rest
 * are counted ({@link #suppressedAuthenticatedCount()}) and summarised in an
 * {@code events/authenticated-rejections-throttled} line. Within one window a
 * repeat of an envelope that was already reported for the same kind of
 * failure is not reported again, so a single captured envelope cannot use up
 * the budget that reports distinct replays of its producer. The table of
 * scopes is bounded (1024 scopes); a scope
 * beyond it shares one overflow budget of the same limit, never an unlimited
 * one. The first reports of every scope keep their full severity, so
 * detection is preserved.
 * <p>
 * A rejection that is not reported is still dead-lettered when the policy
 * says so — the record is the forensic trace — but its
 * {@code DeadLettered} event is suppressed together with the rejection's own
 * event, so a policy that dead-letters keyless rejections does not reopen the
 * flood the throttle closes.
 *
 * @since 00.80.00
 */
@ExperimentalJCustosApi
public final class ConsumeFailureHandler implements HasLogger {

  static final String CODE_MISCONFIGURED = "events/consume-policy-misconfigured";

  /**
   * Default number of failures of unauthenticated envelopes that are reported
   * (event and log line) per {@link #DEFAULT_UNAUTHENTICATED_EVENT_WINDOW}.
   *
   * @since 00.84.00
   */
  public static final int DEFAULT_UNAUTHENTICATED_EVENT_LIMIT = 20;

  /**
   * Default length of the throttling window for failures of unauthenticated
   * envelopes.
   *
   * @since 00.84.00
   */
  public static final Duration DEFAULT_UNAUTHENTICATED_EVENT_WINDOW = Duration.ofMinutes(1);

  /**
   * Default number of rejections of envelopes signed under a trusted key that
   * is not bound to the claimed producer
   * ({@link JCustosEventVerificationResult.KeyNotAuthorizedForProducer}) that
   * are reported (event and log line) per
   * {@link #DEFAULT_KEY_NOT_AUTHORIZED_EVENT_WINDOW}. Separate from the budget
   * for keyless junk, so unsigned envelopes cannot use it up.
   *
   * @since 00.84.00
   */
  public static final int DEFAULT_KEY_NOT_AUTHORIZED_EVENT_LIMIT = 20;

  /**
   * Length of the throttling window for
   * {@link JCustosEventVerificationResult.KeyNotAuthorizedForProducer}
   * rejections.
   *
   * @since 00.84.00
   */
  public static final Duration DEFAULT_KEY_NOT_AUTHORIZED_EVENT_WINDOW = Duration.ofMinutes(1);

  /**
   * Default number of failures of authenticated envelopes that are reported
   * (event and log line) per {@link #DEFAULT_AUTHENTICATED_EVENT_WINDOW} and
   * scope — the kind of the result, the envelope's tenant and its producer
   * (SB55).
   *
   * @since 00.84.30
   */
  public static final int DEFAULT_AUTHENTICATED_EVENT_LIMIT = 20;

  /**
   * Default length of the throttling window for failures of authenticated
   * envelopes.
   *
   * @since 00.84.30
   */
  public static final Duration DEFAULT_AUTHENTICATED_EVENT_WINDOW = Duration.ofMinutes(1);

  /**
   * Largest number of scopes of authenticated failures that hold a budget of
   * their own; further scopes share one overflow budget.
   */
  static final int MAX_TRACKED_AUTHENTICATED_SCOPES = 1024;

  /** Largest number of reported envelopes remembered to fold their repeats. */
  static final int MAX_TRACKED_REPORTED_ENVELOPES = 4096;

  /** Longest envelope, producer or tenant id written to an operator log line. */
  static final int MAX_LOGGED_ID_LENGTH = 128;

  private final ConsumeFailurePolicy policy;
  private final DeadLetterRecorder deadLetterRecorder;
  // Same store, no events: dead-letters a rejection whose report was throttled.
  private final DeadLetterRecorder silentDeadLetterRecorder;
  private final EventBusObservabilityPublisher observability;
  private final Supplier<Instant> clock;
  private final ReportBudget unauthenticatedBudget;
  private final ReportBudget keyNotAuthorizedBudget;
  private final AuthenticatedBudgets authenticatedBudgets;
  private final Logger logger;

  /**
   * @param policy          reject-vs-dead-letter per failure kind
   * @param deadLetterStore the forensic store; may be {@code null} ONLY when
   *                        the policy never dead-letters
   * @param observability   the self-observability publisher (typically the
   *                        bus itself); {@code null} skips events
   * @param clock           the failure-event clock
   */
  public ConsumeFailureHandler(ConsumeFailurePolicy policy,
      JCustosEventDeadLetterStore deadLetterStore,
      EventBusObservabilityPublisher observability,
      Supplier<Instant> clock) {
    this(policy, deadLetterStore, observability, clock,
        DEFAULT_UNAUTHENTICATED_EVENT_LIMIT, DEFAULT_UNAUTHENTICATED_EVENT_WINDOW);
  }

  /**
   * @param policy          reject-vs-dead-letter per failure kind
   * @param deadLetterStore the forensic store; may be {@code null} ONLY when
   *                        the policy never dead-letters
   * @param observability   the self-observability publisher (typically the
   *                        bus itself); {@code null} skips events
   * @param clock           the failure-event clock
   * @param unauthenticatedEventLimit  how many failures of unauthenticated
   *                        envelopes are reported per window; {@code 0}
   *                        reports none of them. Does not apply to
   *                        {@code KeyNotAuthorizedForProducer} rejections,
   *                        which have their own budget
   *                        ({@link #DEFAULT_KEY_NOT_AUTHORIZED_EVENT_LIMIT}),
   *                        nor to failures of authenticated envelopes
   *                        ({@link #DEFAULT_AUTHENTICATED_EVENT_LIMIT})
   * @param unauthenticatedEventWindow the length of the throttling window;
   *                        positive
   * @since 00.84.00
   */
  public ConsumeFailureHandler(ConsumeFailurePolicy policy,
      JCustosEventDeadLetterStore deadLetterStore,
      EventBusObservabilityPublisher observability,
      Supplier<Instant> clock,
      int unauthenticatedEventLimit,
      Duration unauthenticatedEventWindow) {
    this(policy, deadLetterStore, observability, clock,
        unauthenticatedEventLimit, unauthenticatedEventWindow,
        DEFAULT_AUTHENTICATED_EVENT_LIMIT, DEFAULT_AUTHENTICATED_EVENT_WINDOW);
  }

  /**
   * @param policy          reject-vs-dead-letter per failure kind
   * @param deadLetterStore the forensic store; may be {@code null} ONLY when
   *                        the policy never dead-letters
   * @param observability   the self-observability publisher (typically the
   *                        bus itself); {@code null} skips events
   * @param clock           the failure-event clock
   * @param unauthenticatedEventLimit  how many failures of unauthenticated
   *                        envelopes are reported per window; {@code 0}
   *                        reports none of them. Does not apply to
   *                        {@code KeyNotAuthorizedForProducer} rejections,
   *                        which have their own budget
   *                        ({@link #DEFAULT_KEY_NOT_AUTHORIZED_EVENT_LIMIT})
   * @param unauthenticatedEventWindow the length of that throttling window;
   *                        positive
   * @param authenticatedEventLimit how many failures of authenticated
   *                        envelopes are reported per window and scope (kind
   *                        of result, tenant, producer); {@code 0} reports
   *                        none of them. A repeat of an envelope already
   *                        reported in the window is not reported again
   * @param authenticatedEventWindow the length of that throttling window;
   *                        positive
   * @since 00.84.30
   */
  public ConsumeFailureHandler(ConsumeFailurePolicy policy,
      JCustosEventDeadLetterStore deadLetterStore,
      EventBusObservabilityPublisher observability,
      Supplier<Instant> clock,
      int unauthenticatedEventLimit,
      Duration unauthenticatedEventWindow,
      int authenticatedEventLimit,
      Duration authenticatedEventWindow) {
    this(policy, deadLetterStore, observability, clock,
        unauthenticatedEventLimit, unauthenticatedEventWindow,
        authenticatedEventLimit, authenticatedEventWindow, null);
  }

  // Test seam: `logger` receives the operator lines; null logs through HasLogger.
  ConsumeFailureHandler(ConsumeFailurePolicy policy,
      JCustosEventDeadLetterStore deadLetterStore,
      EventBusObservabilityPublisher observability,
      Supplier<Instant> clock,
      int unauthenticatedEventLimit,
      Duration unauthenticatedEventWindow,
      int authenticatedEventLimit,
      Duration authenticatedEventWindow,
      Logger logger) {
    this.logger = logger == null ? HasLogger.super.logger() : logger;
    this.policy = Objects.requireNonNull(policy, "policy");
    this.clock = Objects.requireNonNull(clock, "clock");
    requireBudget("unauthenticatedEventLimit", unauthenticatedEventLimit,
        "unauthenticatedEventWindow", unauthenticatedEventWindow);
    requireBudget("authenticatedEventLimit", authenticatedEventLimit,
        "authenticatedEventWindow", authenticatedEventWindow);
    this.authenticatedBudgets = new AuthenticatedBudgets(authenticatedEventLimit,
        authenticatedEventWindow);
    this.unauthenticatedBudget = new ReportBudget(unauthenticatedEventLimit,
        unauthenticatedEventWindow, new AtomicLong(),
        "events/unauthenticated-rejections-throttled: more than {} envelopes without a valid"
            + " signature under a bound key were rejected within {} — further such rejections"
            + " are counted but neither logged nor published as events until the window ends."
            + " Somebody is sending junk to the ingest path; check who holds access to it.",
        "events/unauthenticated-rejections-throttled: {} further rejections of"
            + " unauthenticated envelopes were not reported in the window that started at {}.");
    this.keyNotAuthorizedBudget = new ReportBudget(DEFAULT_KEY_NOT_AUTHORIZED_EVENT_LIMIT,
        DEFAULT_KEY_NOT_AUTHORIZED_EVENT_WINDOW, new AtomicLong(),
        "events/key-not-authorized-rejections-throttled: more than {} envelopes signed under a"
            + " trusted key for a producer the key is not bound to were rejected within {} —"
            + " further such rejections are counted but neither logged nor published as events"
            + " until the window ends. A key holder is signing in other producers' names;"
            + " revoke the key or correct its binding.",
        "events/key-not-authorized-rejections-throttled: {} further rejections of envelopes"
            + " signed under a key not bound to their producer were not reported in the window"
            + " that started at {}.");
    this.observability = observability == null
        ? EventBusObservabilityPublisher.discard()
        : observability;
    if (deadLetterStore == null) {
      if (policy.deadLettersAnything()) {
        throw new IllegalArgumentException(CODE_MISCONFIGURED
            + ": the policy dead-letters at least one failure kind but no"
            + " dead-letter store is wired — add a store or use"
            + " ConsumeFailurePolicy.strict()");
      }
      this.deadLetterRecorder = null;
      this.silentDeadLetterRecorder = null;
    } else {
      this.deadLetterRecorder = new DeadLetterRecorder(deadLetterStore,
          this.observability, clock);
      this.silentDeadLetterRecorder = new DeadLetterRecorder(deadLetterStore,
          EventBusObservabilityPublisher.discard(), clock);
    }
  }

  /**
   * Handles one verification failure — event, optional dead letter,
   * operator log. Never throws.
   *
   * @param envelope the rejected envelope
   * @param failure  the non-{@code Valid} verification result
   * @return the action taken
   */
  public ConsumeFailureAction handle(SignedJCustosEventEnvelope envelope,
      JCustosEventVerificationResult failure) {
    Objects.requireNonNull(envelope, "envelope");
    Objects.requireNonNull(failure, "failure");
    boolean authenticated = failure.envelopeAuthenticated();
    // SB55: an authenticated envelope is only authenticated, not fresh — a copy of it can be
    // submitted again without a key, so its failures have a budget per scope as well.
    boolean reported = authenticated
        ? authenticatedBudgets.admit(failure, envelope)
        : budgetFor(failure).admit();
    if (reported) {
      try {
        SelfObservabilityEvents.fromVerification(failure, envelope, clock.get())
            .ifPresent(observability::publishObservability);
      } catch (RuntimeException eventFailure) {
        logger().warn("events/consume-observability-failed: {}",
            eventFailure.getClass().getSimpleName());
      }
      logFailure(envelope, failure);
    }
    ConsumeFailureAction action = policy.actionFor(failure);
    if (action == ConsumeFailureAction.REJECT_AND_DEAD_LETTER
        && deadLetterRecorder != null) {
      try {
        (reported ? deadLetterRecorder : silentDeadLetterRecorder)
            .record(envelope, rejectionReason(failure), authenticated);
      } catch (RuntimeException storeFailure) {
        // The handler must stay total toward the transport; the loss is
        // itself security-relevant, so it is logged loudly.
        logger().warn("events/dead-letter-failed: {} while dead-lettering envelope {}",
            storeFailure.getClass().getSimpleName(), loggable(envelope.envelopeId().value()));
      }
    }
    return action;
  }

  /**
   * @return how many failures of unauthenticated envelopes were not reported
   *     (no event, no log line) because the limit of their window was used
   *     up, over this handler's lifetime
   * @since 00.84.00
   */
  public long suppressedUnauthenticatedCount() {
    return unauthenticatedBudget.suppressedTotal();
  }

  /**
   * @return how many
   *     {@link JCustosEventVerificationResult.KeyNotAuthorizedForProducer}
   *     rejections were not reported (no event, no log line) because the
   *     limit of their window was used up, over this handler's lifetime
   * @since 00.84.00
   */
  public long suppressedKeyNotAuthorizedCount() {
    return keyNotAuthorizedBudget.suppressedTotal();
  }

  /**
   * @return how many failures of authenticated envelopes were not reported
   *     (no event, no log line) — because the limit of their scope's window was
   *     used up, or because the same envelope was already reported for the same
   *     kind of failure in that window — over this handler's lifetime
   * @since 00.84.30
   */
  public long suppressedAuthenticatedCount() {
    return authenticatedBudgets.suppressedTotal.get();
  }

  /**
   * The operator log of this handler.
   *
   * @return the logger the handler writes its {@code events/...} lines to
   */
  @Override
  public Logger logger() {
    return logger;
  }

  private static void requireBudget(String limitName, int limit, String windowName,
      Duration window) {
    if (limit < 0) {
      throw new IllegalArgumentException(limitName + " must be >= 0, was " + limit);
    }
    Objects.requireNonNull(window, windowName);
    if (window.isZero() || window.isNegative()) {
      throw new IllegalArgumentException(windowName + " must be positive");
    }
  }

  // Only a key holder can cause KeyNotAuthorizedForProducer — it gets its own
  // budget, so keyless junk cannot spend it (see the class Javadoc).
  private ReportBudget budgetFor(JCustosEventVerificationResult failure) {
    return failure instanceof JCustosEventVerificationResult.KeyNotAuthorizedForProducer
        ? keyNotAuthorizedBudget
        : unauthenticatedBudget;
  }

  // Fixed window on the handler's clock. admit() returns true while the
  // window has budget left; the first refusal of a window is announced, the
  // size of the suppressed remainder is logged when the next window opens.
  // The scope arguments, if any, precede the arguments of both messages.
  private final class ReportBudget {
    private final int limit;
    private final Duration window;
    private final String firstRefusalMessage;
    private final String summaryMessage;
    private final Object[] scope;
    private final AtomicLong suppressedTotal;
    // Guarded by `this`: the current throttling window.
    private Instant windowStart;
    private int reportedInWindow;
    private long suppressedInWindow;

    private ReportBudget(int limit, Duration window, AtomicLong suppressedTotal,
        String firstRefusalMessage, String summaryMessage, Object... scope) {
      this.limit = limit;
      this.window = window;
      this.suppressedTotal = suppressedTotal;
      this.firstRefusalMessage = firstRefusalMessage;
      this.summaryMessage = summaryMessage;
      this.scope = scope.clone();
    }

    long suppressedTotal() {
      return suppressedTotal.get();
    }

    synchronized boolean admit() {
      Instant now;
      try {
        now = clock.get();
      } catch (RuntimeException clockFailure) {
        return false;
      }
      return admit(now);
    }

    synchronized boolean admit(Instant now) {
      roll(now);
      if (reportedInWindow < limit) {
        reportedInWindow++;
        return true;
      }
      suppressedTotal.incrementAndGet();
      if (suppressedInWindow++ == 0) {
        logger().warn(firstRefusalMessage, arguments(limit, window));
      }
      return false;
    }

    // Counts a failure that is not reported for another reason than the limit
    // (a repeat of an envelope reported in this window); the window summary includes it.
    synchronized void suppress(Instant now) {
      roll(now);
      suppressedTotal.incrementAndGet();
      suppressedInWindow++;
    }

    // True when the current window has ended: dropping the budget now loses
    // nothing that a new window would not reset anyway. Logs the pending summary.
    synchronized boolean retire(Instant now) {
      if (!windowEnded(now)) {
        return false;
      }
      if (suppressedInWindow > 0) {
        logger().warn(summaryMessage, arguments(suppressedInWindow, windowStart));
        suppressedInWindow = 0;
      }
      return true;
    }

    private boolean windowEnded(Instant now) {
      return windowStart == null || now.isBefore(windowStart)
          || !now.isBefore(windowStart.plus(window));
    }

    private void roll(Instant now) {
      if (windowEnded(now)) {
        if (suppressedInWindow > 0) {
          logger().warn(summaryMessage, arguments(suppressedInWindow, windowStart));
        }
        windowStart = now;
        reportedInWindow = 0;
        suppressedInWindow = 0;
      }
    }

    private Object[] arguments(Object first, Object second) {
      Object[] arguments = Arrays.copyOf(scope, scope.length + 2);
      arguments[scope.length] = first;
      arguments[scope.length + 1] = second;
      return arguments;
    }
  }

  // The signed facts an authenticated failure is counted under.
  private record AuthenticatedScope(String kind, String tenant, String producer) {
  }

  // A reported envelope, remembered to fold its repeats within the window.
  private record ReportedEnvelope(AuthenticatedScope scope, String envelopeId) {
  }

  // SB55: per-scope budgets for failures of authenticated envelopes, bounded in
  // number. A new scope takes the place of scopes whose window has ended; while
  // none has, it is counted in the shared overflow budget — so cycling through
  // more scopes than the table holds never resets a budget early.
  private final class AuthenticatedBudgets {
    private final int limit;
    private final Duration window;
    private final AtomicLong suppressedTotal = new AtomicLong();
    private final ReportBudget overflow;
    // Guarded by `this`. Access order: the eldest entry was used least recently.
    private final Map<AuthenticatedScope, ReportBudget> scopes =
        new LinkedHashMap<>(16, 0.75f, true);
    // Guarded by `this`. When each envelope was last reported; the eldest goes first.
    private final Map<ReportedEnvelope, Instant> reported =
        new LinkedHashMap<>(16, 0.75f, true) {
          @Override
          protected boolean removeEldestEntry(Map.Entry<ReportedEnvelope, Instant> eldest) {
            return size() > MAX_TRACKED_REPORTED_ENVELOPES;
          }
        };

    private AuthenticatedBudgets(int limit, Duration window) {
      this.limit = limit;
      this.window = window;
      this.overflow = new ReportBudget(limit, window, suppressedTotal,
          "events/authenticated-rejections-throttled: more than {} rejections of authenticated"
              + " envelopes beyond the " + MAX_TRACKED_AUTHENTICATED_SCOPES + " tracked scopes"
              + " (kind, tenant, producer) were rejected within {} — further such rejections are"
              + " counted but neither logged nor published as events until the window ends."
              + " Captured envelopes of many producers are being submitted again; find who can"
              + " submit to the ingest path.",
          "events/authenticated-rejections-throttled: {} further rejections of authenticated"
              + " envelopes beyond the tracked scopes were not reported in the window that"
              + " started at {}.");
    }

    synchronized boolean admit(JCustosEventVerificationResult failure,
        SignedJCustosEventEnvelope envelope) {
      Instant now;
      try {
        now = clock.get();
      } catch (RuntimeException clockFailure) {
        return false;
      }
      // Tenant, producer and envelope id are signed here; long ones are kept as a digest.
      AuthenticatedScope scope = new AuthenticatedScope(failure.getClass().getSimpleName(),
          EnvelopeFieldLimits.boundOrHash(envelope.tenantId().value()),
          EnvelopeFieldLimits.boundOrHash(envelope.producerId().value()));
      ReportBudget budget = budgetOf(scope, now);
      ReportedEnvelope repeat = new ReportedEnvelope(scope,
          EnvelopeFieldLimits.boundOrHash(envelope.envelopeId().value()));
      Instant lastReported = reported.get(repeat);
      if (lastReported != null && !now.isBefore(lastReported)
          && now.isBefore(lastReported.plus(window))) {
        budget.suppress(now);
        return false;
      }
      if (!budget.admit(now)) {
        return false;
      }
      reported.put(repeat, now);
      return true;
    }

    private ReportBudget budgetOf(AuthenticatedScope scope, Instant now) {
      ReportBudget budget = scopes.get(scope);
      if (budget != null) {
        return budget;
      }
      Iterator<ReportBudget> leastRecentFirst = scopes.values().iterator();
      while (scopes.size() >= MAX_TRACKED_AUTHENTICATED_SCOPES && leastRecentFirst.hasNext()) {
        if (!leastRecentFirst.next().retire(now)) {
          return overflow;
        }
        leastRecentFirst.remove();
      }
      budget = new ReportBudget(limit, window, suppressedTotal,
          "events/authenticated-rejections-throttled: rejections of kind {} for envelopes of"
              + " producer {} (tenant {}) exceeded {} within {} — further such"
              + " rejections are counted but neither logged nor published as events until the"
              + " window ends. A copy of a signed envelope is being submitted again and again,"
              + " or the producer misbehaves; find who can submit envelopes of this producer.",
          "events/authenticated-rejections-throttled: of the rejections of kind {} for"
              + " envelopes of producer {} (tenant {}), {} further were not reported in the"
              + " window that started at {}.",
          scope.kind(), loggable(scope.producer()), loggable(scope.tenant()));
      scopes.put(scope, budget);
      return budget;
    }
  }

  // CWE-117 / CWE-770: every id in an operator log line is scrubbed and
  // clipped — an envelope id is only bounded by the transport's body limit.
  private static String loggable(String id) {
    String scrubbed = LogFieldScrubber.scrub(id);
    if (scrubbed.length() <= MAX_LOGGED_ID_LENGTH) {
      return scrubbed;
    }
    // never cut a surrogate pair in half
    int end = Character.isHighSurrogate(scrubbed.charAt(MAX_LOGGED_ID_LENGTH - 1))
        ? MAX_LOGGED_ID_LENGTH - 1
        : MAX_LOGGED_ID_LENGTH;
    return scrubbed.substring(0, end) + "...";
  }

  private void logFailure(SignedJCustosEventEnvelope envelope,
      JCustosEventVerificationResult failure) {
    String envelopeId = loggable(envelope.envelopeId().value());
    String producer = loggable(envelope.producerId().value());
    String tenant = loggable(envelope.tenantId().value());
    switch (failure) {
      case JCustosEventVerificationResult.Valid ignored ->
          throw new IllegalArgumentException("Valid is not a failure");
      case JCustosEventVerificationResult.InvalidSignature ignored ->
          logger().warn("events/signature-invalid: envelope {} from producer {} (tenant {})"
                  + " rejected. Check that the producer signs with the registered key"
                  + " material and that both sides run the same signature-base version.",
              envelopeId, producer, tenant);
      case JCustosEventVerificationResult.PayloadHashMismatch ignored ->
          logger().warn("events/signature-invalid: envelope {} rejected — the payload does"
                  + " not match its signed hash. The payload was altered after signing;"
                  + " investigate the transport path of producer {}.",
              envelopeId, producer);
      case JCustosEventVerificationResult.UnknownKey unknown ->
          logger().warn("events/unknown-key: envelope {} rejected — key id '{}' is not"
                  + " resolvable. Register the producer's public key with the"
                  + " verification key resolver, or update the producer after a rotation.",
              envelopeId, loggable(unknown.keyId().value()));
      case JCustosEventVerificationResult.KeyRevoked revoked ->
          logger().warn("events/key-revoked: envelope {} rejected — key '{}' is revoked."
                  + " Rotate the producer to the current signing key; envelopes under a"
                  + " revoked key are permanently rejected.",
              envelopeId, loggable(revoked.keyId().value()));
      case JCustosEventVerificationResult.KeyExpired expired ->
          logger().warn("events/key-expired: envelope {} rejected — key '{}' is expired."
                  + " Rotate the producer to the current signing key.",
              envelopeId, loggable(expired.keyId().value()));
      case JCustosEventVerificationResult.Expired expired ->
          logger().warn("events/envelope-expired: envelope {} rejected — it expired at {}."
                  + " Check producer/consumer clock drift and the acceptance window.",
              envelopeId, expired.expiresAt());
      case JCustosEventVerificationResult.AcceptanceWindowExceeded exceeded ->
          logger().warn("events/acceptance-window-exceeded: envelope {} from producer {}"
                  + " (tenant {}) rejected — issued at {} and valid until {}: its acceptance"
                  + " window, or the part still ahead of it, is longer than the {} this"
                  + " consumer accepts. Align the producer's time to live with the consumer's"
                  + " maximum and check producer/consumer clock drift; if the producer did"
                  + " not choose this window, its signing key may be in other hands.",
              envelopeId, producer, tenant, exceeded.issuedAt(), exceeded.expiresAt(),
              exceeded.maxAcceptanceWindow());
      case JCustosEventVerificationResult.ReplayDetected ignored ->
          logger().warn("events/replay-detected: envelope {} was already consumed —"
                  + " possible replay attack or duplicate delivery. Investigate producer"
                  + " {} and the transport path; the envelope was rejected.",
              envelopeId, producer);
      case JCustosEventVerificationResult.SequenceViolation violation ->
          logger().warn("events/sequence-violation: producer {} (tenant {}) sent sequence"
                  + " {} but {} was expected — possible loss, reordering or injection."
                  + " The envelope was rejected{}.",
              producer, tenant, violation.actual().value(), violation.expected().value(),
              policy.deadLettersAnything() ? " (see the dead-letter store)" : "");
      case JCustosEventVerificationResult.ProducerNotAllowed ignored ->
          logger().warn("events/producer-not-allowed: envelope {} rejected — producer {}"
                  + " is not allow-listed for this event type on tenant {}. Extend the"
                  + " producer policy deliberately if this producer is legitimate.",
              envelopeId, producer, tenant);
      case JCustosEventVerificationResult.KeyNotAuthorizedForProducer unbound ->
          logger().warn("events/key-not-authorized: envelope {} rejected — key '{}' is"
                  + " trusted but not bound to producer {}, which the envelope claims."
                  + " A key holder may be impersonating another producer; if the producer"
                  + " legitimately signs with this key, bind the key to it in the"
                  + " verification key resolver.",
              envelopeId, loggable(unbound.keyId().value()), producer);
      case JCustosEventVerificationResult.PayloadMetadataMismatch mismatch ->
          logger().warn("events/payload-metadata-mismatch: envelope {} from producer {}"
                  + " (tenant {}) rejected — its payload does not match the signed"
                  + " envelope in '{}'. The producer signed a payload that describes a"
                  + " different event than the envelope announces; investigate the"
                  + " producer.",
              envelopeId, producer, tenant, loggable(mismatch.field()));
    }
  }

  private static RejectionReason rejectionReason(JCustosEventVerificationResult failure) {
    return switch (failure) {
      case JCustosEventVerificationResult.Valid ignored ->
          throw new IllegalArgumentException("Valid is not a failure");
      case JCustosEventVerificationResult.InvalidSignature ignored ->
          RejectionReason.INVALID_SIGNATURE;
      case JCustosEventVerificationResult.PayloadHashMismatch ignored ->
          RejectionReason.INVALID_SIGNATURE;
      case JCustosEventVerificationResult.UnknownKey ignored ->
          RejectionReason.UNKNOWN_KEY;
      case JCustosEventVerificationResult.KeyRevoked ignored ->
          RejectionReason.KEY_REVOKED;
      // The reason enum has no KEY_EXPIRED — an expired key is unusable like
      // a revoked one; the log line keeps the precise cause.
      case JCustosEventVerificationResult.KeyExpired ignored ->
          RejectionReason.KEY_REVOKED;
      case JCustosEventVerificationResult.Expired ignored ->
          RejectionReason.EXPIRED;
      // The reason enum is not extended (see below): an acceptance window
      // longer than the consumer allows is a rejection on the time window,
      // like an expired one. The log line keeps the precise cause.
      case JCustosEventVerificationResult.AcceptanceWindowExceeded ignored ->
          RejectionReason.EXPIRED;
      case JCustosEventVerificationResult.ReplayDetected ignored ->
          RejectionReason.REPLAY_DETECTED;
      case JCustosEventVerificationResult.SequenceViolation ignored ->
          RejectionReason.SEQUENCE_VIOLATION;
      case JCustosEventVerificationResult.ProducerNotAllowed ignored ->
          RejectionReason.PRODUCER_NOT_ALLOWED;
      // The reason enum is part of persisted dead-letter records and is not
      // extended: a key that may not sign for the claimed producer is a
      // producer that is not allowed, a payload that contradicts its envelope
      // is a payload that does not deserialise into the announced event. The
      // log line keeps the precise cause.
      case JCustosEventVerificationResult.KeyNotAuthorizedForProducer ignored ->
          RejectionReason.PRODUCER_NOT_ALLOWED;
      case JCustosEventVerificationResult.PayloadMetadataMismatch ignored ->
          RejectionReason.DESERIALIZATION_ERROR;
    };
  }
}
