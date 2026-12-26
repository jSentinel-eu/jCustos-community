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
package eu.jsentinel.jcustos.rest;

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditFieldLimits;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Bundles the audit events of the refusals a client can cause at its own pace on the REST path
 * (SL206, CWE-779, CWE-770): at most one event per key and {@link RefusalAuditThrottle#INTERVAL},
 * carrying the number of refusals it stands for.
 *
 * <p><strong>Why.</strong> A request without credentials needs no authentication. Before 00.87.00
 * {@link RestAuthenticationFilter}, {@link RestOriginGuard} and {@link RestAuthorizationFilter}
 * published one {@link AccessDenied} for every anonymous request they refused, and the filters one
 * {@link SessionInvalidated} or {@link SessionExpired} for every request of a revoked or expired
 * session. A client thereby set the audit volume: 256 anonymous requests pushed an earlier event
 * out of the documented {@code ringBuffer(256)}, and an event store or the enterprise audit chain
 * grew with the request rate. The login gate, the rate limits, the API keys and the reset links
 * have been bundled the same way since RF11 and SL011; the REST filters had not.</p>
 *
 * <p><strong>What is bundled</strong> (decision SL206-D2):</p>
 * <ul>
 *   <li>{@link AccessDenied} without a subject - {@code Unauthenticated:no-subject} of
 *       {@link RestAuthenticationFilter}, {@value RestOriginGuard#REASON_ORIGIN_MISMATCH} of
 *       {@link RestOriginGuard} and an {@code Unauthenticated} decision of
 *       {@link RestAuthorizationFilter} for a request without a subject - per reason and resolved
 *       client address ({@link RestClientAddress#resolve(RestRequest)}). The route of the request
 *       is not part of the key, so a client that changes the path with every request gains
 *       nothing. Only the event published at once for a refusal carries its route; an event for
 *       refusals that were held back carries none, since they may have named different paths.</li>
 *   <li>{@link SessionInvalidated} of a revoked session per session reference and reason.</li>
 *   <li>{@link SessionExpired} per subject and reason - the REST filters know no session reference
 *       for it.</li>
 * </ul>
 * Events of a resolved subject - {@code Forbidden}, {@code StepUpRequired} and
 * {@code AccessGranted} - stay one per request, so that their attribution to an account is not
 * lost.
 *
 * <p><strong>How.</strong> Per key the first refusal is published at once, with a count of one.
 * Refusals within the following interval are counted; the next event of the key carries them in
 * {@code refusalCount()} of the record ({@link AccessDenied#refusalCount()},
 * {@link SessionInvalidated#refusalCount()}, {@link SessionExpired#refusalCount()}; decision
 * SL206-D1). <strong>Sum {@code refusalCount()} instead of counting events.</strong> Per event type
 * and reason the counts of at most {@value #MAX_TRACKED_KEYS} keys are kept; beyond that the
 * refusals are counted in one aggregate event without route, subject and session reference.
 * At most {@value #MAX_TRACKED_REASONS} reasons per event type are kept apart; the refusals of
 * further reasons share one throttle, whose aggregate event carries the reason
 * {@value #REASON_OTHER}. The key includes the audit service the filter publishes to, so a filter
 * with an audit service of its own keeps its counts apart; an aggregate goes to the audit service
 * of the refusal that releases it.</p>
 *
 * <p><strong>When the held-back counts are published.</strong> By the next refusal of the same
 * key; by the first refusal a second or more after the previous sweep - at most
 * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events, on the thread of that request; by
 * {@link #publishDue()}; and by {@link #flushAll()}. The counts live in memory: call
 * {@link #flushAll()} when the product shuts down, or the counts of the last second are lost. The
 * event of the request's own key carries the request's correlation id; the events of a sweep and
 * the aggregate carry none (as in SL011).</p>
 *
 * <p>The counts are process-wide, as the filters' other holders are. A failing audit service never
 * changes a decision; the failure is logged as {@code rest/audit-failed}, rate-limited.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class RestRefusalAudit {

  /** Keys whose counts are kept individually, per event type and reason: 1 024. */
  public static final int MAX_TRACKED_KEYS = 1_024;

  /** Reasons per event type that are counted in throttles of their own: 64. */
  public static final int MAX_TRACKED_REASONS = 64;

  /**
   * Reason of the aggregate event of the refusals beyond {@link #MAX_TRACKED_REASONS} reasons of
   * one event type.
   */
  public static final String REASON_OTHER = "Bundled:other-reasons";

  private static final AtomicReference<RestRefusalAudit> CURRENT =
      new AtomicReference<>(new RestRefusalAudit(Clock.systemUTC(), MAX_TRACKED_KEYS));

  /** The three event types that are bundled. */
  enum Kind {
    ACCESS_DENIED,
    SESSION_INVALIDATED,
    SESSION_EXPIRED
  }

  /**
   * What a refusal is counted under. {@code bucket} is the client address, the session reference
   * or the subject, depending on the kind; {@code subjectId} and {@code sessionRef} are what the
   * event of the key carries.
   */
  private record Key(String reason, String bucket, String subjectId, String sessionRef,
                     JCustosAuditService sink) {
  }

  /** A throttle: per kind and reason, or per kind for every further reason ({@code reason == null}). */
  private record ThrottleId(Kind kind, String reason) {
  }

  private final Clock clock;
  private final int maxTrackedKeys;
  private final Map<ThrottleId, RefusalAuditThrottle<Key>> throttles = new ConcurrentHashMap<>();
  private final AtomicReference<Instant> lastSweep = new AtomicReference<>();

  RestRefusalAudit(Clock clock, int maxTrackedKeys) {
    this.clock = Objects.requireNonNull(clock, "clock");
    if (maxTrackedKeys < 1) {
      throw new IllegalArgumentException("maxTrackedKeys must be >= 1, was " + maxTrackedKeys);
    }
    this.maxTrackedKeys = maxTrackedKeys;
  }

  /** @return the instance the filters count with */
  static RestRefusalAudit current() {
    return CURRENT.get();
  }

  /**
   * Replaces the instance the filters count with - for tests with a fixed clock or a smaller bound.
   *
   * @param audit the new instance; non-null
   * @return the instance it replaced; its counts are not published
   */
  static RestRefusalAudit use(RestRefusalAudit audit) {
    return CURRENT.getAndSet(Objects.requireNonNull(audit, "audit"));
  }

  /**
   * Publishes the held-back refusals whose interval is over. The filters do this themselves at most
   * once per {@link RefusalAuditThrottle#INTERVAL} and for at most
   * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events; a product that may see no further
   * refusal - a quiet system after a burst - schedules this, for instance once a minute, on a
   * thread of its own.
   *
   * @return the number of events published
   */
  public static int publishDue() {
    return current().flush(false, Integer.MAX_VALUE);
  }

  /**
   * Publishes every counted refusal, whether its interval is over or not. The counts live in
   * memory only: call this when the product shuts down, after the last request, or the refusals
   * counted since the last event of their key are lost with the process.
   *
   * @return the number of events published
   */
  public static int flushAll() {
    return current().flush(true, Integer.MAX_VALUE);
  }

  // ── producers ──────────────────────────────────────────────────

  /**
   * Counts an anonymous refusal and publishes what is due.
   *
   * @param sink    the audit service of the filter, or {@code null} for the resolver's
   * @param request the refused request; may be {@code null}
   * @param route   the route the event of this refusal carries, already scrubbed
   * @param reason  the reason of the {@link AccessDenied}; non-null
   */
  void accessDenied(JCustosAuditService sink, RestRequest request, String route, String reason) {
    String address = request == null ? "" : RestClientAddress.resolve(request).orElse("");
    refused(Kind.ACCESS_DENIED, reason, AuditFieldLimits.bound(address), null, null, sink, route);
  }

  /**
   * Counts a refused request of a revoked session and publishes what is due.
   *
   * @param sink       the audit service of the filter, or {@code null} for the resolver's
   * @param subjectId  the subject of the session's record, or empty; non-null
   * @param sessionRef the reference of the session; non-null
   * @param reason     the reason of the {@link SessionInvalidated}; non-null
   */
  void sessionInvalidated(JCustosAuditService sink, String subjectId, String sessionRef,
                          String reason) {
    refused(Kind.SESSION_INVALIDATED, reason, sessionRef, subjectId, sessionRef, sink, null);
  }

  /**
   * Counts a refused request of an expired session and publishes what is due.
   *
   * @param sink      the audit service of the filter, or {@code null} for the resolver's
   * @param subjectId the subject of the session, or empty; non-null
   * @param reason    the reason of the {@link SessionExpired}; non-null
   */
  void sessionExpired(JCustosAuditService sink, String subjectId, String reason) {
    refused(Kind.SESSION_EXPIRED, reason, subjectId, subjectId, null, sink, null);
  }

  private void refused(Kind kind, String reason, String bucket, String subjectId,
                       String sessionRef, JCustosAuditService sink, String route) {
    Objects.requireNonNull(reason, "reason");
    JCustosAuditService target = sink != null ? sink : JCustosServiceResolver.securityAuditService();
    Instant now = clock.instant();
    Key key = new Key(reason, bucket == null ? "" : bucket, subjectId, sessionRef, target);
    ThrottleId id = throttleId(kind, reason);
    List<AuditEvent> own = new ArrayList<>(1);
    List<AuditEvent> others = new ArrayList<>(1);
    for (RefusalAuditThrottle.Publication<Key> publication
        : throttle(id).refused(key, now)) {
      switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<Key> ofKey -> own.add(
            event(kind, now, ofKey.key(), null, ofKey.refusals() == 1 ? route : null,
                ofKey.refusals()));
        case RefusalAuditThrottle.Publication.Aggregate<Key> aggregate -> others.add(
            event(kind, now, null, aggregateReason(id), null, aggregate.refusals()));
      }
    }
    // published after the throttle's lock is released; the own event keeps the request's
    // correlation id, the aggregate stands for other requests and carries none
    own.forEach(event -> publish(target, event));
    others.forEach(event -> publishUncorrelated(target, event));
    sweepIfDue(now);
  }

  // ── flushing ───────────────────────────────────────────────────

  /**
   * Publishes the held-back refusals at most once per interval - or at once when {@code now} lies
   * before the previous sweep - and at most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP}
   * events. One call sweeps; concurrent ones skip.
   */
  private void sweepIfDue(Instant now) {
    Instant last = lastSweep.get();
    boolean due = last == null
        || Duration.between(last, now).compareTo(RefusalAuditThrottle.INTERVAL) >= 0
        || now.isBefore(last);
    if (!due || !lastSweep.compareAndSet(last, now)) {
      return;
    }
    flush(false, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP);
  }

  /**
   * Publishes what the throttles release - only what is due unless {@code all}; stops once
   * {@code maxEvents} events are published unless {@code all}. Every event stands for refusals of
   * other requests and carries no correlation id; the aggregates go to the resolver's audit
   * service.
   */
  int flush(boolean all, int maxEvents) {
    Instant now = clock.instant();
    int published = 0;
    for (Map.Entry<ThrottleId, RefusalAuditThrottle<Key>> entry : throttles.entrySet()) {
      if (!all && published >= maxEvents) {
        break;
      }
      ThrottleId id = entry.getKey();
      List<RefusalAuditThrottle.Publication<Key>> publications = all
          ? entry.getValue().flushAll(now)
          : entry.getValue().flushDue(now, maxEvents - published);
      for (RefusalAuditThrottle.Publication<Key> publication : publications) {
        switch (publication) {
          case RefusalAuditThrottle.Publication.OfKey<Key> ofKey -> publishUncorrelated(
              ofKey.key().sink(), event(id.kind(), now, ofKey.key(), null, null, ofKey.refusals()));
          case RefusalAuditThrottle.Publication.Aggregate<Key> aggregate -> publishUncorrelated(
              JCustosServiceResolver.securityAuditService(),
              event(id.kind(), now, null, aggregateReason(id), null, aggregate.refusals()));
        }
      }
      published += publications.size();
    }
    return published;
  }

  /** @return the keys tracked individually, over every throttle */
  int trackedKeyCount() {
    int tracked = 0;
    for (RefusalAuditThrottle<Key> throttle : throttles.values()) {
      tracked += throttle.trackedKeyCount();
    }
    return tracked;
  }

  /** @return refusals counted and not yet published, over every throttle */
  long pendingRefusals() {
    long pending = 0;
    for (RefusalAuditThrottle<Key> throttle : throttles.values()) {
      pending += throttle.pendingRefusals();
    }
    return pending;
  }

  // ── helpers ────────────────────────────────────────────────────

  private ThrottleId throttleId(Kind kind, String reason) {
    ThrottleId own = new ThrottleId(kind, reason);
    if (throttles.containsKey(own)) {
      return own;
    }
    long reasonsOfKind = throttles.keySet().stream()
        .filter(id -> id.kind() == kind && id.reason() != null)
        .count();
    return reasonsOfKind < MAX_TRACKED_REASONS ? own : new ThrottleId(kind, null);
  }

  private RefusalAuditThrottle<Key> throttle(ThrottleId id) {
    return throttles.computeIfAbsent(id,
        ignored -> new RefusalAuditThrottle<>(RefusalAuditThrottle.INTERVAL, maxTrackedKeys));
  }

  private static String aggregateReason(ThrottleId id) {
    return id.reason() == null ? REASON_OTHER : id.reason();
  }

  /**
   * The event of a key, or of the aggregate when {@code key} is {@code null}: no route, subject or
   * session reference, the reason of the throttle.
   */
  private static AuditEvent event(Kind kind, Instant now, Key key, String aggregateReason,
                                  String route, int refusals) {
    String reason = key == null ? aggregateReason : key.reason();
    String subjectId = key == null || key.subjectId() == null ? "" : key.subjectId();
    String sessionRef = key == null ? null : key.sessionRef();
    return switch (kind) {
      case ACCESS_DENIED -> new AccessDenied(now, null, route, reason, refusals);
      case SESSION_INVALIDATED -> new SessionInvalidated(now, subjectId, sessionRef, reason, refusals);
      case SESSION_EXPIRED -> new SessionExpired(now, subjectId, sessionRef, reason, refusals);
    };
  }

  private static void publish(JCustosAuditService sink, AuditEvent event) {
    try {
      sink.publish(event);
    } catch (RuntimeException auditFailure) {
      // never change a decision because the audit sink failed - but say so
      RestSessionRevocation.auditFailed(event.getClass(), auditFailure);
    }
  }

  private static void publishUncorrelated(JCustosAuditService sink, AuditEvent event) {
    AuditCorrelation.withoutCorrelation(() -> {
      publish(sink, event);
      return null;
    });
  }
}
