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
package eu.jsentinel.jcustos.ratelimiting;

import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;

/**
 * Default {@link RateLimitPolicy} backed by a {@link RateLimitStore}.
 * <p>
 * Sliding-window semantics: every {@link #tryAcquire tryAcquire}
 * counts the events recorded in the last {@code window}; if the
 * count is below the configured {@code limit} a fresh event is
 * recorded and {@link RateLimitDecision.Allowed} is returned;
 * otherwise the request is refused with
 * {@link RateLimitDecision.Throttled} and audited as
 * {@link RateLimitExceeded} - without an escalation at most once a second per
 * key, see below.
 *
 * <h2>Retry-after (since 00.84.00)</h2>
 * <p>{@link RateLimitDecision.Throttled#retryAfter()} is the time until the
 * oldest event in the window has left it: {@code oldest + window - now}, plus
 * {@link #MIN_RETRY_AFTER}, because the window includes its start - an event
 * exactly {@code window} old still counts. A request at {@code now + retryAfter}
 * finds a free slot, a request one nanosecond earlier does not. When more events
 * than the limit are in the window (a lowered limit, {@code recordEvent} calls)
 * it is a lower bound. Until 00.84.00 it was the whole window. A store that does
 * not report the oldest event ({@link RateLimitStore.Admission#oldestInWindow()}
 * empty) still yields the whole window.</p>
 *
 * <h2>Escalation (opt-in, since 00.84.00)</h2>
 * <p>With a {@link RateLimitEscalation} the policy also counts the key's
 * throttles - under the key {@link #THROTTLE_SCOPE_PREFIX}{@code + scope} in the
 * same store, admitted through {@link RateLimitStore#tryAdmit}, so that parallel
 * throttles cannot all stay below the threshold. The throttle that reaches it
 * blocks the key for the block duration ({@link RateLimitStore#block}) and is answered with
 * {@link RateLimitDecision.Blocked}, as is every request while the block lasts;
 * a blocked request records nothing. With an escalation each throttle publishes one
 * {@link RateLimitExceeded} whose {@link RateLimitExceeded#eventsInWindow()} is the
 * number of events in the window, the one that starts the block included: the
 * escalation bounds their number by its threshold. The store has
 * to keep blocks: a store whose {@link RateLimitStore#blockedUntil} refuses with
 * {@link UnsupportedOperationException} is refused at construction. Without an
 * escalation the policy never blocks and never reads a block.</p>
 *
 * <h2>Audit of refused requests (exit review RF11, CWE-779)</h2>
 * <p>The refusals the policy has no other bound for are audited at most once a
 * second per key: with an escalation the requests of a key that is already
 * blocked, without one every throttled request (since 00.84.20; until then each
 * throttle published an event of its own, so the audit sink grew with a flood of
 * requests). The first refusal publishes a {@link RateLimitExceeded} at once;
 * the refusals within the following second are counted, not published; the first
 * refusal one second or more after the last event publishes the next one. For these
 * events {@link RateLimitExceeded#eventsInWindow()} is the number of refusals the
 * event stands for: those of the key since its previous event of this kind, the one
 * that publishes it included - {@code 1} for the first refusal. Summed over these
 * events, those of {@link #UNTRACKED_KEYS_AUDIT_SCOPE} included, plus the refusals
 * still counted, it is the number of refused requests audited this way - blocked
 * requests with an escalation, throttled ones without. Until 00.84.20 the event of a
 * throttle without escalation carried the events in the window instead; for the
 * throttles of an escalating policy it still does. The other components keep their
 * meaning: the scope of the key, the policy's limit and window. A refusal that is
 * counted after the last event of its key is reported by the next refusal of that
 * key, by the first {@link #tryAcquire tryAcquire} - of any key, allowed or not - a
 * second or more after the previous such sweep (since 00.84.20), or by a purge;
 * {@link #purgeOldEvents()} publishes every count whose second is over, the sweep at
 * most {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} of them, those of the keys with
 * the oldest event first, and leaves the rest to the next sweep
 * (since 00.84.20, exit review RF12): the request that happens to sweep publishes these
 * events before its own decision returns, and with a persistent or chained audit store
 * each of them costs a write. A purge or publication that a request triggers rather than a
 * schedule is bounded the same way: it calls {@link #purgeOldEvents(int)} or
 * {@link #publishDueAudit(int)}. So the trailing count of a burst is reported by the next
 * request the policy sees once that second is over - with more than 256 such keys partly
 * by the following sweeps, at most one a second: for 10 000 keys up to some 40 seconds
 * later, unless a key's own refusal or an unbounded {@link #publishDueAudit()} on a thread
 * of its own comes first. A policy that sees no further request reports it only when
 * {@link #purgeOldEvents()} or {@link #publishDueAudit()} runs: schedule one of them, for
 * instance once a minute, where an idle policy must not hold back a count
 * (since 00.84.20, exit review RF10).</p>
 *
 * <p>Correlation id (exit review RF11 of 00.84.20): only the event a
 * refusal publishes for its own key carries the correlation id of the refused request
 * ({@link AuditCorrelation#current()}). Every other event - one a sweep, the purge,
 * {@link #publishDueAudit()} or {@link #flushAudit()} publishes, and one of the aggregate
 * scope - stands for refusals of other requests and carries no correlation id, even when a
 * request thread publishes it ({@link AuditCorrelation#withoutCorrelation}). Until then such
 * an event carried the id of whichever request happened to publish it.</p>
 *
 * <p>The counts live in memory only. Refusals still counted when the process ends are
 * lost unless {@link #flushAudit()} publishes them first, whether their second is over or
 * not: call it when the product shuts down.</p>
 *
 * <p>The counts of at most 10 000 keys are kept. A key that is refused for the first
 * time while all of them are taken evicts the key with the oldest event, if that event
 * is at least a second old; the evicted key's counted refusals then move to the
 * aggregate scope {@link #UNTRACKED_KEYS_AUDIT_SCOPE}. When every tracked key has
 * published within the last second, the new key's refusals are counted under that
 * scope, again at most one event a second. However many keys a flood brings, the
 * refusals of one policy audited this way cost at most 10 001 events a second and a bounded
 * amount of memory; the refusals counted under the aggregate scope keep their count
 * but lose their scope. No refusal is dropped while the policy lives: each one is counted
 * in exactly one event - published late, as described above, when no request or purge
 * follows, and lost at shutdown without {@link #flushAudit()}.</p>
 *
 * <p>The audit emit-side optionally derives a {@code subjectId}
 * from the {@link RateLimitKey#scope()} when the scope begins
 * with the {@code "subject:"} prefix — purely a convenience so
 * audit consumers can pivot on subject without parsing the
 * composite scope themselves. For other scopes the audit event's
 * {@code subjectId} is empty.
 *
 * <p>Thread-safe via the underlying store; the audit counts are kept under a lock of
 * their own ({@link RefusalAuditThrottle}).
 *
 * <p>For brute-force / password-guessing detection, use
 * {@link eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy
 * LoginAttemptPolicy} instead — same shape but with progressive
 * backoff and lockout semantics. This policy is for steady-state
 * traffic shaping.
 */
@ExperimentalJCustosApi
public final class InMemoryRateLimitPolicy implements RateLimitPolicy {

  private static final String SUBJECT_PREFIX = "subject:";

  /**
   * Added to {@code oldest + window - now} for the retry-after of a throttled
   * request, and its least value: one nanosecond, the smallest unit of
   * {@link Instant}. The window includes its start, so the oldest event leaves it
   * one unit after {@code oldest + window}.
   *
   * @since 00.84.00
   */
  public static final Duration MIN_RETRY_AFTER = Duration.ofNanos(1);

  /**
   * Scope prefix of the keys under which an escalating policy counts the
   * throttles of a key: {@value}. Reserved - with an escalation, {@link #tryAcquire}
   * refuses keys whose scope starts with it, so that no request can be counted as
   * another key's throttle.
   *
   * @since 00.84.00
   */
  public static final String THROTTLE_SCOPE_PREFIX = "#throttled:";

  /**
   * The {@link RateLimitExceeded#scope()} under which the policy counts the refusals whose
   * counts it cannot keep individually - of blocked keys with an escalation, of throttled
   * keys without one (since 00.84.20): {@value}. Its
   * {@link RateLimitExceeded#eventsInWindow()} is the number of such refusals since the
   * previous event of this scope; see the class description. It starts with
   * {@link #THROTTLE_SCOPE_PREFIX}, which an escalating policy refuses as the scope of a
   * request, so no request key shares it. A policy without an escalation does not reserve
   * the prefix; a request key with exactly this scope is then audited under the same scope.
   *
   * @since 00.84.00
   */
  public static final String UNTRACKED_KEYS_AUDIT_SCOPE = THROTTLE_SCOPE_PREFIX + "untracked-keys";

  /** Key of the events of {@link #UNTRACKED_KEYS_AUDIT_SCOPE}. */
  private static final RateLimitKey UNTRACKED_KEYS =
      new RateLimitKey(TenantId.DEFAULT, UNTRACKED_KEYS_AUDIT_SCOPE);

  /** Key the constructor asks for a block, to learn whether the store keeps blocks. */
  private static final RateLimitKey BLOCK_PROBE =
      new RateLimitKey(TenantId.DEFAULT, THROTTLE_SCOPE_PREFIX + "probe");

  private final RateLimitStore store;
  private final JCustosAuditService auditService;
  private final int limit;
  private final Duration window;
  private final Clock clock;
  /** {@code null} when the policy does not escalate. */
  private final RateLimitEscalation escalation;
  /**
   * Audit throttle of the refusals the policy has no other bound for: of blocked keys with an
   * escalation, of throttled keys without one.
   */
  private final RefusalAuditThrottle<RateLimitKey> refusalAudit = new RefusalAuditThrottle<>();
  /** Instant of the last sweep of {@link #refusalAudit} by a request; {@code null} before the first. */
  private final AtomicReference<Instant> lastAuditSweep = new AtomicReference<>();

  /**
   * @param store        non-null
   * @param auditService non-null
   * @param limit        max events per {@code window}; strictly positive
   * @param window       sliding-window duration; non-null, strictly positive
   */
  public InMemoryRateLimitPolicy(RateLimitStore store,
                                 JCustosAuditService auditService,
                                 int limit,
                                 Duration window) {
    this(store, auditService, limit, window, Clock.systemUTC());
  }

  /**
   * Full constructor.
   *
   * @param store        non-null
   * @param auditService non-null
   * @param limit        max events per {@code window}; strictly positive and at
   *                     most {@link RateLimitStore#maxEventsPerKey()} of the store
   * @param window       sliding-window duration; non-null, strictly positive
   * @param clock        time source; non-null
   * @throws IllegalArgumentException if {@code limit} exceeds the per-key bound of
   *                                  the store (since 00.84.00): the store would
   *                                  refuse every request beyond its bound, so the
   *                                  configured limit would never take effect
   */
  public InMemoryRateLimitPolicy(RateLimitStore store,
                                 JCustosAuditService auditService,
                                 int limit,
                                 Duration window,
                                 Clock clock) {
    this(store, auditService, limit, window, clock, Optional.empty());
  }

  /**
   * Full constructor of a policy that blocks a key which keeps hitting its limit
   * (since 00.84.00). There is deliberately no overload without the clock: next to
   * the constructor with a {@link Clock}, a call with a literal {@code null} would no
   * longer compile.
   *
   * @param store        non-null; must keep blocks ({@link RateLimitStore#block})
   * @param auditService non-null
   * @param limit        max events per {@code window}; strictly positive and at
   *                     most {@link RateLimitStore#maxEventsPerKey()} of the store
   * @param window       sliding-window duration; non-null, strictly positive
   * @param clock        time source; non-null
   * @param escalation   when to block and for how long; non-null
   * @throws IllegalArgumentException as {@link #InMemoryRateLimitPolicy(RateLimitStore,
   *                                  JCustosAuditService, int, Duration, Clock)}, and when
   *                                  the store keeps no blocks or the escalation's
   *                                  threshold exceeds the store's per-key bound
   * @since 00.84.00
   */
  public InMemoryRateLimitPolicy(RateLimitStore store,
                                 JCustosAuditService auditService,
                                 int limit,
                                 Duration window,
                                 Clock clock,
                                 RateLimitEscalation escalation) {
    this(store, auditService, limit, window, clock,
        Optional.of(requireNonNull(escalation, "escalation must not be null")));
  }

  private InMemoryRateLimitPolicy(RateLimitStore store,
                                  JCustosAuditService auditService,
                                  int limit,
                                  Duration window,
                                  Clock clock,
                                  Optional<RateLimitEscalation> escalation) {
    this.store = requireNonNull(store, "store must not be null");
    this.auditService = requireNonNull(auditService, "auditService must not be null");
    if (limit <= 0) {
      throw new IllegalArgumentException("limit must be strictly positive");
    }
    // XR08 (CWE-1284): InMemoryRateLimitStore keeps at most maxEventsPerKey events per
    // key and refuses beyond that, so a larger limit was capped without a word.
    int storeBound = store.maxEventsPerKey();
    if (limit > storeBound) {
      throw new IllegalArgumentException("limit " + limit + " exceeds the " + storeBound
          + " events the rate-limit store keeps per key, so it would never take effect; "
          + "lower the limit or construct the store with a larger maxEventsPerKey");
    }
    requireNonNull(window, "window must not be null");
    if (window.isZero() || window.isNegative()) {
      throw new IllegalArgumentException("window must be strictly positive");
    }
    this.limit = limit;
    this.window = window;
    this.clock = requireNonNull(clock, "clock must not be null");
    this.escalation = escalation.map(wanted -> requireStoreCanEscalate(store, wanted)).orElse(null);
  }

  /** Refuses an escalation the store could not carry out - fail closed, at construction. */
  private static RateLimitEscalation requireStoreCanEscalate(RateLimitStore store,
                                                             RateLimitEscalation escalation) {
    int storeBound = store.maxEventsPerKey();
    if (escalation.throttleThreshold() > storeBound) {
      throw new IllegalArgumentException("throttleThreshold " + escalation.throttleThreshold()
          + " exceeds the " + storeBound + " events the rate-limit store keeps per key, so the"
          + " escalation would never block; lower the threshold or use a larger store bound");
    }
    try {
      store.blockedUntil(BLOCK_PROBE);
    } catch (UnsupportedOperationException noBlocks) {
      throw new IllegalArgumentException("the rate-limit store " + store.getClass().getName()
          + " keeps no blocks (RateLimitStore.blockedUntil / block), so the escalation could"
          + " never block; use a store that implements them, or no escalation", noBlocks);
    }
    return escalation;
  }

  @Override
  public RateLimitDecision tryAcquire(RateLimitKey key) {
    requireNonNull(key, "key must not be null");
    Instant now = clock.instant();
    RateLimitDecision decision = decide(key, now);
    sweepAuditIfDue(now);
    return decision;
  }

  private RateLimitDecision decide(RateLimitKey key, Instant now) {
    if (escalation != null) {
      if (key.scope().startsWith(THROTTLE_SCOPE_PREFIX)) {
        throw new IllegalArgumentException("scopes that start with " + THROTTLE_SCOPE_PREFIX
            + " are reserved for the throttle counts of an escalating rate-limit policy");
      }
      Optional<Instant> blockedUntil = store.blockedUntil(key);
      if (blockedUntil.isPresent() && now.isBefore(blockedUntil.get())) {
        // blocked: nothing is recorded, neither an event nor a throttle
        int events = store.countSince(key, minusSaturating(now, window));
        // RF11 (CWE-779): at most one audit event per key and second, carrying the count
        publish(now, refusalAudit.refused(key, now), key);
        return new RateLimitDecision.Blocked(events, limit, window,
            Duration.between(now, blockedUntil.get()), escalation.throttleThreshold());
      }
    }
    // saturating like every other operation of this class: a window beyond the timeline
    // (about a billion years) counts every event instead of throwing on every request
    Instant cutoff = minusSaturating(now, window);
    // JS-SEC-078 (CWE-367): check and record as one step — the store decides
    // atomically whether this event still fits the window, so N concurrent
    // callers at limit-1 cannot all pass. Throttled calls record nothing: only
    // admitted events count toward the window.
    RateLimitStore.Admission admission = store.tryAdmit(key, now, cutoff, limit);
    if (admission.admitted()) {
      return new RateLimitDecision.Allowed(admission.eventsInWindow(), limit, window);
    }
    if (escalation == null) {
      // 3b182100 (RF11 follow-up, CWE-779): nothing bounds the throttles of a key without an
      // escalation, so they are audited like the refusals of a blocked key
      publish(now, refusalAudit.refused(key, now), key);
      return new RateLimitDecision.Throttled(admission.eventsInWindow(), limit, window,
          retryAfter(admission, now));
    }
    // with an escalation the throttles of a key are bounded by its threshold: one event each
    publishExceeded(now, key, admission.eventsInWindow());
    if (reachesThreshold(key, now)) {
      Instant until = store.block(key, plusSaturating(now, escalation.blockDuration()));
      // the throttles that caused this block do not count towards the next one
      store.reset(throttleKey(key));
      return new RateLimitDecision.Blocked(admission.eventsInWindow(), limit, window,
          positive(Duration.between(now, until)), escalation.throttleThreshold());
    }
    return new RateLimitDecision.Throttled(admission.eventsInWindow(), limit, window,
        retryAfter(admission, now));
  }

  /**
   * Counts this throttle against the key's escalation window, as one step in the store, so
   * that parallel throttles cannot all stay below the threshold. A throttle that finds the
   * count already at the threshold - a block lifted by {@code store.reset(key)} alone, or a
   * parallel throttle that is about to block - escalates as well; the block only grows.
   */
  private boolean reachesThreshold(RateLimitKey key, Instant now) {
    int threshold = escalation.throttleThreshold();
    RateLimitStore.Admission throttle = store.tryAdmit(throttleKey(key), now,
        minusSaturating(now, escalation.escalationWindow()), threshold);
    return throttle.eventsInWindow() >= threshold;
  }

  /** @return {@code oldest + window - now + MIN_RETRY_AFTER}; the window if the store is silent */
  private Duration retryAfter(RateLimitStore.Admission admission, Instant now) {
    if (admission.oldestInWindow().isEmpty()) {
      return window; // a store that does not report the oldest event: the shape before 00.84.00
    }
    Instant leaves = plusSaturating(admission.oldestInWindow().get(), window);
    Duration untilLeft = Duration.between(now, leaves);
    if (untilLeft.isNegative()) {
      return MIN_RETRY_AFTER; // never negative, whatever a foreign store reports
    }
    try {
      return untilLeft.plus(MIN_RETRY_AFTER);
    } catch (ArithmeticException beyondDuration) {
      return untilLeft;
    }
  }

  private static Duration positive(Duration duration) {
    return duration.isNegative() || duration.isZero() ? MIN_RETRY_AFTER : duration;
  }

  private static RateLimitKey throttleKey(RateLimitKey key) {
    return new RateLimitKey(key.tenant(), THROTTLE_SCOPE_PREFIX + key.scope());
  }

  private static Instant plusSaturating(Instant instant, Duration duration) {
    try {
      return instant.plus(duration);
    } catch (DateTimeException | ArithmeticException beyondTheTimeline) {
      return Instant.MAX;
    }
  }

  private static Instant minusSaturating(Instant instant, Duration duration) {
    try {
      return instant.minus(duration);
    } catch (DateTimeException | ArithmeticException beyondTheTimeline) {
      return Instant.MIN;
    }
  }

  /**
   * Resets the per-key state — typically after a successful
   * authentication that cancels the throttle. With an escalation it also
   * lifts the key's block and forgets its throttles (since 00.84.00).
   *
   * @param key non-null
   */
  public void reset(RateLimitKey key) {
    requireNonNull(key, "key must not be null");
    store.reset(key);
    if (escalation != null) {
      store.reset(throttleKey(key));
    }
  }

  /**
   * Convenience: purges every event older than {@code now - window}
   * across all keys - with an escalation, older than the longer of the window
   * and the escalation window, so that the throttles the escalation still counts
   * survive (since 00.84.00); blocks that ended before that go as well.
   * Idempotent; safe to schedule — unless the store is
   * shared with a policy that has a longer window: the purge covers all keys
   * of the store and would remove events that policy still counts
   * (JS-SEC-118). Purge with the longest window then, or give each policy
   * its own store.
   *
   * <p>It also publishes the counted refusals whose second is over - of blocked keys
   * with an escalation, of throttled keys without one (since 00.84.20) - one
   * {@link RateLimitExceeded} per key, and forgets the keys that have nothing counted
   * (exit review RF11). Those events carry no correlation id, whatever thread calls it
   * (exit review RF11 of 00.84.20).</p>
   *
   * <p>It publishes them all - up to 10 001 events, each a write with a persistent or chained
   * audit store - before it returns. Call it on a thread of its own, for instance from a
   * schedule; a purge that a request triggers on its own thread calls
   * {@link #purgeOldEvents(int)} instead (exit review RF12 of 00.84.20).</p>
   *
   * @return number of events removed
   */
  public int purgeOldEvents() {
    Instant now = clock.instant();
    publish(now, refusalAudit.flushDue(now), null);
    return purgeStore(now);
  }

  /**
   * Like {@link #purgeOldEvents()}, but publishes at most {@code maxAuditEvents} of the counted
   * refusals whose second is over, those of the keys with the oldest event first (exit review
   * RF12 of 00.84.20). For a purge that runs on the thread of a request, such as a clean-up the
   * request triggers, so that this request does not carry the audit work of every held-back key
   * before its own answer returns. The counts it does not reach stay held back, in their place,
   * for the next sweep, purge or refusal of their key; none is lost or doubled. The store is
   * purged in full either way.
   *
   * @param maxAuditEvents the most audit events to publish; zero publishes none and only purges
   *                       the store - {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} for a
   *                       purge on a request thread
   * @return number of events removed from the store
   * @throws IllegalArgumentException if {@code maxAuditEvents} is negative
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public int purgeOldEvents(int maxAuditEvents) {
    if (maxAuditEvents < 0) {
      throw new IllegalArgumentException("maxAuditEvents must be >= 0, was " + maxAuditEvents);
    }
    Instant now = clock.instant();
    if (maxAuditEvents > 0) {
      publish(now, refusalAudit.flushDue(now, maxAuditEvents), null);
    }
    return purgeStore(now);
  }

  /**
   * Removes the events older than the window - with an escalation, older than the longer of the
   * window and the escalation window.
   */
  private int purgeStore(Instant now) {
    Duration retention = window;
    if (escalation != null && escalation.escalationWindow().compareTo(window) > 0) {
      retention = escalation.escalationWindow();
    }
    return store.purgeOlderThan(minusSaturating(now, retention));
  }

  /**
   * Publishes the counted refusals whose second is over - of blocked keys with an escalation, of
   * throttled keys without one - one {@link RateLimitExceeded} per key, without purging the store
   * (exit review RF10). A product that cannot schedule {@link #purgeOldEvents()}, for instance
   * because its store is shared with a policy of a longer window (JS-SEC-118), schedules this
   * instead, so that the trailing count of a burst does not wait for the next request. The events
   * carry no correlation id, whatever thread calls it (exit review RF11 of 00.84.20). It
   * publishes them all before it returns: call it on a thread of its own; a request thread calls
   * {@link #publishDueAudit(int)} instead (exit review RF12 of 00.84.20).
   *
   * @return the number of events published
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public int publishDueAudit() {
    Instant now = clock.instant();
    return publish(now, refusalAudit.flushDue(now), null);
  }

  /**
   * Like {@link #publishDueAudit()}, but publishes at most {@code maxEvents} events, those of the
   * keys with the oldest event first (exit review RF12 of 00.84.20) - for a call on the thread of
   * a request. The counts it does not reach stay held back, in their place, for the next call,
   * sweep, purge or refusal of their key; none is lost or doubled. A caller that shares one
   * budget across several policies subtracts the return value from it.
   *
   * @param maxEvents the most events to publish; at least one -
   *                  {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} on a request thread
   * @return the number of events published, at most {@code maxEvents}
   * @throws IllegalArgumentException if {@code maxEvents} is less than one
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public int publishDueAudit(int maxEvents) {
    Instant now = clock.instant();
    return publish(now, refusalAudit.flushDue(now, maxEvents), null);
  }

  /**
   * Publishes every counted refusal - whether its second is over or not - one
   * {@link RateLimitExceeded} per key (exit review RF10). The counts live in memory only: call it
   * when the product shuts down, after the last request, or the refusals counted since the last
   * event of their key are lost with the process. Calling it while requests still arrive is
   * harmless but publishes more events than once a second per key. The events carry no
   * correlation id, whatever thread calls it (exit review RF11 of 00.84.20).
   *
   * @return the number of events published
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public int flushAudit() {
    Instant now = clock.instant();
    return publish(now, refusalAudit.flushAll(now), null);
  }

  /** @return configured per-window limit */
  public int limit() {
    return limit;
  }

  /** @return configured window duration */
  public Duration window() {
    return window;
  }

  /**
   * @return the configured escalation; empty when the policy never blocks
   * @since 00.84.00
   */
  public Optional<RateLimitEscalation> escalation() {
    return Optional.ofNullable(escalation);
  }

  /** @return the audit throttle of the refusals audited at most once a second per key - for tests */
  RefusalAuditThrottle<RateLimitKey> refusalAudit() {
    return refusalAudit;
  }

  /**
   * 3b182100: publishes the counted refusals whose second is over, of every key, at most once per
   * {@link RefusalAuditThrottle#INTERVAL} - or at once when {@code now} lies before the previous
   * sweep. One request sweeps; concurrent ones skip. Without it, the trailing count of a burst
   * waited for the key's next refusal or a scheduled {@link #purgeOldEvents()}. The events stand
   * for refusals of earlier requests, not for the one that sweeps: they carry no correlation id
   * (exit review RF11 of 00.84.20). RF12 of 00.84.20: at most
   * {@link RefusalAuditThrottle#MAX_EVENTS_PER_SWEEP} events, the oldest keys first - the request
   * that sweeps publishes them synchronously before its own decision returns, so it must not
   * carry the audit work of every held-back key. The rest waits for the next sweep, or for the
   * key's next refusal.
   */
  private void sweepAuditIfDue(Instant now) {
    Instant last = lastAuditSweep.get();
    boolean due = last == null
        || !now.isBefore(plusSaturating(last, RefusalAuditThrottle.INTERVAL))
        || now.isBefore(last);
    if (due && lastAuditSweep.compareAndSet(last, now)) {
      publish(now, refusalAudit.flushDue(now, RefusalAuditThrottle.MAX_EVENTS_PER_SWEEP), null);
    }
  }

  /**
   * Publishes what the audit throttle released - outside its lock. RF11 of 00.84.20: only the
   * event of {@code refusedKey} belongs to the calling request and carries its correlation id;
   * every other one - of another key, of the aggregate, or of a sweep or flush, which pass
   * {@code null} - carries none.
   *
   * @param refusedKey the key the calling request was refused for; {@code null} for a sweep or a
   *                   flush
   * @return the number of events published
   */
  private int publish(Instant at, List<RefusalAuditThrottle.Publication<RateLimitKey>> publications,
                      RateLimitKey refusedKey) {
    for (RefusalAuditThrottle.Publication<RateLimitKey> publication : publications) {
      switch (publication) {
        case RefusalAuditThrottle.Publication.OfKey<RateLimitKey> ofKey
            when ofKey.key().equals(refusedKey) ->
            publishExceeded(at, ofKey.key(), ofKey.refusals());
        case RefusalAuditThrottle.Publication.OfKey<RateLimitKey> ofKey ->
            publishWithoutCorrelation(at, ofKey.key(), ofKey.refusals());
        case RefusalAuditThrottle.Publication.Aggregate<RateLimitKey> aggregate ->
            publishWithoutCorrelation(at, UNTRACKED_KEYS, aggregate.refusals());
      }
    }
    return publications.size();
  }

  private void publishWithoutCorrelation(Instant at, RateLimitKey key, int observed) {
    AuditCorrelation.withoutCorrelation(() -> {
      publishExceeded(at, key, observed);
      return null;
    });
  }

  private void publishExceeded(Instant at, RateLimitKey key, int observed) {
    String scope = key.scope();
    String subjectId = scope.startsWith(SUBJECT_PREFIX)
        ? scope.substring(SUBJECT_PREFIX.length())
        : "";
    try {
      auditService.publish(new RateLimitExceeded(
          at, scope, subjectId, limit, window, observed));
    } catch (RuntimeException ignored) {
      // sinks must not block rate-limiting decisions
    }
  }
}
