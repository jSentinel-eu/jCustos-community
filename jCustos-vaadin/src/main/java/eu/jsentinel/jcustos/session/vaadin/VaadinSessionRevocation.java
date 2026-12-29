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
package eu.jsentinel.jcustos.session.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.StoreFailurePolicy;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;

/**
 * Ends Vaadin sessions that were revoked (JS-SEC-131, CWE-613).
 *
 * <p>Until 00.84.00 a revoke only changed the {@link SessionStore}: nothing on the request
 * path read the record, so the revoked user kept working until the idle timeout or the
 * absolute lifetime ended the session. This class closes that gap in two ways.
 *
 * <ul>
 *   <li><strong>On this node, at once.</strong> {@link SessionLifetimeListener} tracks the
 *       live {@link VaadinSession}s of the service. {@link #terminate(SessionId, String)}
 *       finds the session that currently carries the given HTTP session id - or whose id has
 *       the given {@link SessionRef reference} - and ends it through
 *       {@link VaadinSession#access}: the subject, the security-version snapshot and
 *       a bound token credential are cleared, {@code SessionInvalidated} is audited, the
 *       Vaadin session is closed and the HTTP session invalidated. A session that is busy
 *       with a request is ended as soon as that request releases the session lock.</li>
 *   <li><strong>On every other node, on the next request.</strong> When a store is
 *       registered through {@link #useSessionStore(SessionStore)}, the listener looks up the
 *       record of the current session on every client message, download, upload and
 *       navigation. A record with the status {@link SessionStatus#REVOKED}, or a record that
 *       was there on an earlier request and is gone now, ends the session in the same way and
 *       the request is answered with Vaadin's session-expired message.</li>
 * </ul>
 *
 * <p><strong>All sessions of a subject (SB26, since 00.84.30).</strong>
 * {@link #terminateAllOf(String, TenantId)} ends every live session on this node whose bound
 * subject resolves to a given subject id - in a given tenant, or in any - the local half of
 * {@code LogoutScope.AllSessionsOfSubject},
 * which {@code VaadinLogoutService} combines with {@link #revoke(SessionRecord)} of the
 * subject's records for the other nodes.
 *
 * <p><strong>A revocation is a record, not a deletion (JS-SEC-131, CWE-613).</strong>
 * {@link #revoke(SessionRecord)} marks the record {@link SessionStatus#REVOKED} and keeps it.
 * Until the exit review of 00.84.00 it deleted the record, and a missing record ends a session
 * only on a node that saw the record on an earlier request: a session revoked before its first
 * request on another node, or after that node restarted, lived on. The {@link SessionStore}
 * contract keeps terminal records until their retention ends, and the stores of this release
 * do not evict a revoked record to make room for a new session.
 *
 * <p><strong>Records under a reference (JS-SEC-117, CWE-522).</strong> The HTTP session id is
 * the session cookie; a store should not hold it. Record sessions under
 * {@code SessionId.of(SessionRef.of(id))}. The per-request check looks the current session up
 * under its reference first and under the live id second, so stores of either kind keep
 * working, and {@link #revoke(SessionRecord)} of a record keyed by the reference ends the live
 * session on this node at once. No decorating store is needed for that.
 *
 * <p>A record with the status {@link SessionStatus#EXPIRED} does <em>not</em> end the session.
 * That status is derived from the lifetime policy; the listener evaluates the same policy
 * against the live session immediately beforehand and is the authority for it. Since
 * 00.85.00 (SB71) a {@code SweepingSessionStore} marks a record {@code EXPIRED} only past
 * its absolute lifetime; built with {@code SweepingSessionStore.withRecordIdleExpiry(...)}
 * it also judges the record's own {@code lastActivityAt}, which no adapter advances, and
 * treating that status as a revocation would end every session one idle timeout after the
 * login.
 *
 * <p>Sessions the application never recorded are not affected: without a record under the
 * current session id or its reference there is nothing to revoke.
 *
 * <p><strong>A store that cannot be read (SC084, CWE-636, since 00.87.00).</strong> What a
 * {@link SessionStore#findById(SessionId)} that throws means is set by
 * {@link #onStoreFailure(StoreFailurePolicy)}. The default is
 * {@link StoreFailurePolicy#PROCEED}: an unreachable store must not log every user out, so the
 * check is skipped and the lifetime and drift checks still run - a revocation triggered on
 * another node is then not recognised until the store answers again (a revocation through
 * {@link #revoke(SessionRecord)} ends the live session on its own node regardless of the
 * store). With {@link StoreFailurePolicy#REFUSE} the checked request of a session with a
 * bound subject ends that session, as a revocation does, and {@code SessionInvalidated} is
 * audited with the reason {@value #REASON_STORE_UNAVAILABLE}. Either way the failure is
 * logged at most once per {@link SafeAuditPublisher#WARNING_INTERVAL}, with the number of
 * failures so far; until 00.87.00 it was one line per checked request.
 *
 * <p>The check only reads the
 * store. It never writes a record - not even the last-activity instant - because
 * {@link SessionStore} offers no atomic update, and a read-modify-write on the request path
 * could bring back a record an administrator removed in the same moment.
 *
 * <p>The audit events of this class carry the {@link SessionRef reference} of the session id,
 * never the id itself (JS-SEC-117).
 *
 * <p><strong>The subject id of a revocation (ER30 follow-up, decision F21, JS-SEC-097).</strong>
 * {@code SessionInvalidated} names the subject bound to the session through the value of the
 * registered {@link SubjectIdResolver}; without one - or when it fails or yields a blank
 * value - through the subject id of the session record that is revoked, so the audit trail
 * names the session under the id the session inventory shows; without a record through the
 * identity handle of {@link CurrentSubject#subjectIdOf(Object)}. It is never the subject's
 * {@code toString()}. Only a session without a bound subject and without a record id is
 * audited with an empty subject id: there is nobody to name. Until this follow-up a session
 * ended without a resolver and without a record was audited with an empty id.
 *
 * <p><strong>Sessions restored from a persisted or replicated HTTP session (SC097, CWE-613,
 * since 00.87.00).</strong> A container that persists its sessions across a restart, or
 * replicates them to another node, hands the {@code VaadinSession} back without a session-init
 * event, so the restored session is not among the live sessions of this node, and
 * {@link #terminate(SessionId, String)} and {@link #terminateAllOf(String, TenantId)} could not
 * reach it: without a session store the logged-out subject went on working in it. Both calls
 * now also note the revocation in a bounded list of this JVM, and the per-request check of
 * {@code SessionLifetimeListener} looks at every session it does not track yet: one whose
 * reference or whose subject (by the tenant rule of RF01) was revoked meanwhile is ended at
 * its first checked request - client message, push message, download, upload or navigation -
 * otherwise it is tracked from then on and every later revocation reaches it at once. A
 * resolver that fails while a logout is noted ends the session (fail closed). An entry is
 * kept for {@value #PENDING_RETENTION_HOURS} hours, longer than the default absolute lifetime
 * of 12 hours; at most {@value #PENDING_LIMIT} entries are kept, the oldest are dropped first,
 * with one warning. The list is not counted in the return value of
 * {@link #terminateAllOf(String, TenantId)}. It holds no login time: a session of the same
 * subject that was signed in after the logout on another node, and is restored here within the
 * retention, is ended once as well (fail closed); the user signs in again. Across nodes, and
 * for an immediate effect, {@code .sessions(s -> s.storeBacked(...))} remains the means.</p>
 *
 * <p>The holder is process-wide. {@code VaadinSecurity.bootstrap()} publishes the store
 * whenever store-backed sessions are configured ({@code .sessions(s -> s.storeBacked(...))});
 * applications that wire the pieces by hand call {@link #useSessionStore(SessionStore)}
 * themselves. Since 00.87.00 (ER43) a different store is refused while one is registered,
 * instead of silently replacing it.
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class VaadinSessionRevocation {

  /** Audit reason of a session that was ended because it was revoked. */
  public static final String REASON_REVOKED = "Revoked";

  /**
   * Audit reason of a session that {@link #terminateAllOf(String)} ended because its subject
   * was logged out of all sessions (SB26).
   *
   * @since 00.84.30
   */
  public static final String REASON_LOGOUT_ALL_SESSIONS = "LogoutAllSessions";

  /**
   * Audit reason of a session that was ended because the session store could not be read and
   * the {@linkplain #storeFailurePolicy() policy} is {@link StoreFailurePolicy#REFUSE} (SC084).
   * Not {@value #REASON_REVOKED}: whether the session was revoked is not known.
   *
   * @since 00.87.00
   */
  public static final String REASON_STORE_UNAVAILABLE = "StoreUnavailable";

  /**
   * Session attribute that remembers under which HTTP session id the record of this session
   * was last found in the store. A record missing under that very id was removed, which is
   * how the default revoke of the session-management route works.
   */
  static final String RECORD_SEEN_ATTRIBUTE = "eu.jsentinel.jcustos.session.recordSeenUnder";

  private static final AtomicReference<SessionStore> STORE = new AtomicReference<>();

  /** SC084: what a store that throws means; {@link StoreFailurePolicy#PROCEED} by default. */
  private static final AtomicReference<StoreFailurePolicy> STORE_FAILURE_POLICY =
      new AtomicReference<>(StoreFailurePolicy.PROCEED);

  /**
   * SC084 (CWE-779): a store outage must not write one line per checked request; the line
   * carries the number of failures so far instead.
   */
  static final RateLimitedWarning STORE_FAILURES =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /**
   * Publishes the {@code SessionInvalidated} of an ended session (SC088, since 00.87.00): a
   * failing audit sink is reported as {@code audit/sink-failure}, never propagated.
   */
  private static final SafeAuditPublisher AUDIT =
      new SafeAuditPublisher(VaadinSessionRevocation.class);

  /** Live sessions of this node; weak so a session the container dropped is not kept alive. */
  private static final Set<VaadinSession> LIVE =
      Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

  /** SC097: how long a revocation of a session this node did not track is kept, in hours. */
  static final long PENDING_RETENTION_HOURS = 24;
  /** SC097: the most revocations of untracked sessions kept; the oldest are dropped first. */
  static final int PENDING_LIMIT = 10_000;

  /** SC097: a logout of every session of a subject; {@code tenant == null} is every tenant. */
  private record PendingLogout(String subjectId, TenantId tenant) {
  }

  /** SC097: guards the two lists below; both keep insertion order, the oldest first. */
  private static final Object PENDING = new Object();
  private static final Map<PendingLogout, Instant> PENDING_SUBJECT_LOGOUTS = new LinkedHashMap<>();
  private static final Map<String, Instant> PENDING_SESSION_REVOKES = new LinkedHashMap<>();
  private static final AtomicBoolean PENDING_OVERFLOW_WARNED = new AtomicBoolean();
  private static final AtomicReference<Clock> PENDING_CLOCK =
      new AtomicReference<>(Clock.systemUTC());

  private VaadinSessionRevocation() {
    throw new AssertionError("no instances");
  }

  /**
   * Registers the store the per-request check consults. Passing {@code null} switches the
   * check off again.
   *
   * <p><strong>Process-global, conflict-protected (ER43, CWE-1108, since 00.87.00).</strong>
   * The holder is one per JVM. Registering the store that is already registered - or one
   * {@linkplain Object#equals(Object) equal} to it - is idempotent, and the registered
   * instance stays; registering a different store while one is registered throws instead of
   * silently replacing it - until 00.87.00 a second bootstrap in the same JVM swapped the
   * store, and the first application checked its sessions against the records of the second.
   * Run one bootstrap per JVM, or switch the check off with {@code useSessionStore(null)}
   * between intentional re-inits. Switching it off while a store is registered is logged as a
   * warning, so the check is never lost without a trace.
   *
   * @param store the store that holds the session records, or {@code null}
   * @throws IllegalStateException if a different store is already registered
   */
  public static void useSessionStore(SessionStore store) {
    if (store == null) {
      SessionStore previous = STORE.getAndSet(null);
      if (previous != null) {
        HasLogger.staticLogger().warn("Session revocation: the per-request check was switched off;"
            + " the SessionStore {} is no longer consulted", previous.getClass().getName());
      }
      return;
    }
    SessionStore existing = STORE.compareAndExchange(null, store);
    if (existing != null && !existing.equals(store)) {
      throw conflictingSessionStore();
    }
  }

  /**
   * Checks, without changing anything, that {@link #useSessionStore(SessionStore)} would
   * accept {@code store}: no store is registered yet, or {@code store} equals the registered one.
   * A bootstrap calls this before it changes any process-global state, so a conflicting
   * second bootstrap leaves the first one intact (ER43, CWE-1108).
   *
   * @param store the store that is about to be registered; non-null
   * @throws IllegalStateException if a different store is already registered
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void requireCompatibleSessionStore(SessionStore store) {
    requireNonNull(store, "store");
    SessionStore existing = STORE.get();
    if (existing != null && !existing.equals(store)) {
      throw conflictingSessionStore();
    }
  }

  private static IllegalStateException conflictingSessionStore() {
    return new IllegalStateException(
        "VaadinSessionRevocation already holds a different SessionStore. "
            + "This holder is process-global (one per JVM); use one bootstrap per JVM, "
            + "or call useSessionStore(null) between intentional re-inits.");
  }

  /** @return the store the per-request check consults, if one was registered */
  public static Optional<SessionStore> findSessionStore() {
    return Optional.ofNullable(STORE.get());
  }

  /**
   * Sets what a session store that throws means for the checked request (SC084, CWE-636,
   * CWE-613). {@link StoreFailurePolicy#PROCEED} (the default): the revocation check is
   * skipped and the session goes on. {@link StoreFailurePolicy#REFUSE}: the session is ended
   * as a revoked one is, and audited with {@value #REASON_STORE_UNAVAILABLE}. Deployments with
   * several nodes that rely on revocation choose {@code REFUSE}. The setting is process-wide,
   * as the store is.
   *
   * @param policy the policy; {@code null} restores {@link StoreFailurePolicy#PROCEED}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void onStoreFailure(StoreFailurePolicy policy) {
    STORE_FAILURE_POLICY.set(policy == null ? StoreFailurePolicy.PROCEED : policy);
  }

  /**
   * @return the policy in force when the session store throws
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static StoreFailurePolicy storeFailurePolicy() {
    return STORE_FAILURE_POLICY.get();
  }

  /**
   * Test helper of this package: forgets the registered store and every tracked session.
   * Package-private since the exit review of 00.84.00 (XR09-5) - as a public method it let
   * any code switch the check off for the whole process. Tests elsewhere call
   * {@link #useSessionStore(SessionStore) useSessionStore(null)}.
   */
  static void reset() {
    STORE.set(null);
    STORE_FAILURE_POLICY.set(StoreFailurePolicy.PROCEED);
    LIVE.clear();
    synchronized (PENDING) {
      PENDING_SUBJECT_LOGOUTS.clear();
      PENDING_SESSION_REVOKES.clear();
    }
    PENDING_OVERFLOW_WARNED.set(false);
    PENDING_CLOCK.set(Clock.systemUTC());
  }

  /** Test seam (SC097): the clock the retention of the pending revocations runs on. */
  static void usePendingClock(Clock clock) {
    PENDING_CLOCK.set(clock == null ? Clock.systemUTC() : clock);
  }

  /** Test seam (SC097): the number of pending revocations of untracked sessions. */
  static int pendingCount() {
    synchronized (PENDING) {
      pruneExpired(PENDING_CLOCK.get().instant());
      return PENDING_SUBJECT_LOGOUTS.size() + PENDING_SESSION_REVOKES.size();
    }
  }

  private static <K> void notePending(Map<K, Instant> pending, K key) {
    Instant now = PENDING_CLOCK.get().instant();
    synchronized (PENDING) {
      pruneExpired(now);
      pending.remove(key);
      pending.put(key, now);
      int size = PENDING_SUBJECT_LOGOUTS.size() + PENDING_SESSION_REVOKES.size();
      if (size <= PENDING_LIMIT) {
        return;
      }
      // the oldest entry of either list goes
      Map<?, Instant> older = oldest(PENDING_SUBJECT_LOGOUTS).isBefore(oldest(PENDING_SESSION_REVOKES))
          ? PENDING_SUBJECT_LOGOUTS : PENDING_SESSION_REVOKES;
      older.remove(older.keySet().iterator().next());
    }
    if (PENDING_OVERFLOW_WARNED.compareAndSet(false, true)) {
      HasLogger.staticLogger().warn("Session revocation: more than {} revocations of sessions this"
          + " node does not track are pending; the oldest are dropped. A session restored from a"
          + " persisted HTTP session after such a revocation is then not ended - configure"
          + " .sessions(s -> s.storeBacked(...)).", PENDING_LIMIT);
    }
  }

  private static Instant oldest(Map<?, Instant> pending) {
    return pending.isEmpty() ? Instant.MAX : pending.values().iterator().next();
  }

  /** Drops the entries past their retention; the caller holds {@link #PENDING}. */
  private static void pruneExpired(Instant now) {
    Instant cutoff = now.minus(Duration.ofHours(PENDING_RETENTION_HOURS));
    PENDING_SUBJECT_LOGOUTS.values().removeIf(at -> at.isBefore(cutoff));
    PENDING_SESSION_REVOKES.values().removeIf(at -> at.isBefore(cutoff));
  }

  /**
   * SC097 (CWE-613): called by {@code SessionLifetimeListener} on every checked request, under
   * the lock of {@code locked}, with the session bound to the thread. A session this node
   * tracks returns at once. A session it does not track - restored from a persisted or
   * replicated HTTP session, without a session-init event - is ended when a revocation of its
   * reference, or a logout of its subject, was noted meanwhile: the subject, the
   * security-version snapshot and a bound token credential are cleared and
   * {@code SessionInvalidated} is audited; the caller closes the session as for an expired
   * one. Otherwise the session stays tracked from now on. The session is tracked before the
   * pending lists are read, so a concurrent revocation either is noted before the read or
   * reaches the session through the live sessions; it cannot fall between the two. A resolver that fails while a logout
   * is noted ends the session (XR05, fail closed).
   *
   * @param locked the session, locked and bound to the thread; {@code null} is ignored
   * @return {@code true} when the session was ended and the caller has to close it
   */
  static boolean adoptIfUntracked(VaadinSession locked) {
    // a session without a service is no session of a running node (a bare instance): it can be
    // neither revoked through access() nor restored by a container, so it is not adopted
    if (locked == null || locked.getService() == null || LIVE.contains(locked)) {
      return false;
    }
    // track first, then read the pending lists: a terminate or terminateAllOf on another thread
    // either notes its entry before the read below, or snapshots LIVE after this call and
    // reaches the session through access() - it can no longer fall between the two and miss it
    track(locked);
    String sessionId = SessionTermination.sessionIdOf(locked);
    Optional<String> reason;
    try {
      reason = pendingEndingOf(sessionId);
    } catch (RuntimeException checkFailure) {
      // the class only - the message may carry what the failing component was asked about
      HasLogger.staticLogger().warn("Session revocation: a session restored from the HTTP session"
          + " could not be checked against the pending logouts ({}); the session is ended",
          checkFailure.getClass().getName());
      reason = Optional.of(REASON_LOGOUT_ALL_SESSIONS);
    }
    if (reason.isEmpty()) {
      return false;
    }
    // stays tracked until the caller's close fires the session-destroy listener; a concurrent
    // access() from terminateAllOf finds the session no longer OPEN and skips it
    String subjectId = auditSubjectId(null);
    SessionTermination.clearIdentity(locked);
    audit(subjectId, sessionId, reason.get());
    return true;
  }

  /** SC097: the reason a pending revocation ends the current, untracked session for. */
  private static Optional<String> pendingEndingOf(String sessionId) {
    List<PendingLogout> logouts;
    synchronized (PENDING) {
      pruneExpired(PENDING_CLOCK.get().instant());
      if (sessionId != null && !sessionId.isBlank()
          && PENDING_SESSION_REVOKES.containsKey(SessionRef.of(sessionId))) {
        return Optional.of(REASON_REVOKED);
      }
      if (PENDING_SUBJECT_LOGOUTS.isEmpty()) {
        return Optional.empty();
      }
      logouts = new ArrayList<>(PENDING_SUBJECT_LOGOUTS.keySet());
    }
    Optional<Object> subject = CurrentSubject.currentPropagatingFailures();
    if (subject.isEmpty()) {
      return Optional.empty();
    }
    // XR05: a failing or missing resolver is thrown to the caller, which ends the session
    SubjectIdResolver<Object> resolver = JCustosServiceResolver.findSubjectIdResolver()
        .orElseThrow(() -> new IllegalStateException("no SubjectIdResolver"));
    String bound = resolver.resolve(subject.get()).value();
    for (PendingLogout logout : logouts) {
      if (logout.subjectId().equals(bound)
          && (logout.tenant() == null || mayBelongTo(subject.get(), logout.tenant()))) {
        return Optional.of(REASON_LOGOUT_ALL_SESSIONS);
      }
    }
    return Optional.empty();
  }

  /**
   * Revokes the session a record describes: marks the record {@link SessionStatus#REVOKED} in
   * the registered store, so every other node refuses the session on its next request - also
   * on its first - and ends the live session on this node. The record that is kept is the one
   * the store holds under the id, or {@code record} when the store holds none; its
   * {@link SessionRecord#lastActivityAt() last activity} becomes the instant of the
   * revocation, which anchors the retention of the terminal record; a record that is revoked
   * already keeps the instant of its first revocation (SC110). The live session on this
   * node is ended even when the store fails; the store's exception is rethrown afterwards.
   *
   * <p>No tenant is checked here (SC019, CWE-639): the caller decides whose session may be
   * revoked. {@code SessionManagementView} does so before it hands a record over; an own
   * caller that acts for the administrator of one tenant must compare the stored record's
   * tenant itself.
   *
   * @param record the session to revoke; non-null
   * @return {@code true} when a live session on this node was found and its termination
   *     scheduled
   * @throws RuntimeException the exception of the store, after the live session was ended
   */
  public static boolean revoke(SessionRecord record) {
    requireNonNull(record, "record must not be null");
    RuntimeException storeFailure = null;
    try {
      findSessionStore().ifPresent(store -> markRevoked(store, record));
    } catch (RuntimeException failure) {
      storeFailure = failure;
    }
    boolean live = terminate(record.sessionId(), record.subjectId().value());
    if (storeFailure != null) {
      // JS-SEC-117 (CWE-532): the message of a store exception can name the key it was asked for
      HasLogger.staticLogger().warn("Session revocation: the SessionStore could not mark session {}"
          + " as revoked ({}); other nodes keep serving it until it ends", SessionRef.of(
          record.sessionId().value()), storeFailure.getClass().getName());
      throw storeFailure;
    }
    return live;
  }

  /**
   * JS-SEC-131 (CWE-613): the store side of a revocation - a REVOKED record, never a gap. A
   * record that is revoked already keeps the instant of its first revocation (SC110, since
   * 00.87.00): a repeated revocation does not renew its retention, as
   * {@code StoreBackedSubjectSessionRegistry} holds it.
   */
  private static void markRevoked(SessionStore store, SessionRecord record) {
    SessionRecord current = store.findById(record.sessionId()).orElse(record);
    // SL059: revokedAt anchors the retention of the terminal record at the revocation
    store.save(current.status() == SessionStatus.REVOKED
        ? current
        : current.revokedAt(Instant.now()));
  }

  /**
   * Ends the live session on this node that currently carries {@code sessionId}. The session
   * id is compared with the id the HTTP session has now, so a session whose id was rotated
   * after login is found under the rotated id. The comparison is made on the
   * {@link SessionRef reference}: {@code sessionId} may be the live id or its reference, as a
   * session inventory keyed by references holds it.
   *
   * <p>The audit names the subject by the rule of the class comment: the registered
   * {@link SubjectIdResolver}'s value, else {@code recordSubjectId}, else the identity handle
   * of the bound subject (decision F21).
   *
   * @param sessionId       the HTTP session id or its reference; non-null
   * @param recordSubjectId the subject id of the session record, as the session inventory
   *                        shows it; audited when no resolver yields an id. May be
   *                        {@code null} or blank when there is no record: the identity
   *                        handle of the bound subject is audited then
   * <p>SC097 (since 00.87.00): a session this node does not track - restored from a persisted
   * or replicated HTTP session after a restart or failover - is not found, but ended at its
   * next checked request on this node; see the class comment.
   *
   * @return {@code true} when a live session was found and its termination scheduled; a
   *     restored session that is ended later is not counted
   */
  public static boolean terminate(SessionId sessionId, String recordSubjectId) {
    requireNonNull(sessionId, "sessionId must not be null");
    String wanted = SessionRef.of(sessionId.value());
    // SC097: a session restored later from the HTTP session is ended at its first request
    notePending(PENDING_SESSION_REVOKES, wanted);
    boolean found = false;
    for (VaadinSession session : liveSessions()) {
      String liveId = SessionTermination.sessionIdOf(session);
      // JS-SEC-117 / JS-SEC-131: SessionRef.of is idempotent, so a live id and a reference
      // name the same session.
      if (liveId != null && !liveId.isBlank() && wanted.equals(SessionRef.of(liveId))) {
        found = true;
        // JS-SEC-131 (CWE-613): access() runs the command under the lock of the TARGET
        // session - at once when the session is idle, otherwise when its request ends.
        session.access(() -> terminateLocked(session, sessionId.value(), recordSubjectId));
      }
    }
    return found;
  }

  /**
   * Ends every live session on this node whose bound subject is {@code subjectId}, in any
   * tenant - the local half of {@code LogoutScope.AllSessionsOfSubject} (SB26, CWE-613). Same
   * as {@link #terminateAllOf(String, TenantId) terminateAllOf(subjectId, null)}.
   *
   * @param subjectId the subject id as the registered {@link SubjectIdResolver} yields it;
   *                  non-null and not blank
   * @return the number of sessions on this node that were ended at once or whose check is
   *     still waiting behind a busy request; see {@link #terminateAllOf(String, TenantId)}
   * @throws IllegalStateException when no {@link SubjectIdResolver} can be resolved
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static int terminateAllOf(String subjectId) {
    return terminateAllOf(subjectId, null);
  }

  /**
   * Ends every live session on this node whose bound subject is {@code subjectId} in
   * {@code tenant} - the local half of {@code LogoutScope.AllSessionsOfSubject} (SB26,
   * CWE-613).
   *
   * <p>Which subject a session belongs to is decided under the lock of that session, not
   * before: a check is scheduled for every live session through {@link VaadinSession#access}
   * and runs at once when the session is idle, otherwise when its current request releases
   * the lock. A session whose bound subject resolves through the registered
   * {@link SubjectIdResolver} to {@code subjectId} - and, when {@code tenant} is given, whose
   * {@link SubjectIdResolver#tenantFor(Object) tenant} is {@code tenant} - is ended like a
   * revoked one: the subject, the security-version snapshot and a bound token credential are
   * cleared, {@code SessionInvalidated} is audited with {@link #REASON_LOGOUT_ALL_SESSIONS}
   * and the reference of the session id, the Vaadin session is closed and the HTTP session
   * invalidated. Sessions of other subjects, of the same subject id in another tenant, and
   * sessions without a subject are left alone.
   *
   * <p><strong>Tenant (RF01, since 00.84.30).</strong> Subject ids may be unique only within a
   * tenant: {@code alice} of tenant {@code acme} and {@code alice} of tenant {@code beta} are
   * different people. With a {@code tenant} only the sessions of that tenant end. When the
   * resolver fails to name the tenant of a bound subject, or names none, the session is ended
   * all the same - a logout that cannot tell must err on the side of ending the session.
   * {@code null} compares no tenant, as before.
   *
   * <p>The session bound to the calling thread is included. When the caller holds its lock -
   * a click handler, a navigation listener - it is checked and ended right away, so nothing
   * later in the same request runs with the subject; the request still renders its response,
   * and Vaadin destroys the session when that request ends.
   *
   * <p>Other nodes are not reached. For them mark the session records
   * {@link SessionStatus#REVOKED}, for instance through {@link #revoke(SessionRecord)}.
   *
   * <p>SC097 (since 00.87.00): a session this node restored from a persisted or replicated
   * HTTP session after a restart or failover is not ended at once, but at its next checked
   * request on this node; it is not counted in the return value. See the class comment.
   *
   * @param subjectId the subject id as the registered {@link SubjectIdResolver} yields it;
   *                  non-null and not blank
   * @param tenant    the tenant of the subject, or {@code null} to end the subject's sessions
   *                  in every tenant
   * @return the number of sessions on this node that were ended at once, plus the number
   *     whose check is still waiting behind a busy request and may end them. {@code 0} means
   *     that no session of the subject was found on this node. Until RF01 the method returned
   *     the number of sessions <em>checked</em>, the caller's own and other subjects'
   *     included, which hid a logout that ended nothing (CWE-778)
   * @throws IllegalStateException when no {@link SubjectIdResolver} can be resolved: without
   *     one the subject of a session cannot be told, and a logout that cannot happen must not
   *     look like one that did
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static int terminateAllOf(String subjectId, TenantId tenant) {
    requireNonNull(subjectId, "subjectId must not be null");
    if (subjectId.isBlank()) {
      throw new IllegalArgumentException("subjectId must not be blank");
    }
    if (!subjectIdResolverAvailable()) {
      throw new IllegalStateException("No SubjectIdResolver is registered; the sessions of a"
          + " subject cannot be identified. Register one, or revoke the session records instead.");
    }
    // SC097: a session restored later from the HTTP session is ended at its first request
    notePending(PENDING_SUBJECT_LOGOUTS, new PendingLogout(subjectId, tenant));
    int endedOrPending = 0;
    VaadinSession current = VaadinSession.getCurrent();
    if (current != null && current.hasLock() && endOwnSessionIfOf(current, subjectId, tenant)) {
      endedOrPending++;
    }
    for (VaadinSession session : liveSessions()) {
      if (session == current && current.hasLock()) {
        continue;
      }
      // SB26: access() runs the check under the lock of the TARGET session - the subject bound
      // to it is read there, not on the caller's thread.
      AtomicBoolean ended = new AtomicBoolean();
      Future<Void> check = session.access(
          () -> ended.set(terminateLockedIfOf(session, subjectId, tenant)));
      // RF01 (CWE-778): count what was ended, and what may still be - not what was looked at.
      // A completed check has published its outcome through the future.
      if (!check.isDone() || ended.get()) {
        endedOrPending++;
      }
    }
    return endedOrPending;
  }

  /**
   * SB26: whether a {@link SubjectIdResolver} can be resolved; an ambiguous registration that
   * fails the lookup counts as none.
   *
   * @return {@code true} when a resolver is registered
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public static boolean subjectIdResolverAvailable() {
    try {
      return JCustosServiceResolver.findSubjectIdResolver().isPresent();
    } catch (RuntimeException ambiguous) {
      return false;
    }
  }

  /**
   * SB26: the caller's own session, with its lock held by this thread.
   *
   * @return {@code true} when the session was ended
   */
  private static boolean endOwnSessionIfOf(VaadinSession session, String subjectId, TenantId tenant) {
    if (session.getState() != VaadinSessionState.OPEN || !boundSubjectIs(subjectId, tenant)) {
      return false;
    }
    String sessionId = SessionTermination.sessionIdOf(session);
    SessionTermination.clearIdentity(session);
    audit(subjectId, sessionId, REASON_LOGOUT_ALL_SESSIONS);
    SessionTermination.closeAndInvalidate(session);
    return true;
  }

  /**
   * SB26: another session, run under its lock through {@link VaadinSession#access}.
   *
   * @return {@code true} when the session was ended
   */
  private static boolean terminateLockedIfOf(VaadinSession session, String subjectId, TenantId tenant) {
    if (session.getState() != VaadinSessionState.OPEN) {
      return false;
    }
    // The command may run on the thread of the caller's request. Bind only the target
    // session, so nothing below reads the caller's request or UI.
    CurrentInstance.clearAll();
    VaadinSession.setCurrent(session);
    if (!boundSubjectIs(subjectId, tenant)) {
      return false;
    }
    String sessionId = SessionTermination.sessionIdOf(session);
    SessionTermination.clearIdentity(session);
    audit(subjectId, sessionId, REASON_LOGOUT_ALL_SESSIONS);
    SessionTermination.closeInvalidateAndDestroy(session);
    return true;
  }

  /**
   * SB26: the subject bound to the current session resolves to {@code subjectId} - and, RF01,
   * belongs to {@code tenant} when one is given.
   */
  private static boolean boundSubjectIs(String subjectId, TenantId tenant) {
    Optional<Object> subject = CurrentSubject.current();
    return subject.isPresent()
        && CurrentSubject.resolvedSubjectIdOf(subject.get()).map(subjectId::equals).orElse(false)
        && (tenant == null || mayBelongTo(subject.get(), tenant));
  }

  /**
   * RF01: whether the registered {@link SubjectIdResolver} places {@code subject} in
   * {@code tenant}. A resolver that fails or names no tenant cannot rule it out, so the answer
   * is {@code true}: the session is ended rather than left running.
   */
  private static boolean mayBelongTo(Object subject, TenantId tenant) {
    try {
      Optional<SubjectIdResolver<Object>> resolver = JCustosServiceResolver.findSubjectIdResolver();
      if (resolver.isEmpty()) {
        return true;
      }
      TenantId bound = resolver.get().tenantFor(subject);
      return bound == null || tenant.equals(bound);
    } catch (RuntimeException unknownTenant) {
      // the class only - the message of a failing resolver may carry what it was asked about
      HasLogger.staticLogger().warn("Logout of all sessions: the SubjectIdResolver could not name"
          + " the tenant of a session's subject ({}); the session is ended",
          unknownTenant.getClass().getName());
      return true;
    }
  }

  /**
   * Ends the session bound to the current thread from inside one of its own requests - for a
   * login that must not stand, such as an OAuth2 callback whose session id could not be
   * rotated (JS-SEC-146, CWE-384). The subject, the security-version snapshot and a bound
   * token credential are cleared, {@code SessionInvalidated} is audited with {@code reason},
   * the Vaadin session is closed and the HTTP session invalidated. The surrounding request
   * still renders its response; Vaadin destroys the session when that request ends. The
   * caller holds the session lock, as every navigation listener and RPC handler does.
   *
   * <p>No session record is consulted, so the audit names the subject through the registered
   * {@link SubjectIdResolver} or, without one, through its identity handle (decision F21);
   * until then it carried an empty subject id without a resolver.
   *
   * @param reason the audit reason; non-null
   * @return {@code false} when no session is bound to the thread
   */
  public static boolean endCurrentSession(String reason) {
    requireNonNull(reason, "reason must not be null");
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return false;
    }
    String subjectId = auditSubjectId(null);
    String sessionId = SessionTermination.sessionIdOf(session);
    SessionTermination.clearIdentity(session);
    audit(subjectId, sessionId, reason);
    SessionTermination.closeAndInvalidate(session);
    return true;
  }

  /** Called by {@link SessionLifetimeListener} for every session the service starts. */
  static void track(VaadinSession session) {
    if (session != null) {
      LIVE.add(session);
    }
  }

  /** Called by {@link SessionLifetimeListener} for every session the service destroys. */
  static void untrack(VaadinSession session) {
    if (session != null) {
      LIVE.remove(session);
    }
  }

  private static List<VaadinSession> liveSessions() {
    synchronized (LIVE) {
      return new ArrayList<>(LIVE);
    }
  }

  private static void terminateLocked(VaadinSession session, String sessionId, String recordSubjectId) {
    if (session.getState() != VaadinSessionState.OPEN) {
      return;
    }
    // The command may run on the thread of the administrator's request. Bind only the
    // target session, so nothing below reads the administrator's request or UI.
    CurrentInstance.clearAll();
    VaadinSession.setCurrent(session);
    String subjectId = auditSubjectId(recordSubjectId);
    SessionTermination.clearIdentity(session);
    auditRevoked(subjectId, sessionId);
    SessionTermination.closeInvalidateAndDestroy(session);
  }

  /**
   * JS-SEC-131 (CWE-613): the store side of the revocation, evaluated for the session bound
   * to the current thread with its lock held.
   *
   * @return the revocation when the record of the session says it was revoked - or when the
   *     record this session was seen with has gone, or when the store failed and the policy is
   *     {@link StoreFailurePolicy#REFUSE} (SC084); empty otherwise
   */
  static Optional<Revoked> revocationOf(VaadinSession session) {
    SessionStore store = STORE.get();
    if (store == null) {
      return Optional.empty();
    }
    String sessionId = SessionTermination.sessionIdOf(session);
    if (sessionId == null || sessionId.isBlank()) {
      return Optional.empty();
    }
    Optional<SessionRecord> record;
    try {
      // JS-SEC-117 / JS-SEC-131: a store keyed by the reference first, one keyed by the live
      // id second - both kinds are in use.
      record = store.findById(SessionId.of(SessionRef.of(sessionId)));
      if (record.isEmpty()) {
        record = store.findById(SessionId.of(sessionId));
      }
    } catch (RuntimeException storeFailure) {
      return storeFailed(storeFailure.getClass().getName());
    }
    if (record.isPresent()) {
      session.setAttribute(RECORD_SEEN_ATTRIBUTE, sessionId);
      return record.get().status() == SessionStatus.REVOKED
          ? Optional.of(new Revoked(record.get().subjectId().value()))
          : Optional.empty();
    }
    return sessionId.equals(session.getAttribute(RECORD_SEEN_ATTRIBUTE))
        ? Optional.of(new Revoked(null))
        : Optional.empty();
  }

  /**
   * SC084 (CWE-636, CWE-613): the store failed for the current session. With
   * {@link StoreFailurePolicy#PROCEED} an unreachable store must not log every user out, and
   * the lifetime and drift checks still run; with {@link StoreFailurePolicy#REFUSE} the
   * session ends. Logged at most once per interval, with the number of failures so far.
   *
   * @param failureType the class name of what the store threw - JS-SEC-117 (CWE-532): never
   *                    its message, which can name the id the store was asked for
   */
  private static Optional<Revoked> storeFailed(String failureType) {
    StoreFailurePolicy policy = STORE_FAILURE_POLICY.get();
    STORE_FAILURES.occurred(count -> HasLogger.staticLogger().warn(policy == StoreFailurePolicy.REFUSE
            ? "Session revocation check failed, the SessionStore threw {}; the session is ended "
              + "(StoreFailurePolicy.REFUSE) - {} failure(s) so far"
            : "Session revocation check skipped, the SessionStore threw {}; the session goes on "
              + "(StoreFailurePolicy.PROCEED) - {} failure(s) so far",
        failureType, count));
    return policy == StoreFailurePolicy.REFUSE
        ? Optional.of(new Revoked(null, REASON_STORE_UNAVAILABLE))
        : Optional.empty();
  }

  /**
   * A revocation found by {@link #revocationOf(VaadinSession)}.
   *
   * @param recordSubjectId the subject id of the revoked session record; {@code null} when the
   *                        record has gone since the session was seen with it, or when the
   *                        store could not be read
   * @param reason          the reason the {@code SessionInvalidated} is audited with:
   *                        {@value #REASON_REVOKED}, or {@value #REASON_STORE_UNAVAILABLE}
   */
  record Revoked(String recordSubjectId, String reason) {

    /** A revocation the store reports, audited with {@value #REASON_REVOKED}. */
    Revoked(String recordSubjectId) {
      this(recordSubjectId, REASON_REVOKED);
    }
  }

  static void auditRevoked(String subjectId, String sessionId) {
    audit(subjectId, sessionId, REASON_REVOKED);
  }

  /**
   * Audits {@code SessionInvalidated} with {@code reason} for a session the per-request check
   * ends - a revoked one ({@value #REASON_REVOKED}) or one whose store could not be read
   * ({@value #REASON_STORE_UNAVAILABLE}, SC084).
   *
   * @param subjectId the subject id to audit; {@code null} is audited as empty
   * @param sessionId the raw session id; only its reference is audited
   * @param reason    the audit reason; non-null
   */
  static void auditInvalidated(String subjectId, String sessionId, String reason) {
    audit(subjectId, sessionId, requireNonNull(reason, "reason"));
  }

  /**
   * SL212 (CWE-636, CWE-613): audits {@code SessionInvalidated} with {@code reason} for the
   * session bound to the current thread, before its identity is cleared - for a session that
   * the drift check ends because it has a subject but no security-version snapshot. The caller
   * holds the session lock and ends the session.
   *
   * @param session the session; the one bound to the current thread
   * @param reason  the audit reason; non-null
   */
  static void auditInvalidated(VaadinSession session, String reason) {
    audit(auditSubjectId(null), SessionTermination.sessionIdOf(session), reason);
  }

  private static void audit(String subjectId, String sessionId, String reason) {
    // JS-SEC-117 (CWE-532, CWE-522): the event carries the reference, never the cookie.
    // SC088 (CWE-778, CWE-390): never keep a session alive because the audit sink failed, but
    // report the lost event; the event and the sink are built and resolved inside the guard
    AUDIT.publish(null, () -> new SessionInvalidated(Instant.now(),
        subjectId == null ? "" : subjectId, SessionRef.ofNullable(sessionId), reason));
  }

  /** Test seam (SC088): the publisher of the revocation's {@code SessionInvalidated}. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }

  /**
   * ER30 follow-up, decision F21 (JS-SEC-097, CWE-1041, CWE-778): the subject id a revocation
   * audits for the subject bound to the current session - the registered
   * {@link SubjectIdResolver}'s value, else {@code recordSubjectId}, else the identity handle
   * of {@link CurrentSubject#subjectIdOf(Object)}. The subject is read through
   * {@link CurrentSubject#current()}, which reads a failing lookup as "no subject".
   *
   * @param recordSubjectId the subject id of the session record that is revoked; {@code null}
   *                        or blank when no record is bound
   * @return the subject id; empty only when no subject is bound and no record id is given
   */
  static String auditSubjectId(String recordSubjectId) {
    boolean recordNamesSubject = recordSubjectId != null && !recordSubjectId.isBlank();
    Optional<Object> subject = CurrentSubject.current();
    if (subject.isEmpty()) {
      return recordNamesSubject ? recordSubjectId : "";
    }
    if (!recordNamesSubject) {
      // the resolver, else the identity handle - CurrentSubject's own rule
      return CurrentSubject.subjectIdOf(subject.get());
    }
    return CurrentSubject.resolvedSubjectIdOf(subject.get()).orElse(recordSubjectId);
  }
}
