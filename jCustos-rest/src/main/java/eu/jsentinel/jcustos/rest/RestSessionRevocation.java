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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.StoreFailurePolicy;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;

/**
 * Refuses REST requests of sessions that were revoked (JS-SEC-131, CWE-613).
 *
 * <p>Until 00.84.00 nothing on the REST request path read the {@link SessionStore}: a
 * session whose record an administrator had set to {@link SessionStatus#REVOKED}, or
 * removed, kept being served until its token expired. With a store registered through
 * {@link #useSessionStore(SessionStore)}, {@link RestAuthenticationFilter},
 * {@link RestAuthorizationFilter} and {@link RestJCustosVersionFilter} look up the record
 * of the request's session before the handler runs; request paths that use none of the
 * three call {@link #allow(RestSubjectResolver, RestRequest, RestResponse)} themselves.
 *
 * <p><strong>Opt-in, in two steps.</strong> The check needs the store and the key of the
 * request's record: {@link RestSubjectResolver#resolveSessionId(RestRequest)}. Without a
 * registered store the resolver is not even asked; with a store but without a session id
 * the request passes. An application that does neither sees no change.
 *
 * <p><strong>What counts as revoked.</strong>
 * <ul>
 *   <li>A record with the status {@link SessionStatus#REVOKED}.</li>
 *   <li>A record that was found on an earlier request and is gone now - a revocation by
 *       {@link SessionStore#delete(SessionId)}, which is how the session-management route
 *       revokes. "Earlier" is remembered per node, for the
 *       {@value #SEEN_CAPACITY} sessions seen most recently (see below).</li>
 *   <li>With {@link #requireRecord(boolean) requireRecord(true)}: any session id without
 *       a record.</li>
 * </ul>
 * A record with the status {@link SessionStatus#EXPIRED} is <em>not</em> a revocation.
 * That status is derived from the lifetime policy, and both filters evaluate the policy
 * against {@link RestSubjectResolver#resolveSessionMetadata(RestRequest)} themselves.
 * Since 00.85.00 (SB71) a {@code SweepingSessionStore} marks a record {@code EXPIRED} only
 * past its absolute lifetime; built with
 * {@code SweepingSessionStore.withRecordIdleExpiry(...)} it also judges the record's own
 * {@code lastActivityAt}, which no adapter advances, and treating that status as a
 * revocation would end every session one idle timeout after the login. A session the application never
 * recorded is not affected either, unless a record is required.
 *
 * <p><strong>The record as a lifetime fallback.</strong> SB60 (CWE-613): when the resolver
 * reports no {@code SessionMetadata} - a lambda resolver, or a class that keeps the default -
 * {@link RestAuthenticationFilter} and {@link RestAuthorizationFilter} evaluate the
 * registered {@code SessionPolicy} against the record this check found, since 00.84.30:
 * its {@code createdAt}, and the instant of the request as the last activity. Only the
 * absolute lifetime can end a session that way; the idle timeout needs an activity instant
 * that no adapter writes into the record. Until 00.84.30 such a session was served for as
 * long as its token was accepted, although the session management showed it as expired.
 *
 * <p><strong>What a refusal looks like.</strong> The request is answered as any other
 * unauthenticated request - through the decision mapper a bootstrap published to
 * {@link RestDecisionContext}, so {@code 401}, the {@code WWW-Authenticate} challenge and
 * the configured error-body strategy apply - and a {@link SessionInvalidated} event with
 * the reason {@value #REASON_REVOKED} is published, the event the Vaadin adapter publishes
 * for a revoked session. The event carries the {@link SessionRef} of the session id, never
 * the id. Since 00.87.00 (SL206, CWE-779) the events are bundled per session reference by
 * {@link RestRefusalAudit}: the first refused request is published at once, the requests of
 * the following second are counted and published in {@code refusalCount()} of the next event.
 * The handler does not run, whatever the mapper returns.
 *
 * <p><strong>The session's assurance (RF02).</strong> A refused session's proofs are removed
 * from the assurance store of the {@link RestAuthenticationAssurance} registered with
 * {@link RestAuthenticationAssurance#install()}
 * ({@link RestAuthenticationAssurance#forgetSessionOf(RestRequest)}), so a revoked session does
 * not occupy the bounded store until its age bound removes it. Without a registered lookup
 * nothing changes.
 *
 * <p><strong>Failure and side effects.</strong> What a store that throws means is set by
 * {@link #onStoreFailure(StoreFailurePolicy)} (SC084, CWE-636, since 00.87.00). The failure
 * is logged in every case - at most once per {@link #FAILURE_LOG_INTERVAL}, the rest
 * counted. In the default mode the policy is {@link StoreFailurePolicy#PROCEED}: a store
 * that throws must not log every user out, and the request proceeds to the lifetime and
 * authorisation checks (JS-SEC-131). Proceeding loses more than the revocation: for a
 * resolver that reports no {@code SessionMetadata}, the record is also what the absolute
 * lifetime is judged against (SB60, below), so without it only the token's own expiry and
 * the security-version check remain. With {@link #requireRecord(boolean) requireRecord(true)}
 * the policy is {@link StoreFailurePolicy#REFUSE} unless one was set explicitly (decision
 * SC084-D1): the strict mode promises that a session id without a known record is refused,
 * and a store that cannot be read gives no record. A refused request is answered through the
 * decision mapper with the reason {@value #DECISION_REASON_STORE_UNAVAILABLE} and audited as
 * {@link SessionInvalidated} with the reason {@value #REASON_STORE_UNAVAILABLE}, bundled per
 * session reference like a revocation (decision SC084-D2); the session's assurance is kept,
 * because the session is not known to have ended.
 *
 * <p>The check only reads. It never writes a record - not even the
 * last-activity instant - because {@link SessionStore} offers no atomic update, and a
 * read-modify-write on the request path could bring back a record an administrator
 * removed in the same moment.
 *
 * <p><strong>Limits of the memory.</strong> REST has no server-side session to hang the
 * "record was seen" mark on, so it is kept in this class: per JVM, and bounded to
 * {@value #SEEN_CAPACITY} sessions, the least recently seen one making room. A removed
 * record is therefore not recognised as a revocation on a node the session never reached,
 * nor for a session that fell out of the memory. Deployments with several nodes, or with
 * more concurrent sessions than the bound, revoke by status ({@code REVOKED} is kept until
 * the retention sweep; behind a {@code SweepingSessionStore} at least until
 * {@code max(revocation + retention, login + absolute lifetime)} since 00.87.00, SC080) or
 * switch on {@link #requireRecord(boolean)}, which needs no memory at all. {@code SubjectClearingLogoutService} over a
 * {@code StoreBackedSubjectSessionRegistry} on the same store revokes by status since
 * 00.84.30 (SB26, SB29): {@code LogoutScope.AllSessionsOfSubject} and
 * {@code unregister} keep the records as {@code REVOKED}, an existing {@code REVOKED} record
 * included, so a logout of all sessions of a subject is refused on every node.
 *
 * <p>The holder is process-wide and the most recent caller owns it, as with
 * {@link RestDecisionContext}. {@code RestSecurity.bootstrap()} publishes the store
 * configured through {@code .sessions(s -> s.storeBacked(...))}.
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class RestSessionRevocation {

  /** Audit reason of a request that was refused because its session was revoked. */
  public static final String REASON_REVOKED = "Revoked";

  /** Reason of the {@code Unauthenticated} decision handed to the decision mapper. */
  public static final String DECISION_REASON = "session-revoked";

  /**
   * Audit reason of a request that was refused because the session store could not be read
   * and the {@linkplain #storeFailurePolicy() policy} is {@link StoreFailurePolicy#REFUSE}
   * (SC084). Not {@value #REASON_REVOKED}: whether the session was revoked is not known.
   *
   * @since 00.87.00
   */
  public static final String REASON_STORE_UNAVAILABLE = "StoreUnavailable";

  /**
   * Reason of the {@code Unauthenticated} decision handed to the decision mapper for a request
   * refused because the session store could not be read (SC084).
   *
   * @since 00.87.00
   */
  public static final String DECISION_REASON_STORE_UNAVAILABLE = "session-store-unavailable";

  /**
   * Number of sessions for which this node remembers that their record was seen. The
   * entries hold a {@link SessionRef}, not the session id; 10 000 of them take about two
   * megabytes.
   */
  public static final int SEEN_CAPACITY = 10_000;

  /**
   * Minimum time between two WARN lines about the same failure of the REST filters: a
   * session store that cannot be read, an audit sink that refuses an event. The filters go
   * on without them, and one line per request would bury the log during an outage; the
   * occurrences in between are counted and named in the next line.
   *
   * @since 00.84.00
   */
  public static final Duration FAILURE_LOG_INTERVAL = Duration.ofMinutes(1);

  /** WARN code: the session store failed; the line names the store-failure policy applied. */
  static final String CODE_STORE_FAILED = "rest/session-revocation-store-failed";

  /** WARN code: the audit sink refused an event of a REST filter. */
  static final String CODE_AUDIT_FAILED = "rest/audit-failed";

  static final RateLimitedWarning STORE_FAILURES = new RateLimitedWarning(
      CODE_STORE_FAILED, FAILURE_LOG_INTERVAL, HasLogger.staticLogger());

  static final RateLimitedWarning AUDIT_FAILURES = new RateLimitedWarning(
      CODE_AUDIT_FAILED, FAILURE_LOG_INTERVAL, HasLogger.staticLogger());

  private static final AtomicReference<SessionStore> STORE = new AtomicReference<>();

  private static final AtomicBoolean RECORD_REQUIRED = new AtomicBoolean();

  /** SC084: the policy set explicitly, or {@code null} for the one the mode implies. */
  private static final AtomicReference<StoreFailurePolicy> STORE_FAILURE_POLICY =
      new AtomicReference<>();

  /** References of the sessions whose record was found, least recently seen first. */
  private static final Map<String, Boolean> SEEN = new LinkedHashMap<>(256, 0.75f, true) {
    @Override
    protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
      return size() > SEEN_CAPACITY;
    }
  };

  private RestSessionRevocation() {
    throw new AssertionError("no instances");
  }

  /**
   * Registers the store the REST filters consult, replacing any store registered before.
   * Passing {@code null} switches the check off again. The memory of seen records belongs
   * to the store and is forgotten with it.
   *
   * @param store the store that holds the session records, or {@code null}
   */
  public static void useSessionStore(SessionStore store) {
    SessionStore previous = STORE.getAndSet(store);
    if (previous != store) {
      forgetSeen();
    }
  }

  /** @return the store the REST filters consult, if one was registered */
  public static Optional<SessionStore> findSessionStore() {
    return Optional.ofNullable(STORE.get());
  }

  /**
   * Decides what a session id without a record means. {@code false} (the default): the
   * application never recorded that session, the request passes - unless the record was
   * seen before. {@code true}: every session id the resolver reports must have a record;
   * a missing one is a revocation. The strict mode recognises a removed record on every
   * node and for any number of sessions, and it requires the application to save the
   * record before it hands out the token.
   *
   * <p>Since 00.87.00 (SC084, CWE-636) the strict mode also refuses while the store cannot be
   * read: unless {@link #onStoreFailure(StoreFailurePolicy)} set a policy explicitly,
   * {@code true} implies {@link StoreFailurePolicy#REFUSE}. Until 00.87.00 a store that threw
   * let every request through, a revoked session's included.
   *
   * @param required whether a session id without a record is refused
   */
  public static void requireRecord(boolean required) {
    RECORD_REQUIRED.set(required);
  }

  /** @return whether a session id without a record is refused */
  public static boolean isRecordRequired() {
    return RECORD_REQUIRED.get();
  }

  /**
   * Sets what a session store that throws means for the request (SC084, CWE-636, CWE-613).
   * {@link StoreFailurePolicy#PROCEED}: the revocation check is skipped and the request goes
   * on, as it always did in the default mode. {@link StoreFailurePolicy#REFUSE}: the request
   * is refused as unauthenticated and audited with {@value #REASON_STORE_UNAVAILABLE}.
   * {@code null} restores the policy the mode implies: {@code REFUSE} with
   * {@link #requireRecord(boolean) requireRecord(true)}, {@code PROCEED} otherwise. A policy
   * set here takes precedence over the mode. Deployments with several nodes that rely on
   * revocation choose {@code REFUSE}.
   *
   * @param policy the policy, or {@code null} for the one the mode implies
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static void onStoreFailure(StoreFailurePolicy policy) {
    STORE_FAILURE_POLICY.set(policy);
  }

  /**
   * @return the policy in force when the session store throws: the one set through
   *         {@link #onStoreFailure(StoreFailurePolicy)}, otherwise {@code REFUSE} with
   *         {@link #requireRecord(boolean) requireRecord(true)} and {@code PROCEED} without
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static StoreFailurePolicy storeFailurePolicy() {
    StoreFailurePolicy explicit = STORE_FAILURE_POLICY.get();
    if (explicit != null) {
      return explicit;
    }
    return RECORD_REQUIRED.get() ? StoreFailurePolicy.REFUSE : StoreFailurePolicy.PROCEED;
  }

  /**
   * Clears the holder: no store, no required record, no explicit store-failure policy, no
   * memory. Intended for tests and redeploys.
   */
  public static void reset() {
    STORE.set(null);
    RECORD_REQUIRED.set(false);
    STORE_FAILURE_POLICY.set(null);
    forgetSeen();
  }

  /**
   * Runs the revocation check for request paths that use none of
   * {@link RestAuthenticationFilter}, {@link RestAuthorizationFilter} and
   * {@link RestJCustosVersionFilter}. Returns
   * {@code true} when the request may proceed. Returns {@code false} when its session was
   * revoked - or, with {@link StoreFailurePolicy#REFUSE}, when the store could not be read
   * (SC084); the response is then written and the audit event published, and the caller
   * must not invoke the handler.
   *
   * <p>SB61 (CWE-488, CWE-226): the REST credential slot is restored to its state on entry
   * when the check returns ({@link RestCredentialSlotScope}, since 00.84.30). On a revoked
   * session the check asks the resolver for the subject, and a token the resolver binds then
   * must not stay on the worker thread after the {@code 401}.
   *
   * @param resolver resolver that knows the session id of the request; non-null
   * @param request  current request; non-null
   * @param response response to populate on a refusal; non-null
   * @return {@code true} when the request passes
   */
  public static boolean allow(RestSubjectResolver resolver, RestRequest request, RestResponse response) {
    requireNonNull(resolver, "resolver must not be null");
    requireNonNull(request, "request must not be null");
    requireNonNull(response, "response must not be null");
    // SB61 (CWE-488): on a revoked session the check asks the resolver for the subject; a
    // resolver that binds the token must not leave it on the worker thread after the 401.
    return RestCredentialSlotScope.call(() ->
        // R5 (JS-SEC-066): called outside the filters, so the SessionInvalidated it may publish
        // needs a correlation scope of its own; inside an open scope that scope's id is kept.
        RestAuditCorrelation.call(request,
            () -> !refuseIfRevoked(resolver, request, response, null, null, null)));
  }

  /**
   * The check as the filters run it, after they resolved the subject.
   *
   * @param subject      the resolved subject, or {@code null} to resolve it only when the
   *                     audit event needs it
   * @param mapper       the mapper to render the refusal through, or {@code null} for the
   *                     published one
   * @param auditService the audit service to publish to, or {@code null} for the
   *                     registered one
   * @return {@code true} when the request was refused - the response is written, the event
   *         published and the handler must not run
   */
  static boolean refuseIfRevoked(RestSubjectResolver resolver,
                                 RestRequest request,
                                 RestResponse response,
                                 JCustosSubject subject,
                                 RestDecisionMapping mapper,
                                 JCustosAuditService auditService) {
    return check(resolver, request, response, subject, mapper, auditService).refused();
  }

  /**
   * The check as {@link #refuseIfRevoked} runs it, also handing back the record it found.
   * SB60 (CWE-613): the filters fall back to that record for the lifetime check when the
   * resolver reports no {@code SessionMetadata}.
   *
   * @return whether the request was refused, and the record of its session when one was
   *         found; never {@code null}
   * @since 00.84.30
   */
  static Check check(RestSubjectResolver resolver,
                     RestRequest request,
                     RestResponse response,
                     JCustosSubject subject,
                     RestDecisionMapping mapper,
                     JCustosAuditService auditService) {
    SessionStore store = STORE.get();
    if (store == null) {
      // Not configured: the resolver is not asked, nothing changes for the application.
      return Check.PASSED;
    }
    Optional<SessionId> sessionId = resolver.resolveSessionId(request);
    if (sessionId == null || sessionId.isEmpty()) {
      return Check.PASSED;
    }
    Lookup lookup = lookUp(store, sessionId.get());
    if (lookup.storeFailed()) {
      return storeFailed(resolver, request, response, subject, mapper, auditService,
          sessionId.get(), lookup.storeFailure());
    }
    if (lookup.revokedSubjectId() == null) {
      return new Check(false, lookup.record());
    }
    String subjectId = subject != null
        ? subject.subjectId()
        : resolver.resolveSubject(request).map(JCustosSubject::subjectId).orElse(lookup.revokedSubjectId());
    audit(auditService, subjectId, sessionId.get(), REASON_REVOKED);
    // RF02 (CWE-770): the revoked session's proofs leave the bounded assurance store with it
    RestAuthenticationAssurance.forgetSessionOf(request);
    // The mapper renders the refusal, it does not decide it: the caller stops in any case.
    (mapper != null ? mapper : RestDecisionContext.mapperOrDefault())
        .apply(AuthorizationDecision.unauthenticated(DECISION_REASON), response);
    return new Check(true, lookup.record());
  }

  /**
   * SC084 (CWE-636, CWE-613): the store failed for the request's session. With
   * {@link StoreFailurePolicy#PROCEED} the request passes without a record - and so without
   * the SB60 lifetime fallback; with {@link StoreFailurePolicy#REFUSE} it is answered as
   * unauthenticated and audited. The session's assurance is kept: the session is not known to
   * have ended, and its proofs are to count again once the store answers.
   */
  private static Check storeFailed(RestSubjectResolver resolver,
                                   RestRequest request,
                                   RestResponse response,
                                   JCustosSubject subject,
                                   RestDecisionMapping mapper,
                                   JCustosAuditService auditService,
                                   SessionId sessionId,
                                   String failureType) {
    StoreFailurePolicy policy = storeFailurePolicy();
    STORE_FAILURES.warn(policy == StoreFailurePolicy.REFUSE
        ? "the SessionStore failed (" + failureType + "), the revocation check could not run "
            + "and the request is refused (StoreFailurePolicy.REFUSE). Requests with a session id "
            + "are refused until the store answers again."
        : "the SessionStore failed (" + failureType + "), the revocation check was skipped and "
            + "the request proceeds (StoreFailurePolicy.PROCEED). A revoked session is not "
            + "recognised until the store answers again, and for a resolver without "
            + "SessionMetadata the absolute lifetime of the record is not checked either.");
    if (policy != StoreFailurePolicy.REFUSE) {
      return Check.PASSED;
    }
    String subjectId = subject != null
        ? subject.subjectId()
        : resolver.resolveSubject(request).map(JCustosSubject::subjectId).orElse("");
    audit(auditService, subjectId, sessionId, REASON_STORE_UNAVAILABLE);
    // The mapper renders the refusal, it does not decide it: the caller stops in any case.
    (mapper != null ? mapper : RestDecisionContext.mapperOrDefault())
        .apply(AuthorizationDecision.unauthenticated(DECISION_REASON_STORE_UNAVAILABLE), response);
    return new Check(true, null);
  }

  /**
   * Outcome of {@link #check}: whether the request was refused, and the record of its
   * session when the store had one.
   *
   * @param refused whether the request was refused; the response is then written
   * @param record  the record found for the request's session, or {@code null}
   * @since 00.84.30
   */
  record Check(boolean refused, SessionRecord record) {

    static final Check PASSED = new Check(false, null);

    /**
     * SB60 (CWE-613): the lifetime view of the found record, for a resolver that reports no
     * {@code SessionMetadata}. The last activity is the instant of the request - no adapter
     * advances the record's own {@code lastActivityAt}, so evaluating it would end every
     * session one idle timeout after the login - which leaves the absolute lifetime as the
     * limit this view can enforce.
     *
     * @param now the instant of the request
     * @return the view, or empty when no record was found
     */
    Optional<SessionMetadata> recordedLifetime(Instant now) {
      if (record == null) {
        return Optional.empty();
      }
      Instant createdAt = record.createdAt();
      Instant lastActivity = now.isBefore(createdAt) ? createdAt : now;
      return Optional.of(new SessionMetadata(record.subjectId().value(), createdAt, lastActivity));
    }
  }

  /**
   * What the store holds for a session id.
   *
   * @param record           the record, or {@code null} when the store has none or failed
   * @param revokedSubjectId {@code null} when the session is not revoked; otherwise the
   *                         subject id of its record, or an empty string when the record is gone
   * @param storeFailure     the class name of what the store threw, or {@code null} when it
   *                         answered; when set, neither of the others is known
   */
  private record Lookup(SessionRecord record, String revokedSubjectId, String storeFailure) {

    Lookup(SessionRecord record, String revokedSubjectId) {
      this(record, revokedSubjectId, null);
    }

    boolean storeFailed() {
      return storeFailure != null;
    }
  }

  private static Lookup lookUp(SessionStore store, SessionId sessionId) {
    Optional<SessionRecord> record;
    try {
      record = store.findById(sessionId);
    } catch (RuntimeException storeFailure) {
      // SC084: what the failure means is the policy's - see storeFailed. With PROCEED the
      // lifetime check of a resolver without SessionMetadata loses the record it falls back to
      // (SB60); only the token's own expiry and the drift check still run.
      // The type only: the message of a store failure may quote the session key.
      return new Lookup(null, null, storeFailure.getClass().getName());
    }
    String reference = SessionRef.of(sessionId.value());
    if (record != null && record.isPresent()) {
      rememberSeen(reference);
      SessionRecord found = record.get();
      return new Lookup(found,
          found.status() == SessionStatus.REVOKED ? found.subjectId().value() : null);
    }
    return new Lookup(null, RECORD_REQUIRED.get() || wasSeen(reference) ? "" : null);
  }

  private static void audit(JCustosAuditService auditService, String subjectId, SessionId sessionId,
                            String reason) {
    // JS-SEC-117: in a REST integration the session id tends to be derived from the bearer
    // token. The event carries the reference, never the id. SL206 (CWE-779): every request of
    // the revoked session is refused; the events are bundled per session reference. A failing
    // sink never lets the revoked session through (RestRefusalAudit reports it).
    RestRefusalAudit.current().sessionInvalidated(auditService,
        subjectId == null ? "" : subjectId, SessionRef.of(sessionId.value()), reason);
  }

  /**
   * Announces an audit event a REST filter could not publish (ER13, CWE-778): the request
   * decision stands, the event is lost. Rate-limited, see {@link #FAILURE_LOG_INTERVAL}.
   */
  static void auditFailed(Class<?> eventType, RuntimeException auditFailure) {
    AUDIT_FAILURES.warn("the audit sink failed (" + auditFailure.getClass().getName()
        + ") to publish " + eventType.getSimpleName() + "; the event is lost, the request "
        + "decision stands. Check the configured JCustosAuditService.");
  }

  private static void rememberSeen(String reference) {
    synchronized (SEEN) {
      SEEN.put(reference, Boolean.TRUE);
    }
  }

  private static boolean wasSeen(String reference) {
    synchronized (SEEN) {
      return SEEN.get(reference) != null;
    }
  }

  private static void forgetSeen() {
    synchronized (SEEN) {
      SEEN.clear();
    }
  }
}
