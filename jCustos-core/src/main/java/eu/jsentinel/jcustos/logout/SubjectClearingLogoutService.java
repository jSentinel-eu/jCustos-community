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
package eu.jsentinel.jcustos.logout;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.LogoutIncomplete;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Adapter-neutral default {@link LogoutService} implementation.
 * <p>
 * Clears the current subject from the {@link SubjectStore} (when the
 * scope is {@link LogoutScope#CurrentSession}), enumerates active
 * sessions via the {@link SubjectSessionRegistry}, fans the
 * notification out to every registered {@link LogoutListener}, and
 * emits a {@link LogoutPerformed} audit event per logged-out session.
 * <p>
 * Listener exceptions are caught — a misbehaving listener cannot
 * block the logout flow. Since 00.87.00 they are logged as WARN
 * {@value #LISTENER_FAILED} with the listener class, the exception class and
 * the number of listener failures so far, without the subject id - at most
 * once per {@link SafeAuditPublisher#WARNING_INTERVAL} and service, because
 * any authenticated user can trigger a logout (CWE-779); a failing audit sink is reported through a
 * {@link SafeAuditPublisher} as {@code audit/sink-failure} (ER33, CWE-778).
 * A listener that throws may not have ended the session it was told about.
 * {@link #failClosed()} (SC059, since 00.87.00) makes such a failure reach the caller once the
 * logout has run, as an {@link IllegalStateException} with {@value #LISTENER_FAILED}.
 *
 * <p><strong>A failed listener is not audited as a logout (SL057, CWE-778, CWE-390).</strong>
 * Since 00.87.00 a session for which at least one listener threw is audited as
 * {@link LogoutIncomplete}, not as {@link LogoutPerformed}; until then every session was
 * audited as logged out, whatever its listeners did. The registry is still cleared first, so a
 * {@link StoreBackedSubjectSessionRegistry} revokes the framework session on every node without
 * waiting for the listeners. The service remembers such a session (at most
 * {@value #MAX_INCOMPLETE_SUBJECTS} subjects per service instance, the oldest is forgotten with
 * the warning {@value #INCOMPLETE_FORGOTTEN}), and the next
 * {@link LogoutScope#AllSessionsOfSubject} logout of the subject notifies the listeners for it
 * again - until 00.87.00 the registry had already forgotten it and the teardown could not be
 * repeated. The memory is local to the instance: it does not survive a restart and is not
 * shared between nodes. {@link #logoutWithOutcome(SubjectId, LogoutScope)} tells the caller
 * which sessions were ended and which are incomplete.
 *
 * <p><strong>This class ends no session itself (SB26, CWE-613, CWE-778).</strong> For
 * {@link LogoutScope#AllSessionsOfSubject} it only clears the registry and notifies the
 * listeners; whether a session really ends depends on them, or on a registry whose
 * {@link SubjectSessionRegistry#clearAll(SubjectId) clearAll} revokes it - as
 * {@link StoreBackedSubjectSessionRegistry} does together with an adapter that consults the
 * same store. When the registry knows no session of the subject, nothing was logged out:
 * since 00.84.30 no {@link LogoutPerformed} is audited then (until then one with
 * {@code sessionId == null} claimed a logout that did not happen), the listeners are still
 * notified once with {@code null}, and a warning with the key
 * {@value #ALL_SESSIONS_WITHOUT_REGISTRY} is logged once per service instance. A
 * {@link LogoutScope#CurrentSession} logout is unchanged: one notification and one
 * {@code LogoutPerformed} with {@code null} ({@code LogoutIncomplete} when a listener throws,
 * SL057). When the subject store throws while it removes the subject of a
 * {@code CurrentSession} logout, the listeners and the audit still run and the store's
 * exception is thrown after them, logged as {@value #SUBJECT_STORE_FAILED} (SC099, since
 * 00.87.00); until then the failure skipped both. In a Vaadin application use
 * {@code VaadinLogoutService}, which ends the sessions of the subject itself.
 *
 * <p><strong>Tenants (SL055, since 00.87.00).</strong>
 * {@link #logout(TenantId, SubjectId, LogoutScope)} and
 * {@link #logoutWithOutcome(TenantId, SubjectId, LogoutScope)} clear the registry through
 * {@link SubjectSessionRegistry#clearAll(TenantId, SubjectId)}, so only the sessions of the
 * subject in that tenant are ended; the methods without a tenant clear the tenant the registry
 * is bound to. Incomplete sessions are remembered per tenant and subject; for the methods
 * without a tenant the tenant is {@link SubjectSessionRegistry#boundTenant()} (RF09, since
 * 00.87.00), so a logout without a tenant and one with the bound tenant reach the same
 * incomplete sessions. Until then the former remembered them under a key of their own, and a
 * repeated logout through the other overload neither notified the listeners for them again
 * nor reported them.
 *
 * @param <U> subject type (only used when scope is CurrentSession,
 *            for the SubjectStore wipe)
 */
public final class SubjectClearingLogoutService<U> implements LogoutService {

  /**
   * Key of the warning logged when a logout of all sessions finds no session in the registry
   * (SB26).
   *
   * @since 00.84.30
   */
  public static final String ALL_SESSIONS_WITHOUT_REGISTRY = "logout/all-sessions-without-registry";

  /**
   * Key of the warning logged when a {@link LogoutListener} throws (ER33, CWE-778).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String LISTENER_FAILED = "logout/listener-failed";

  /**
   * Key of the warning logged when the memory of incomplete logouts is full and the oldest
   * subject is forgotten (SL057).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String INCOMPLETE_FORGOTTEN = "logout/incomplete-forgotten";

  /**
   * Upper bound of subjects whose incomplete sessions one service instance remembers for a
   * repeated logout (SL057, CWE-770).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_INCOMPLETE_SUBJECTS = 10_000;

  /**
   * Key of the warning logged when the subject store fails to remove the subject of a
   * {@link LogoutScope#CurrentSession} logout (SC099, CWE-755). The listeners and the audit
   * still run; the store's exception is thrown afterwards.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SUBJECT_STORE_FAILED = "logout/subject-store-failed";

  private final SubjectStore subjectStore;
  private final Class<U> subjectType;
  /** SC059: whether a listener failure reaches the caller once the logout has run. */
  private volatile boolean failClosed;
  private final SubjectSessionRegistry registry;
  private final JCustosAuditService auditService;
  private final List<LogoutListener> listeners = new CopyOnWriteArrayList<>();
  private final AtomicBoolean emptyLogoutReported = new AtomicBoolean();
  /** ER33 (CWE-778): a failing sink is reported, not dropped without a trace. */
  private final SafeAuditPublisher audit = new SafeAuditPublisher(SubjectClearingLogoutService.class);
  /**
   * ER33 (CWE-779): any authenticated user can trigger a logout, so a permanently broken
   * listener must not write one line per listener, session and logout.
   */
  private final RateLimitedWarning listenerWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);
  /**
   * SL057: sessions a listener failed for, per subject, in insertion order; guarded by itself.
   * The next logout of all sessions of the subject notifies the listeners for them again.
   */
  private final Map<Principal, Set<String>> incomplete = new LinkedHashMap<>();

  /**
   * SL055: a subject in a tenant. RF09: the tenant is never {@code null} - a logout without a
   * tenant uses the registry's {@link SubjectSessionRegistry#boundTenant() bound tenant}, so both
   * overloads share the key.
   */
  private record Principal(TenantId tenant, SubjectId subject) {
  }
  private final RateLimitedWarning forgottenWarnings =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /**
   * Constructs a logout service that only clears the subject store;
   * uses {@link SubjectSessionRegistry} no-op behaviour. Suitable for
   * applications that don't need multi-session logout.
   *
   * <p><strong>With this constructor {@link LogoutScope#AllSessionsOfSubject} ends no
   * session (SB26).</strong> The registry is a private, empty
   * {@link InMemorySubjectSessionRegistry} nobody registers sessions in, so the call only
   * notifies the listeners once with {@code null}, audits nothing and logs the warning
   * {@value #ALL_SESSIONS_WITHOUT_REGISTRY} once.
   *
   * @param subjectStore subject store to clear on CurrentSession scope
   * @param subjectType  subject type token
   */
  public SubjectClearingLogoutService(SubjectStore subjectStore, Class<U> subjectType) {
    this(subjectStore, subjectType, new InMemorySubjectSessionRegistry(), null);
  }

  /**
   * @param subjectStore subject store to clear on CurrentSession scope
   * @param subjectType  subject type token
   * @param registry     session registry consulted for
   *                     {@link LogoutScope#AllSessionsOfSubject}
   * @param auditService audit sink, or {@code null} to resolve from
   *                     {@link JCustosServiceResolver#securityAuditService()}
   *                     at logout time
   */
  public SubjectClearingLogoutService(
      SubjectStore subjectStore,
      Class<U> subjectType,
      SubjectSessionRegistry registry,
      JCustosAuditService auditService) {
    this.subjectStore = Objects.requireNonNull(subjectStore, "subjectStore");
    this.subjectType = Objects.requireNonNull(subjectType, "subjectType");
    this.registry = Objects.requireNonNull(registry, "registry");
    this.auditService = auditService;
  }

  /**
   * Makes a listener failure reach the caller (SC059, CWE-390, CWE-778; as
   * {@code RevokingCredentialChangeListener.Builder.failClosed()}). Meant to be called once,
   * when the service is wired.
   *
   * <p>The logout itself is unchanged: every listener is notified for every session, the
   * sessions are audited as {@link LogoutPerformed} or {@link LogoutIncomplete} and an
   * incomplete session is remembered for the next logout. Only afterwards, when at least one
   * listener call threw, {@code logout(...)} and {@code logoutWithOutcome(...)} throw an
   * {@link IllegalStateException} whose message starts with {@value #LISTENER_FAILED} and
   * names the number of failed listener calls - never a session or subject id. A failure of
   * the subject store ({@value #SUBJECT_STORE_FAILED}) is thrown first, with this exception
   * attached as suppressed.
   *
   * <p>Use it when a listener does the decisive part of the teardown - revoking tokens the
   * application issued itself in a remote store, for instance - and the caller, an
   * administrator ending all sessions of a compromised account, must learn that it failed.
   * Without it, the default, listener failures never reach the caller (see the class comment).
   *
   * @return this service
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public SubjectClearingLogoutService<U> failClosed() {
    this.failClosed = true;
    return this;
  }

  /**
   * @return {@code true} when {@link #failClosed()} was called
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean failsClosed() {
    return failClosed;
  }

  @Override
  public void logout(SubjectId subjectId, LogoutScope scope) {
    logoutWithOutcome(subjectId, scope);
  }

  /**
   * Performs the logout of {@code subjectId} of {@code tenant} (SL055): as
   * {@link #logout(SubjectId, LogoutScope)}, with the registry cleared through
   * {@link SubjectSessionRegistry#clearAll(TenantId, SubjectId)}.
   *
   * @param tenant    the tenant of the subject; non-{@code null}
   * @param subjectId subject to log out; non-{@code null}
   * @param scope     scope of the logout; non-{@code null}
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public void logout(TenantId tenant, SubjectId subjectId, LogoutScope scope) {
    logoutWithOutcome(tenant, subjectId, scope);
  }

  /**
   * Performs the logout of {@code subjectId} of {@code tenant} like
   * {@link #logoutWithOutcome(SubjectId, LogoutScope)}, with the registry cleared through
   * {@link SubjectSessionRegistry#clearAll(TenantId, SubjectId)} (SL055).
   *
   * @param tenant    the tenant of the subject; non-{@code null}
   * @param subjectId subject to log out; non-{@code null}
   * @param scope     scope of the logout; non-{@code null}
   * @return the outcome; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public LogoutOutcome logoutWithOutcome(TenantId tenant, SubjectId subjectId,
                                         LogoutScope scope) {
    Objects.requireNonNull(tenant, "tenant");
    return outcome(tenant, subjectId, scope);
  }

  /**
   * Performs the logout like {@link #logout(SubjectId, LogoutScope)} and reports which
   * sessions every listener handled and which are incomplete (SL057).
   *
   * <p>For {@link LogoutScope#AllSessionsOfSubject} the targeted sessions are those
   * {@link SubjectSessionRegistry#clearAll(SubjectId)} returns, followed by those an earlier
   * logout of the subject through this instance left incomplete. A session is audited as
   * {@link LogoutPerformed} when every listener returned normally for it, otherwise as
   * {@link LogoutIncomplete}, and is then remembered for the next such logout. Listener
   * exceptions never reach the caller, unless the service {@linkplain #failClosed() fails
   * closed} (SC059): then an {@link IllegalStateException} is thrown after the whole logout
   * has run.
   *
   * @param subjectId subject to log out; non-{@code null}
   * @param scope     scope of the logout; non-{@code null}
   * @return the outcome; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public LogoutOutcome logoutWithOutcome(SubjectId subjectId, LogoutScope scope) {
    return outcome(null, subjectId, scope);
  }

  /** {@code tenant == null}: the tenant the registry is bound to. */
  private LogoutOutcome outcome(TenantId tenant, SubjectId subjectId, LogoutScope scope) {
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(scope, "scope");
    // RF09 (CWE-613): the methods without a tenant clear the bound tenant, so their incomplete
    // sessions are remembered under it - not under a null tenant the other overload never meets
    Principal principal = new Principal(tenant == null ? boundTenant() : tenant, subjectId);

    // SL057: the registry is cleared first, so a store-backed registry revokes the framework
    // session at once; the sessions a listener failed for earlier are targeted again.
    Collection<String> targetedSessions = switch (scope) {
      case CurrentSession -> currentSession();
      case AllSessionsOfSubject -> withIncomplete(principal, tenant == null
          ? registry.clearAll(subjectId)
          : registry.clearAll(tenant, subjectId));
    };

    // Clear the subject from the local SubjectStore — only meaningful
    // when we're logging out the current thread's session.
    // SC099 (CWE-755, CWE-613): a failing store no longer skips the listeners and the audit -
    // a listener may revoke a backend token; the failure reaches the caller afterwards.
    RuntimeException storeFailure = null;
    if (scope == LogoutScope.CurrentSession) {
      try {
        subjectStore.deleteCurrentSubject(subjectType);
      } catch (RuntimeException failure) {
        storeFailure = failure;
        // the class only: the message may carry what the store saw
        HasLogger.staticLogger().warn("{}: the subject store could not remove the subject ({});"
            + " the logout listeners are notified anyway", SUBJECT_STORE_FAILED,
            failure.getClass().getName());
      }
    }

    // Fan-out and audit one event per session. For CurrentSession
    // without a known session id, fire once with null.
    List<String> ended = new ArrayList<>();
    List<String> failed = new ArrayList<>();
    int listenerFailures = 0;
    if (targetedSessions.isEmpty() && scope == LogoutScope.AllSessionsOfSubject) {
      // SB26 (CWE-613, CWE-778): nothing was logged out, so nothing is audited. Until 00.84.30
      // a LogoutPerformed with a null session claimed that every session had ended.
      listenerFailures = notifyListeners(subjectId, null, scope);
      reportEmptyLogout();
    } else if (targetedSessions.isEmpty()) {
      listenerFailures = fanOut(subjectId, null, scope);
    } else {
      for (String sessionId : targetedSessions) {
        int failures = fanOut(subjectId, sessionId, scope);
        listenerFailures += failures;
        if (failures == 0) {
          ended.add(sessionId);
        } else {
          failed.add(sessionId);
          rememberIncomplete(principal, sessionId);
        }
      }
    }
    IllegalStateException listenerFailure = failClosed && listenerFailures > 0
        ? new IllegalStateException(LISTENER_FAILED + ": " + listenerFailures + " LogoutListener"
            + " call(s) threw; the sessions concerned may still be live and are audited as"
            + " LogoutIncomplete")
        : null;
    if (storeFailure != null) {
      if (listenerFailure != null) {
        storeFailure.addSuppressed(listenerFailure);
      }
      throw storeFailure;
    }
    if (listenerFailure != null) {
      throw listenerFailure;
    }
    return new LogoutOutcome(ended, failed, listenerFailures);
  }

  /** RF09: the registry's bound tenant; a registry answering {@code null} counts as DEFAULT. */
  private TenantId boundTenant() {
    return Objects.requireNonNullElse(registry.boundTenant(), TenantId.DEFAULT);
  }

  private static Collection<String> currentSession() {
    // The adapter-neutral default doesn't have a notion of "the current
    // session id" — that's adapter-specific (Vaadin session id, bearer
    // token, etc.). Return an empty collection so fanOut fires once
    // with null.
    return new ArrayList<>();
  }

  /** The cleared sessions, then those an earlier logout left incomplete, each once. */
  private Collection<String> withIncomplete(Principal principal, Collection<String> cleared) {
    Set<String> earlier;
    synchronized (incomplete) {
      earlier = incomplete.remove(principal);
    }
    if (earlier == null) {
      return cleared;
    }
    Set<String> targeted = new LinkedHashSet<>(cleared);
    targeted.addAll(earlier);
    return targeted;
  }

  /** SL057 (CWE-770): bounded by subjects; the oldest is forgotten, with a rate-limited WARN. */
  private void rememberIncomplete(Principal principal, String sessionId) {
    boolean forgotten = false;
    synchronized (incomplete) {
      if (!incomplete.containsKey(principal) && incomplete.size() >= MAX_INCOMPLETE_SUBJECTS) {
        Iterator<Principal> oldest = incomplete.keySet().iterator();
        oldest.next();
        oldest.remove();
        forgotten = true;
      }
      incomplete.computeIfAbsent(principal, key -> new LinkedHashSet<>()).add(sessionId);
    }
    if (forgotten) {
      // no subject id and no session id - both are personal data, the latter a credential
      forgottenWarnings.occurred(count -> HasLogger.staticLogger().warn("{}: {} subjects with an"
              + " incomplete logout are remembered; the oldest was forgotten, a repeated logout"
              + " of all its sessions no longer reaches its listeners ({} subject(s) forgotten so"
              + " far)", INCOMPLETE_FORGOTTEN, MAX_INCOMPLETE_SUBJECTS, count));
    }
  }

  /** Notifies the listeners and audits the result; returns the number of listeners that threw. */
  private int fanOut(SubjectId subjectId, String sessionId, LogoutScope scope) {
    int failures = notifyListeners(subjectId, sessionId, scope);
    audit(subjectId, sessionId, scope, failures);
    return failures;
  }

  private int notifyListeners(SubjectId subjectId, String sessionId, LogoutScope scope) {
    int failures = 0;
    for (LogoutListener listener : listeners) {
      try {
        listener.onLogout(subjectId, sessionId, scope);
      } catch (RuntimeException listenerFailure) {
        failures++;
        // never block the logout because a listener threw - but say so (ER33). SB26: no
        // subject id, and no exception message, which may carry it.
        listenerWarnings.occurred(failed -> HasLogger.staticLogger().warn("{}: LogoutListener {}"
                + " threw on a {} logout ({} listener failure(s) so far); the session it was told"
                + " about may still be live: {}", LISTENER_FAILED,
            listener.getClass().getName(), scope, failed, listenerFailure.getClass().getName()));
      }
    }
    return failures;
  }

  /** SB26: once per instance, without the subject id - it is personal data. */
  private void reportEmptyLogout() {
    if (emptyLogoutReported.compareAndSet(false, true)) {
      HasLogger.staticLogger().warn("{}: a logout of all sessions of a subject found no session in"
              + " the SubjectSessionRegistry {}; no LogoutPerformed is audited and only the {}"
              + " LogoutListener(s) can end a session (reported once per service)",
          ALL_SESSIONS_WITHOUT_REGISTRY, registry.getClass().getSimpleName(), listeners.size());
    }
  }

  private void audit(SubjectId subjectId, String sessionId, LogoutScope scope, int failures) {
    // JS-SEC-117 (CWE-532): listeners need the session id to end the session; the audit
    // event gets its reference only. Never block the logout because the audit sink failed;
    // SafeAuditPublisher reports it (ER33). A null audit service resolves the registered one.
    // SL057 (CWE-778): a session a listener failed for is not audited as logged out.
    Instant now = Instant.now(Clock.systemUTC());
    String sessionRef = SessionRef.ofNullable(sessionId);
    if (failures == 0) {
      audit.publish(auditService,
          () -> new LogoutPerformed(now, subjectId.value(), sessionRef, scope));
    } else {
      audit.publish(auditService,
          () -> new LogoutIncomplete(now, subjectId.value(), sessionRef, scope, failures));
    }
  }

  @Override
  public void addListener(LogoutListener listener) {
    Objects.requireNonNull(listener, "listener");
    if (!listeners.contains(listener)) {
      listeners.add(listener);
    }
  }

  @Override
  public void removeListener(LogoutListener listener) {
    listeners.remove(listener);
  }
}
