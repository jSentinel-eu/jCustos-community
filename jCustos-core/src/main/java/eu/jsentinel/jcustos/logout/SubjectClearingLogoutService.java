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
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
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
 * {@code LogoutPerformed} with {@code null}. In a Vaadin application use
 * {@code VaadinLogoutService}, which ends the sessions of the subject itself.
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

  private final SubjectStore subjectStore;
  private final Class<U> subjectType;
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

  @Override
  public void logout(SubjectId subjectId, LogoutScope scope) {
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(scope, "scope");

    Collection<String> targetedSessions = switch (scope) {
      case CurrentSession -> currentSession();
      case AllSessionsOfSubject -> registry.clearAll(subjectId);
    };

    // Clear the subject from the local SubjectStore — only meaningful
    // when we're logging out the current thread's session.
    if (scope == LogoutScope.CurrentSession) {
      subjectStore.deleteCurrentSubject(subjectType);
    }

    // Fan-out and audit one event per session. For CurrentSession
    // without a known session id, fire once with null.
    if (targetedSessions.isEmpty() && scope == LogoutScope.AllSessionsOfSubject) {
      // SB26 (CWE-613, CWE-778): nothing was logged out, so nothing is audited. Until 00.84.30
      // a LogoutPerformed with a null session claimed that every session had ended.
      notifyListeners(subjectId, null, scope);
      reportEmptyLogout();
    } else if (targetedSessions.isEmpty()) {
      fanOut(subjectId, null, scope);
    } else {
      for (String sessionId : targetedSessions) {
        fanOut(subjectId, sessionId, scope);
      }
    }
  }

  private static Collection<String> currentSession() {
    // The adapter-neutral default doesn't have a notion of "the current
    // session id" — that's adapter-specific (Vaadin session id, bearer
    // token, etc.). Return an empty collection so fanOut fires once
    // with null.
    return new ArrayList<>();
  }

  private void fanOut(SubjectId subjectId, String sessionId, LogoutScope scope) {
    notifyListeners(subjectId, sessionId, scope);
    audit(subjectId, sessionId, scope);
  }

  private void notifyListeners(SubjectId subjectId, String sessionId, LogoutScope scope) {
    for (LogoutListener listener : listeners) {
      try {
        listener.onLogout(subjectId, sessionId, scope);
      } catch (RuntimeException listenerFailure) {
        // never block the logout because a listener threw - but say so (ER33). SB26: no
        // subject id, and no exception message, which may carry it.
        listenerWarnings.occurred(failed -> HasLogger.staticLogger().warn("{}: LogoutListener {}"
                + " threw on a {} logout ({} listener failure(s) so far); the session it was told"
                + " about may still be live: {}", LISTENER_FAILED,
            listener.getClass().getName(), scope, failed, listenerFailure.getClass().getName()));
      }
    }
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

  private void audit(SubjectId subjectId, String sessionId, LogoutScope scope) {
    // JS-SEC-117 (CWE-532): listeners need the session id to end the session; the audit
    // event gets its reference only. Never block the logout because the audit sink failed;
    // SafeAuditPublisher reports it (ER33). A null audit service resolves the registered one.
    audit.publish(auditService, () -> new LogoutPerformed(
        Instant.now(Clock.systemUTC()), subjectId.value(), SessionRef.ofNullable(sessionId), scope));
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
