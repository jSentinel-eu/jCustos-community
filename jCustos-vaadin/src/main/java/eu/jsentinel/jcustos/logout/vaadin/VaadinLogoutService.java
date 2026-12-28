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
package eu.jsentinel.jcustos.logout.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.logout.InMemorySubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.logout.SubjectSessionRegistry;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

/**
 * Vaadin-aware {@link LogoutService}. Wraps a core
 * {@link SubjectClearingLogoutService} and adds Vaadin-side cleanup:
 * browser redirect, HTTP-session invalidation, VaadinSession close.
 * <p>
 * Order of operations on {@link LogoutScope#CurrentSession}:
 * <ol>
 *   <li>The subject and the session reference for the session policy read (the notification
 *       itself is the last step).</li>
 *   <li>The assurance of the session - its password, security-key, TOTP and federated
 *       proofs - removed ({@link VaadinAuthenticationAssurance#forgetAtLogout()}, RF02 since
 *       00.86.00). Until then a logout that kept the Vaadin and the HTTP session open left the
 *       proofs in place, and the next login of the same subject on that session inherited them
 *       through the rotation: a password alone then passed a fresh security-key check. The
 *       session is also marked, so that a store that fails at logout cannot hand the proofs to
 *       the next login either: its rotation discards them.</li>
 *   <li>Core {@link SubjectClearingLogoutService#logout(SubjectId, LogoutScope)
 *       SubjectClearingLogoutService.logout} — drops the cached subject
 *       from the {@link SubjectStore} and fans out the
 *       {@link LogoutListener} chain.</li>
 *   <li>A bound token credential and the facts of a federated login
 *       ({@link VaadinFederatedLogin}, SB82 since 00.85.00) removed.</li>
 *   <li>Browser redirect scheduled via {@code Page.setLocation(...)} —
 *       the response carries the redirect, so the next request creates a
 *       fresh session even if invalidation happens below.</li>
 *   <li>When the Vaadin session is kept open: every other UI of the session
 *       closed through {@link VaadinLogoutGateway#closeOtherUis(String)}
 *       (SB63, since 00.84.30).</li>
 *   <li>Vaadin session closed (when configured).</li>
 *   <li>HTTP session invalidated (when configured).</li>
 *   <li>{@link SessionPolicy#onLogout(SessionContext) SessionPolicy.onLogout}
 *       notification — emits {@code SESSION_INVALIDATED} audit when the
 *       configured policy wants it.</li>
 * </ol>
 *
 * <p><strong>Every step runs (SC099, since 00.87.00).</strong> Each step from the core logout
 * on is guarded on its own: a subject store, a listener, a route supplier or a gateway that
 * throws no longer skips the steps after it. When the core logout fails, the subject is
 * removed once more from the store and from {@link CurrentSubject}. A failed step is logged
 * under {@value #TEARDOWN_STEP_FAILED} with its name and the class of the exception, a logout
 * with failed steps once more under {@value #TEARDOWN_INCOMPLETE}; the first failure is then
 * rethrown, so the caller learns that the logout was incomplete, but only after the session
 * was taken down. Until 00.87.00 the first exception ended the logout where it occurred -
 * after {@code SESSION_INVALIDATED} had already been audited, which was then the first step -
 * and the HTTP session was invalidated before the Vaadin session was closed, so an
 * {@code invalidate()} that threw kept the Vaadin session open.</p>
 *
 * <p><strong>{@link LogoutScope#AllSessionsOfSubject} (SB26, CWE-613, since 00.84.30).</strong>
 * Until then the scope ended no session at all - not even the caller's - and still audited a
 * {@code LogoutPerformed} for it. Now:
 * <ol>
 *   <li><strong>This node, at once:</strong> with a registered {@code SubjectIdResolver},
 *       {@link VaadinSessionRevocation#terminateAllOf(String, TenantId)} ends every live session
 *       whose bound subject resolves to the subject id - the caller's own session included,
 *       which is redirected to the target route first, as on {@link LogoutScope#CurrentSession}.
 *       {@link #logout(SubjectId, LogoutScope)} ends them in every tenant;
 *       {@link #logoutAllSessions(SubjectId, TenantId)} only in the tenant given (RF01).</li>
 *   <li><strong>Every node, on its next request:</strong> with a session store registered
 *       through {@link VaadinSessionRevocation#useSessionStore} (the bootstrap does that for
 *       {@code .sessions(s -> s.storeBacked(...))}), every active record of the subject in the
 *       tenant - the one passed to {@link #logoutAllSessions(SubjectId, TenantId)}, otherwise
 *       the one of {@link #useTenant(TenantId)} - is marked {@code REVOKED} through
 *       {@link VaadinSessionRevocation#revoke(SessionRecord)} and a {@code LogoutPerformed} with
 *       its session reference is audited. A revoked record is kept, so also a node that never
 *       saw the session, or restarted since, refuses it. A caller whose own session is among
 *       the records is redirected and its session ended at once, as above.</li>
 *   <li><strong>The application's registry and listeners:</strong> the core service is
 *       consulted as before when the application supplied its own
 *       {@link SubjectSessionRegistry} or registered a {@link LogoutListener} - the registry is
 *       cleared and every session it knew is passed to the listeners one by one. The store
 *       records are read before that, so a {@code StoreBackedSubjectSessionRegistry} over the
 *       registered store, which marks them {@code REVOKED} itself, still yields one listener
 *       call per session and the sessions are still ended here. A session the core audited is
 *       not audited a second time.</li>
 *   <li><strong>Neither possible:</strong> without a resolver, without a store, without an
 *       application registry and without a registered listener, the call throws
 *       {@link IllegalStateException} and changes and audits nothing - a forced logout that
 *       cannot take place must not look like one that did.</li>
 *   <li><strong>Nothing found:</strong> when the call ends, revokes and schedules no session -
 *       no session of the subject was found on this node, the store holds no active record of
 *       the subject in the tenant, no registry knew one - a warning with the key
 *       {@value #ALL_SESSIONS_NOTHING_ENDED} is logged, without the subject id. Sessions of
 *       other subjects, the caller's own included, do not count (RF01; until then any live
 *       session on this node suppressed the warning).</li>
 *   <li><strong>Restored sessions (SC097, since 00.87.00):</strong> a session this node
 *       restored from a persisted or replicated HTTP session after a restart or failover is not
 *       ended at once and not counted, but ended at its next checked request on this node;
 *       across nodes and for an immediate effect configure
 *       {@code .sessions(s -> s.storeBacked(...))}.</li>
 *   <li><strong>Store found nothing:</strong> when a session store is registered but holds no
 *       active record of the subject in the tenant, while sessions were ended otherwise - for
 *       instance on this node - a warning with the key
 *       {@value #ALL_SESSIONS_STORE_REVOKED_NOTHING} is logged, without the subject id: the
 *       subject's sessions on other nodes are not reached (RF01).</li>
 * </ol>
 *
 * <p><strong>Tenants (RF01, since 00.84.30).</strong> One instance serves every tenant through
 * {@link #logoutAllSessions(SubjectId, TenantId)}: the tenant travels with the call, nothing is
 * switched on the shared instance. {@link #logout(SubjectId, LogoutScope)} keeps its behaviour -
 * records of the tenant of {@link #useTenant(TenantId)}, live sessions of the subject id in
 * every tenant.
 *
 * <p>Audit trail of one session ended this way: {@code LogoutPerformed} for the logout (from
 * the store records or the application registry), and {@code SessionInvalidated} for the end
 * of a live session on this node - with the reason {@code Revoked} when it was reached through
 * its record, with {@code LogoutAllSessions} when it was reached through the resolver; a
 * session reached both ways can carry both. {@link SessionPolicy#onLogout(SessionContext)} is
 * not called for this scope.
 *
 * <p>The Vaadin static APIs are isolated behind {@link VaadinLogoutGateway}
 * so this service can be unit-tested without a Vaadin runtime.
 *
 * @param <U> subject type
 */
public final class VaadinLogoutService<U> implements LogoutService {

  /**
   * Publishes the {@code LogoutPerformed} of a session this service ended itself (SC088, since
   * 00.87.00): a failing audit sink is reported as {@code audit/sink-failure}, never propagated.
   */
  private static final SafeAuditPublisher AUDIT = new SafeAuditPublisher(VaadinLogoutService.class);

  /**
   * Key of the warning logged when a logout of all sessions of a subject ended, revoked and
   * scheduled no session (SB26) - for instance because the session store holds no active
   * record of the subject under the tenant of the call, and no session of the subject lives on
   * this node. Live sessions of other subjects, the caller's own included, do not prevent it
   * (RF01).
   *
   * @since 00.84.30
   */
  public static final String ALL_SESSIONS_NOTHING_ENDED = "logout/all-sessions-nothing-ended";

  /**
   * Key of the warning logged when a logout of all sessions of a subject found no active record
   * of the subject in the registered session store, although it ended sessions otherwise - the
   * subject's sessions on other nodes are not reached (RF01). Typical cause: the records are
   * kept under another tenant than the one the call used.
   *
   * @since 00.84.30
   */
  public static final String ALL_SESSIONS_STORE_REVOKED_NOTHING =
      "logout/all-sessions-store-revoked-nothing";

  /**
   * Log key of a step of the {@link LogoutScope#CurrentSession} teardown that failed; the
   * teardown went on (SC099).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String TEARDOWN_STEP_FAILED = "logout/teardown-step-failed";
  /**
   * Log key of a {@link LogoutScope#CurrentSession} logout that ran every step but in which at
   * least one failed; the line names the failed steps, the first failure is then rethrown
   * (SC099, decision SC099-D1).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String TEARDOWN_INCOMPLETE = "logout/teardown-incomplete";

  private static final String STEP_CORE_LOGOUT = "core-logout";
  private static final String STEP_DELETE_SUBJECT = "delete-subject";
  private static final String STEP_TOKEN_CREDENTIAL = "token-credential";
  private static final String STEP_FEDERATED_LOGIN = "federated-login";
  private static final String STEP_REDIRECT = "redirect";
  private static final String STEP_CLOSE_OTHER_UIS = "close-other-uis";
  private static final String STEP_CLOSE_VAADIN_SESSION = "close-vaadin-session";
  private static final String STEP_INVALIDATE_HTTP_SESSION = "invalidate-http-session";
  private static final String STEP_SESSION_POLICY = "session-policy";

  private final SubjectStore subjectStore;
  private final Class<U> subjectType;
  private final VaadinLogoutGateway gateway;
  private final SubjectClearingLogoutService<U> coreService;
  private final Supplier<String> targetRoute;
  private final boolean closeVaadinSessionOnLogout;
  private final boolean invalidateHttpSessionOnLogout;
  /** SB26: whether the application supplied the registry, so the core has sessions to enumerate. */
  private final boolean applicationRegistry;
  /** SB26: mirror of the core's listeners - whether one can end a session the service cannot. */
  private final List<LogoutListener> listeners = new CopyOnWriteArrayList<>();
  /** SB26: the core's audit sink - the resolved one, noting what the core audited. */
  private final CoreAuditSink coreAudit = new CoreAuditSink();
  private volatile TenantId tenant = TenantId.DEFAULT;

  /**
   * Convenience: full-invalidate logout (close VaadinSession + invalidate
   * HttpSession) targeting the login route below the context and servlet path of
   * the current request, {@link VaadinLoginRoute#loginLocation()} - for instance
   * {@code /app/login} (SL221, CWE-684, since 00.87.00; until 00.86.00
   * {@code "/" + JCustosServiceResolver.loginRouteName()}, which left the context
   * path out and sent an application deployed under {@code /app} to
   * {@code https://host/login}; JS-SEC-084 replaced a hard-coded {@code "/login"}).
   *
   * <p>{@link LogoutScope#AllSessionsOfSubject} ends the subject's sessions through
   * {@link VaadinSessionRevocation} - on this node with a registered
   * {@code SubjectIdResolver}, on every node with a registered session store; see the class
   * comment (SB26). The private registry of this constructor stays empty and is not
   * consulted.
   */
  public VaadinLogoutService(SubjectStore subjectStore, Class<U> subjectType) {
    this(subjectStore, subjectType, new DefaultVaadinLogoutGateway());
  }

  /**
   * Convenience constructor with a custom gateway: closes the Vaadin session,
   * invalidates the HTTP session and redirects to
   * {@link VaadinLoginRoute#loginLocation()}, resolved at logout time
   * (JS-SEC-084, CWE-684) - an application that configured
   * {@code .loginRoute("signin")} is sent there, not to a hard-coded
   * {@code /login}, and since 00.87.00 (SL221) below its context path and the
   * prefix of its Vaadin servlet, for instance {@code /app/signin}.
   *
   * <p>{@link LogoutScope#AllSessionsOfSubject}: as the two-argument constructor (SB26).
   *
   * @param subjectStore subject store to clear
   * @param subjectType  subject type
   * @param gateway      Vaadin gateway (redirect / session handling)
   * @since 00.84.00
   */
  public VaadinLogoutService(SubjectStore subjectStore, Class<U> subjectType,
                             VaadinLogoutGateway gateway) {
    this(subjectStore, subjectType, gateway,
        VaadinLoginRoute::loginLocation, true, true,
        new InMemorySubjectSessionRegistry(), false);
  }

  /**
   * Full constructor.
   *
   * @param subjectStore                  subject store to clear on
   *                                      {@link LogoutScope#CurrentSession}
   * @param subjectType                   subject type token
   * @param gateway                       Vaadin gateway (redirect /
   *                                      session-invalidate seam)
   * @param targetRoute                   location to redirect to after
   *                                      logout, handed to
   *                                      {@code Page.setLocation} unchanged:
   *                                      give it relative or with the context
   *                                      path ({@link VaadinLoginRoute#loginLocation()}
   *                                      resolves the login route) - a leading
   *                                      slash is resolved against the root of
   *                                      the host (SL221)
   * @param closeVaadinSessionOnLogout    if {@code true},
   *                                      {@link VaadinLogoutGateway#closeVaadinSession()}
   *                                      runs after subject removal
   * @param invalidateHttpSessionOnLogout if {@code true},
   *                                      {@link VaadinLogoutGateway#invalidateHttpSession()}
   *                                      runs after subject removal
   *
   * <p><strong>Keeping the session (SB63, CWE-613).</strong> With both flags
   * {@code false} the Vaadin session and the HTTP session survive the logout as
   * an anonymous session. Since 00.84.30 the other UIs of the session - other
   * tabs that may still show a restricted view - are closed through
   * {@link VaadinLogoutGateway#closeOtherUis(String)}; a custom gateway that does
   * not implement it leaves them open and operable without a subject. Session
   * attributes of the application survive. Prefer the default (both {@code true})
   * unless the application needs the session after the logout.
   *
   * <p>{@link LogoutScope#AllSessionsOfSubject}: as the two-argument constructor (SB26).
   */
  public VaadinLogoutService(
      SubjectStore subjectStore,
      Class<U> subjectType,
      VaadinLogoutGateway gateway,
      String targetRoute,
      boolean closeVaadinSessionOnLogout,
      boolean invalidateHttpSessionOnLogout) {
    this(subjectStore, subjectType, gateway, fixedRoute(targetRoute),
        closeVaadinSessionOnLogout, invalidateHttpSessionOnLogout,
        new InMemorySubjectSessionRegistry(), false);
  }

  /**
   * Full constructor with explicit {@link SubjectSessionRegistry}.
   *
   * @param subjectStore                  subject store to clear on
   *                                      {@link LogoutScope#CurrentSession}
   * @param subjectType                   subject type token
   * @param gateway                       Vaadin gateway
   * @param targetRoute                   location to redirect to after logout, handed to
   *                                      {@code Page.setLocation} unchanged (see above, SL221)
   * @param closeVaadinSessionOnLogout    close VaadinSession flag
   * @param invalidateHttpSessionOnLogout invalidate HttpSession flag
   * @param registry                      session registry used for
   *                                      {@link LogoutScope#AllSessionsOfSubject}
   *
   * <p><strong>Keeping the session (SB63, CWE-613).</strong> With both flags
   * {@code false} the Vaadin session and the HTTP session survive the logout as
   * an anonymous session. Since 00.84.30 the other UIs of the session - other
   * tabs that may still show a restricted view - are closed through
   * {@link VaadinLogoutGateway#closeOtherUis(String)}; a custom gateway that does
   * not implement it leaves them open and operable without a subject. Session
   * attributes of the application survive. Prefer the default (both {@code true})
   * unless the application needs the session after the logout.
   *
   * <p>{@link LogoutScope#AllSessionsOfSubject}: the sessions are ended as described in the
   * class comment, and {@code registry} is cleared and its sessions passed to the listeners as
   * before (SB26) - also when it is a {@code StoreBackedSubjectSessionRegistry} over the session
   * store registered with {@link VaadinSessionRevocation}. Since 00.84.30 the call throws
   * {@link IllegalStateException} only when nothing at all could end a session; a supplied
   * registry counts, so this constructor never throws there.
   */
  public VaadinLogoutService(
      SubjectStore subjectStore,
      Class<U> subjectType,
      VaadinLogoutGateway gateway,
      String targetRoute,
      boolean closeVaadinSessionOnLogout,
      boolean invalidateHttpSessionOnLogout,
      SubjectSessionRegistry registry) {
    this(subjectStore, subjectType, gateway, fixedRoute(targetRoute),
        closeVaadinSessionOnLogout, invalidateHttpSessionOnLogout, registry, true);
  }

  private static Supplier<String> fixedRoute(String targetRoute) {
    Objects.requireNonNull(targetRoute, "targetRoute");
    return () -> targetRoute;
  }

  private VaadinLogoutService(
      SubjectStore subjectStore,
      Class<U> subjectType,
      VaadinLogoutGateway gateway,
      Supplier<String> targetRoute,
      boolean closeVaadinSessionOnLogout,
      boolean invalidateHttpSessionOnLogout,
      SubjectSessionRegistry registry,
      boolean applicationRegistry) {
    this.subjectStore = Objects.requireNonNull(subjectStore, "subjectStore");
    this.subjectType = Objects.requireNonNull(subjectType, "subjectType");
    this.gateway = Objects.requireNonNull(gateway, "gateway");
    this.targetRoute = Objects.requireNonNull(targetRoute, "targetRoute");
    this.closeVaadinSessionOnLogout = closeVaadinSessionOnLogout;
    this.invalidateHttpSessionOnLogout = invalidateHttpSessionOnLogout;
    this.applicationRegistry = applicationRegistry;
    this.coreService = new SubjectClearingLogoutService<>(
        subjectStore, subjectType,
        Objects.requireNonNull(registry, "registry"),
        coreAudit);
  }

  /**
   * Sets the tenant whose session records {@link LogoutScope#AllSessionsOfSubject} revokes in
   * the registered session store; {@link TenantId#DEFAULT} until set (SB26). It is meant to be
   * set once, when the service is built. A multi-tenant application does not switch it before
   * each call - that is not thread-safe on a shared instance - but calls
   * {@link #logoutAllSessions(SubjectId, TenantId)} (RF01).
   *
   * @param tenant the tenant; {@code null} becomes {@link TenantId#DEFAULT}
   * @return this service
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public VaadinLogoutService<U> useTenant(TenantId tenant) {
    this.tenant = tenant == null ? TenantId.DEFAULT : tenant;
    return this;
  }

  /**
   * Makes a failure of a {@link LogoutListener} reach the caller (SC059, CWE-390, CWE-778):
   * passed on to the core service, see {@link SubjectClearingLogoutService#failClosed()}. The
   * teardown is unchanged - every session is still ended and every step runs; the
   * {@link IllegalStateException} with {@value SubjectClearingLogoutService#LISTENER_FAILED} is
   * thrown once the teardown is complete. On {@link LogoutScope#CurrentSession} the core runs
   * first, so its exception is the first failure: it is the one thrown, and failures of later
   * teardown steps are attached to it as suppressed. On {@link LogoutScope#AllSessionsOfSubject}
   * a failed lookup of the session records takes precedence; otherwise the core exception is
   * thrown after the records have been revoked. Meant to be called once, when the service is
   * built.
   *
   * @return this service
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public VaadinLogoutService<U> failClosed() {
    coreService.failClosed();
    return this;
  }

  /**
   * @return {@code true} when {@link #failClosed()} was called
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean failsClosed() {
    return coreService.failsClosed();
  }

  @Override
  public void logout(SubjectId subjectId, LogoutScope scope) {
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(scope, "scope");

    if (scope == LogoutScope.AllSessionsOfSubject) {
      // the live sessions of the subject id in every tenant, as before RF01 - never fewer
      logoutAllSessions(subjectId, tenant, null);
      return;
    }

    if (scope == LogoutScope.CurrentSession) {
      logoutCurrentSession(subjectId);
      return;
    }

    coreService.logout(subjectId, scope);
  }

  /**
   * SC099 (CWE-460, CWE-613; sibling of SA47): the teardown of the caller's session runs to the
   * end whatever one of its steps throws. Every step is guarded on its own, after the core
   * logout in a {@code finally}; the first failure is rethrown once the teardown is complete,
   * later ones are attached as suppressed. The Vaadin session is closed before the HTTP
   * session is invalidated, so an {@code invalidate()} that throws can no longer keep the
   * Vaadin session open, and {@code SessionInvalidated} is audited last - only once the
   * session was actually taken down.
   */
  private void logoutCurrentSession(SubjectId subjectId) {
    Optional<SessionContext<Object>> policyContext = sessionContextForPolicy();
    // RF02 (CWE-613): the proofs end with the login, before the subject is cleared - a session
    // kept open must not hand them to the next login of the same subject
    VaadinAuthenticationAssurance.forgetAtLogout();
    Teardown teardown = new Teardown();
    try {
      coreService.logout(subjectId, LogoutScope.CurrentSession);
    } catch (RuntimeException coreFailure) {
      teardown.failed(STEP_CORE_LOGOUT, coreFailure);
      // the subject goes in any case: the store once more, then the request-scoped binding
      teardown.step(STEP_DELETE_SUBJECT, () -> subjectStore.deleteCurrentSubject(subjectType));
      CurrentSubject.clear();
    } finally {
      teardown.step(STEP_TOKEN_CREDENTIAL, this::clearBoundTokenCredential);
      // SB82 (CWE-863): the facts of a federated login end with the login
      teardown.step(STEP_FEDERATED_LOGIN, VaadinFederatedLogin::clear);
      String[] route = new String[1];
      teardown.step(STEP_REDIRECT, () -> {
        route[0] = targetRoute.get();
        gateway.redirectTo(route[0]);
      });
      if (!closeVaadinSessionOnLogout) {
        // SB63 (CWE-613): the session lives on, so its other tabs must not keep their
        // restricted views operable without a subject
        teardown.step(STEP_CLOSE_OTHER_UIS, () -> gateway.closeOtherUis(route[0]));
      }
      if (closeVaadinSessionOnLogout) {
        teardown.step(STEP_CLOSE_VAADIN_SESSION, gateway::closeVaadinSession);
      }
      if (invalidateHttpSessionOnLogout) {
        teardown.step(STEP_INVALIDATE_HTTP_SESSION, gateway::invalidateHttpSession);
      }
      policyContext.ifPresent(this::notifySessionPolicyOnLogout);
      teardown.finish();
    }
  }

  /**
   * SC099: collects the failed steps of a {@link LogoutScope#CurrentSession} teardown. A failed
   * step is logged with its name and the class of the exception - never the message, which
   * can carry the redirect target or data of the application - and never with the subject id.
   */
  private static final class Teardown {
    private final List<String> failedSteps = new ArrayList<>();
    private RuntimeException first;

    void step(String name, Runnable action) {
      try {
        action.run();
      } catch (RuntimeException stepFailure) {
        failed(name, stepFailure);
      }
    }

    void failed(String name, RuntimeException failure) {
      HasLogger.staticLogger().warn("{}: the logout step {} failed ({}); the teardown goes on",
          TEARDOWN_STEP_FAILED, name, failure.getClass().getName());
      failedSteps.add(name);
      if (first == null) {
        first = failure;
      } else if (first != failure) {
        first.addSuppressed(failure);
      }
    }

    void finish() {
      if (first == null) {
        return;
      }
      HasLogger.staticLogger().warn("{}: the logout of the current session completed every"
          + " step, but these failed: {}", TEARDOWN_INCOMPLETE, failedSteps);
      throw first;
    }
  }

  /**
   * Performs the logout of {@code subjectId} of {@code tenant} (SL055):
   * {@link LogoutScope#AllSessionsOfSubject} is {@link #logoutAllSessions(SubjectId, TenantId)},
   * {@link LogoutScope#CurrentSession} is {@link #logout(SubjectId, LogoutScope)}.
   *
   * @param tenant    the tenant of the subject; non-null
   * @param subjectId the subject to log out; non-null
   * @param scope     the scope; non-null
   * @since 00.87.00
   */
  @Override
  @ExperimentalJCustosApi
  public void logout(TenantId tenant, SubjectId subjectId, LogoutScope scope) {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(scope, "scope");
    if (scope == LogoutScope.AllSessionsOfSubject) {
      logoutAllSessions(subjectId, tenant);
    } else {
      logout(subjectId, scope);
    }
  }

  /**
   * Logs the subject of one tenant out of all its sessions (RF01, CWE-613): as
   * {@link #logout(SubjectId, LogoutScope) logout(subjectId, AllSessionsOfSubject)}, described
   * in the class comment, with the tenant given per call instead of the one of
   * {@link #useTenant(TenantId)}. The records of the subject in {@code tenant} are revoked in
   * the registered session store, and on this node only the sessions whose bound subject the
   * {@code SubjectIdResolver} places in {@code tenant} end - {@code alice} of another tenant,
   * the caller included, keeps her session. When the resolver cannot name the tenant of a
   * session's subject, that session is ended all the same.
   *
   * <p>The tenant travels with the call, so one shared instance serves every tenant of a
   * multi-tenant application, from any thread.
   *
   * <p><strong>The application's registry is cleared for this tenant only (SL055, since
   * 00.87.00).</strong> Until 00.87.00 the core half cleared the application's
   * {@link SubjectSessionRegistry} through {@code clearAll(subjectId)} - with an
   * {@code InMemorySubjectSessionRegistry} shared by several tenants that ended the sessions of
   * the subject id in every tenant (CWE-668), with a {@code StoreBackedSubjectSessionRegistry}
   * those of the tenant it was built for, whatever {@code tenant} said. Now it calls
   * {@link SubjectSessionRegistry#clearAll(TenantId, SubjectId)}. Sessions registered without a
   * tenant are kept under the tenant the registry is bound to and are not reached for another
   * one; the registry logs a warning when it meets them. A registry that does not know tenants
   * refuses a tenant other than {@link TenantId#DEFAULT}: the store records are revoked and the
   * live sessions ended all the same, and the refusal is rethrown at the end.
   *
   * @param subjectId the subject to log out; non-null
   * @param tenant    the subject's tenant; non-null
   * @throws IllegalStateException as {@link #logout(SubjectId, LogoutScope)}: when nothing at
   *     all could end a session
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  public void logoutAllSessions(SubjectId subjectId, TenantId tenant) {
    Objects.requireNonNull(subjectId, "subjectId");
    Objects.requireNonNull(tenant, "tenant");
    logoutAllSessions(subjectId, tenant, tenant);
  }

  /**
   * SB26 (CWE-613, CWE-778): ends every session of the subject - on this node at once, on
   * every node through the store - or fails before changing anything.
   *
   * @param storeTenant the tenant whose records are revoked
   * @param liveTenant  the tenant whose live sessions on this node end; {@code null} for every
   *                    tenant
   */
  private void logoutAllSessions(SubjectId subjectId, TenantId storeTenant, TenantId liveTenant) {
    boolean resolver = VaadinSessionRevocation.subjectIdResolverAvailable();
    Optional<SessionStore> store = VaadinSessionRevocation.findSessionStore();
    boolean consultCore = applicationRegistry || !listeners.isEmpty();
    if (!resolver && store.isEmpty() && !consultCore) {
      throw new IllegalStateException("A logout of all sessions of a subject cannot take place:"
          + " no SubjectIdResolver identifies the subject's sessions on this node, no session"
          + " store is registered with VaadinSessionRevocation to revoke them on every node, and"
          + " neither a SubjectSessionRegistry nor a LogoutListener was supplied. Register a"
          + " SubjectIdResolver or configure .sessions(s -> s.storeBacked(...)).");
    }
    // The records are read before anything changes: an application registry over the same
    // store marks them REVOKED in the core call below, and they must still be ended here, on
    // every node, and their sessions passed to the listeners one by one.
    RuntimeException failure = null;
    List<SessionRecord> records = List.of();
    if (store.isPresent()) {
      try {
        records = activeRecords(store.get(), subjectId, storeTenant);
      } catch (RuntimeException lookupFailure) {
        failure = lookupFailure;
      }
    }
    // The caller's own session is part of "all sessions": it is sent to the target route, as
    // on CurrentSession - before it is closed, so the response still carries the redirect.
    boolean callerIsSubject = callerIsSubject(subjectId, records, liveTenant);
    if (callerIsSubject) {
      gateway.redirectTo(targetRoute.get());
    }
    // RF01: the sessions ended (or about to be), not the ones looked at
    int endedHere = resolver ? VaadinSessionRevocation.terminateAllOf(subjectId.value(), liveTenant) : 0;
    // SC059: filled while the core runs, so a core that throws after auditing (failClosed)
    // does not have its sessions audited twice below
    Set<String> auditedByCore = new HashSet<>();
    if (consultCore) {
      try {
        coreLogoutAll(subjectId, liveTenant, auditedByCore);
      } catch (RuntimeException coreFailure) {
        // SL055: a registry that cannot serve the tenant refuses; the records are revoked all
        // the same and the refusal is rethrown below
        if (failure == null) {
          failure = coreFailure;
        }
      }
    }
    RuntimeException revokeFailure = revokeRecords(records, subjectId, auditedByCore);
    if (failure == null) {
      failure = revokeFailure;
    }
    if (callerIsSubject) {
      // found through its record only: end it now, not when its request releases the lock, so
      // nothing later in this request runs with the subject
      endOwnSessionIfOpen();
    }
    if (endedHere == 0 && records.isEmpty() && auditedByCore.isEmpty() && failure == null) {
      // SB26: a forced logout that ended nothing must not pass in silence. Without the subject
      // id - it is personal data.
      HasLogger.staticLogger().warn("{}: a logout of all sessions of a subject ended no session:"
              + " no session of the subject was found on this node, the session store holds"
              + " no active record of the subject in tenant {}, and no SubjectSessionRegistry"
              + " knew a session; only the {} LogoutListener(s) can have ended one. If the"
              + " subject has sessions, check that they are recorded under this tenant and"
              + " subject id, or register a SubjectIdResolver. A session this node restored"
              + " from a persisted or replicated HTTP session ends at its next checked request"
              + " here (SC097); on other nodes only through REVOKED session records",
          ALL_SESSIONS_NOTHING_ENDED, storeTenant.value(), listeners.size());
    } else if (store.isPresent() && records.isEmpty() && failure == null) {
      // RF01 (CWE-778): sessions on this node ended, but the store - the only way to reach the
      // other nodes - had nothing of the subject in this tenant. Without the subject id.
      HasLogger.staticLogger().warn("{}: a logout of all sessions of a subject found no active"
              + " record of the subject in tenant {} of the session store; its sessions on other"
              + " nodes, if any, are not ended. Check the tenant the records are kept under, and"
              + " use logoutAllSessions(subjectId, tenant) for a tenant other than this one",
          ALL_SESSIONS_STORE_REVOKED_NOTHING, storeTenant.value());
    }
    if (failure != null) {
      throw failure;
    }
  }

  /** SB26: the active records of the subject in {@code storeTenant}. */
  private static List<SessionRecord> activeRecords(SessionStore store, SubjectId subjectId,
                                                   TenantId storeTenant) {
    return store.findBySubject(storeTenant, subjectId).stream()
        .filter(r -> r.status().isActive())
        .toList();
  }

  /**
   * SB26: the core half - the application's registry is cleared and its sessions passed to
   * the listeners. Adds to {@code audited} the references of the sessions the core audited a
   * {@code LogoutPerformed} for, so they are not audited twice. SL055: with a tenant, the
   * registry is cleared for that tenant only; {@code tenant == null} clears the tenant the
   * registry is bound to.
   */
  private void coreLogoutAll(SubjectId subjectId, TenantId tenant, Set<String> audited) {
    coreAudit.audited.set(audited);
    try {
      if (tenant == null) {
        coreService.logout(subjectId, LogoutScope.AllSessionsOfSubject);
      } else {
        coreService.logout(tenant, subjectId, LogoutScope.AllSessionsOfSubject);
      }
    } finally {
      coreAudit.audited.remove();
    }
  }

  /**
   * SB26: marks every record {@code REVOKED} - again, when the application registry already
   * did, which is harmless - ends its live session on this node and audits one
   * {@code LogoutPerformed} per record with its reference, unless the core audited it
   * already. A record whose revocation fails does not stop the others; the first failure is
   * returned to be rethrown.
   */
  private static RuntimeException revokeRecords(List<SessionRecord> records, SubjectId subjectId,
                                                Set<String> auditedByCore) {
    RuntimeException firstFailure = null;
    for (SessionRecord record : records) {
      try {
        VaadinSessionRevocation.revoke(record);
        String sessionId = record.sessionId().value();
        if (!auditedByCore.contains(SessionRef.of(sessionId))) {
          auditLogout(subjectId, sessionId);
        }
      } catch (RuntimeException failure) {
        if (firstFailure == null) {
          firstFailure = failure;
        }
      }
    }
    return firstFailure;
  }

  private static void endOwnSessionIfOpen() {
    VaadinSession own = VaadinSession.getCurrent();
    if (own != null && own.hasLock() && own.getState() == VaadinSessionState.OPEN) {
      VaadinSessionRevocation.endCurrentSession(VaadinSessionRevocation.REASON_LOGOUT_ALL_SESSIONS);
    }
  }

  /**
   * SB26: whether the session of the calling thread belongs to the subject logged out - RF01:
   * in {@code liveTenant}, when one is given.
   */
  private boolean callerIsSubject(SubjectId subjectId, List<SessionRecord> records,
                                  TenantId liveTenant) {
    try {
      Optional<U> current = subjectStore.currentSubject(subjectType);
      if (current.isPresent() && CurrentSubject.resolvedSubjectIdOf(current.get())
          .map(subjectId.value()::equals).orElse(false)
          && (liveTenant == null || mayBelongTo(current.get(), liveTenant))) {
        return true;
      }
      String ownSession = gateway.currentSessionId();
      if (ownSession == null || ownSession.isBlank() || records.isEmpty()) {
        return false;
      }
      String ownReference = SessionRef.of(ownSession);
      return records.stream()
          .anyMatch(r -> ownReference.equals(SessionRef.of(r.sessionId().value())));
    } catch (RuntimeException lookupFailure) {
      // the redirect is a courtesy for the caller; the sessions are ended regardless
      HasLogger.staticLogger().warn("Logout of all sessions: the caller's session could not be"
          + " matched ({}); it is not redirected", lookupFailure.getClass().getName());
      return false;
    }
  }

  /**
   * RF01: whether the registered {@code SubjectIdResolver} places {@code subject} in
   * {@code tenant}; a resolver that is missing, fails or names no tenant cannot rule it out.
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
      return true;
    }
  }

  private static void auditLogout(SubjectId subjectId, String sessionId) {
    // JS-SEC-117 (CWE-532): the reference, never the session id.
    // SC088 (CWE-778, CWE-390): never undo a revocation because the audit sink failed, but report
    // the lost event; the event and the sink are built and resolved inside the guard
    AUDIT.publish(null, () -> new LogoutPerformed(Instant.now(Clock.systemUTC()),
        subjectId.value(), SessionRef.ofNullable(sessionId), LogoutScope.AllSessionsOfSubject));
  }

  /** Test seam (SC088): the publisher of the {@code LogoutPerformed} of a session ended here. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }

  @Override
  public void addListener(LogoutListener listener) {
    coreService.addListener(listener);
    if (!listeners.contains(listener)) {
      listeners.add(listener);
    }
  }

  @Override
  public void removeListener(LogoutListener listener) {
    coreService.removeListener(listener);
    listeners.remove(listener);
  }

  /**
   * Best-effort notification of
   * {@link SessionPolicy#onLogout(SessionContext)} before the subject
   * is removed from the {@link SubjectStore}. The hook is purely
   * additive — it gives the policy a chance to emit a
   * {@code SESSION_INVALIDATED} audit event next to the core
   * {@code LOGOUT} audit. Failures are swallowed: a logout must never
   * be blocked because the policy or audit subsystem failed.
   */
  /**
   * R026: a {@link LogoutScope#CurrentSession} logout must also drop the bound
   * {@link TokenCredentialStore} credential (remember-me / propagation token).
   * Clearing the {@link SubjectStore} alone leaves a token credential in the
   * session that could silently re-authenticate the "logged-out" user on the
   * next request. Best-effort: a logout must never be blocked because the token
   * store is absent or its {@code clear()} failed.
   */
  private void clearBoundTokenCredential() {
    try {
      JCustosServiceResolver.findTokenCredentialStore()
          .ifPresent(TokenCredentialStore::clear);
    } catch (RuntimeException cleanupFailure) {
      // never block the logout flow - but say so (SC059, CWE-390): a token credential left
      // bound could sign the user in again. The class only; the message may carry the token.
      HasLogger.staticLogger().warn("{}: the logout step {} failed ({}); a bound token"
              + " credential may survive the logout", TEARDOWN_STEP_FAILED, STEP_TOKEN_CREDENTIAL,
          cleanupFailure.getClass().getName());
    }
  }

  /**
   * SC099: the context of the {@code SessionPolicy.onLogout} notification, taken before the
   * core logout clears the subject; the notification itself is sent once the teardown is
   * done. Empty when the context cannot be read: a logout must never be blocked because the
   * policy subsystem failed.
   */
  private Optional<SessionContext<Object>> sessionContextForPolicy() {
    try {
      Optional<U> currentSubject = subjectStore.currentSubject(subjectType);
      Instant now = Instant.now();
      // JS-SEC-084: carry the session so SessionInvalidated correlates with the login.
      // JS-SEC-117 (CWE-532, CWE-522): as its reference - the same value SessionCreated and
      // the login's rotation audit carry - never as the session cookie.
      return Optional.of(new SessionContext<>(currentSubject.orElse(null),
          SessionRef.ofNullable(gateway.currentSessionId()), now, now, null, Map.of()));
    } catch (RuntimeException readFailure) {
      HasLogger.staticLogger().warn("{}: the session of the logout could not be read for the"
          + " session policy ({})", TEARDOWN_STEP_FAILED, readFailure.getClass().getName());
      return Optional.empty();
    }
  }

  private void notifySessionPolicyOnLogout(SessionContext<Object> sessionContext) {
    try {
      SessionPolicy<Object> policy = JCustosServiceResolver.sessionPolicy();
      policy.onLogout(sessionContext);
    } catch (RuntimeException notifyFailure) {
      // never block the logout flow - but say so (SC059, CWE-390, CWE-778): the policy audits
      // SessionInvalidated. The class only.
      HasLogger.staticLogger().warn("{}: the logout step {} failed ({}); the session policy"
              + " was not told of the logout", TEARDOWN_STEP_FAILED, STEP_SESSION_POLICY,
          notifyFailure.getClass().getName());
    }
  }

  /**
   * SB26: the audit sink of the core service. Publishes to the sink resolved at publish time,
   * as the core does without one, and notes on the calling thread the references the core
   * audited a {@code LogoutPerformed} for - so a session ended through the application
   * registry and through the session store is audited once.
   */
  private static final class CoreAuditSink implements JCustosAuditService {
    private final ThreadLocal<Set<String>> audited = new ThreadLocal<>();

    @Override
    public void publish(AuditEvent event) {
      Set<String> seen = audited.get();
      if (seen != null && event instanceof LogoutPerformed logout && logout.sessionId() != null) {
        seen.add(logout.sessionId());
      }
      JCustosServiceResolver.securityAuditService().publish(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return JCustosServiceResolver.securityAuditService().query(query);
    }
  }
}
