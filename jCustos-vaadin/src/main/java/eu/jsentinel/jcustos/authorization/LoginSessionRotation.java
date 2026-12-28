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
package eu.jsentinel.jcustos.authorization;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.RateLimitedWarning;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.ObservableJCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionDecision;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.session.vaadin.VersionEnforcement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletRequest;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import com.vaadin.flow.server.communication.PushConnection;
import jakarta.servlet.http.HttpServletRequest;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * What every successful login in the Vaadin adapter owes the session it happens in
 * (JS-SEC-146, CWE-384): a new HTTP session id, the {@link SessionPolicy} notification, the
 * rotation audit and the security-version snapshot.
 *
 * <p>Until 00.84.00 this sequence was private code of {@link LoginView}. A login that did not
 * go through that form - the OAuth2 / OIDC callback above all - bound the subject into the
 * session the browser had arrived with and kept its id: session fixation. The sequence now
 * lives here; {@code LoginView} and {@code AbstractOAuth2CallbackView} both call it, and so
 * should every other place that binds a subject.
 *
 * <p>Call {@link #afterLogin(RotationHook)} <em>after</em> the subject was bound to the
 * {@link SubjectStore} and from the request thread of the login. The steps, in this order:
 * <ol>
 *   <li>The HTTP session id is rotated through {@code HttpServletRequest.changeSessionId()}:
 *       the servlet session object - and with it the {@link VaadinSession}, the bound subject
 *       and every other attribute - stays in place, only the id changes. Non-servlet
 *       transports fall back to {@link VaadinService#reinitializeSession(VaadinRequest)}.</li>
 *   <li>Every other UI of the session is closed and removed from it, after its push
 *       connection was disconnected, and the push connection of the current UI is
 *       disconnected as well (SB65, CWE-384). {@code changeSessionId()} keeps the session
 *       object, and a WebSocket push connection is bound to that object, not to the cookie:
 *       Atmosphere keeps the {@code HttpSession} of the handshake and resolves every later
 *       frame against it. A UI and a push connection opened with a planted pre-login session
 *       id would otherwise keep a working channel into the now authenticated session after
 *       the rotation. A removed UI answers each later client message with Vaadin's
 *       UI-not-found message; the browser of the current UI re-establishes its push
 *       connection with the new cookie by itself. No UI that existed before the login has a
 *       claim on the authenticated session - other tabs of the same browser session reload
 *       too. Before that, the old id is recorded as retired in the session, and the current
 *       UI gets a push connection that refuses a transport opened under it: a request that
 *       resolved the session under the old id before the rotation and waits for the session
 *       lock this login holds is refused by {@link RetiredSessionIdGuard} instead of creating
 *       a UI or attaching a push connection in the authenticated session.</li>
 *   <li>{@link SessionPolicy#onLogin(SessionContext)} observes the login with the id that
 *       lives on (JS-SEC-060) - as its {@link SessionRef reference}, so the
 *       {@code SessionCreated} event a policy emits never carries the session cookie
 *       (JS-SEC-117).</li>
 *   <li>A {@code SessionInvalidated} audit event is emitted for the reference of the
 *       <em>old</em> id, with the reason of an {@link SessionDecision.Invalidate Invalidate}
 *       decision or {@value #DEFAULT_REASON}. When the previous step removed other UIs, a
 *       second {@code SessionInvalidated} event for the same reference carries the reason
 *       {@value #REASON_PRE_LOGIN_UIS_DETACHED}, so a fixation attempt shows in the audit;
 *       the number of removed UIs is in {@link Outcome#detachedUis()} and in the log.</li>
 *   <li>The hook is told the old and the new id - the live ids, so it can match live
 *       sessions - and records keyed by the session id can follow (a {@code SessionStore}
 *       record, a {@code SubjectSessionRegistry} entry). Store them under
 *       {@code SessionRef.of(id)}, never under the id itself.</li>
 *   <li>The {@link JCustosVersion} snapshot is recorded in
 *       {@link VaadinJCustosVersionContext}, with the reference of the session id, when a
 *       {@link JCustosVersionStore} and a {@link SubjectIdResolver} are registered.</li>
 * </ol>
 *
 * <p>S5a (00.86.00, Architecture 6.10, CWE-384): right after the id changed - before the
 * policy, the audit and the hook - the session's authentication assurance follows the new id
 * through {@link VaadinAuthenticationAssurance#afterRotation(String, String, boolean)}: moved
 * when it belongs to the subject now bound, removed when it belongs to anybody else or the id
 * did not rotate. Without a configured assurance store the step does nothing.</p>
 *
 * <p>SB82 (CWE-863): before these steps, the facts of an earlier federated login
 * ({@link VaadinFederatedLogin}) are removed from the session, so a login by any other method
 * never inherits them. An OAuth2 / OIDC callback records the facts of its own login after this
 * sequence returned with a rotated id.</p>
 *
 * <p>S4a (00.86.00, CWE-384): before these steps, too, a login that waits for its second factor
 * ({@link SecondFactorLogin}) is removed from the session, so a login that completes by any
 * route - the OAuth2 callback, another tab - leaves no pending login behind that a second
 * factor could still complete. {@code SecondFactorLogin.complete(...)} binds the subject only
 * after the password and the second factor and calls this sequence then: the rotation of a
 * two-factor login happens once, after the second factor.</p>
 *
 * <p>Each step runs on its own (exit review XR09-2, CWE-384): the rotation comes first and
 * depends on nothing else - a {@link SessionPolicy} that cannot be resolved or whose
 * {@code onLogin} throws no longer prevents it, and the rotation audit and the hook run even
 * when the policy failed. A failure is logged with its exception class only, never with its
 * message, which may carry a session id (JS-SEC-117).
 *
 * <p>The method never throws. Its {@link Outcome} says whether the rotation succeeded, so the
 * caller decides what a failed rotation means. A rotation succeeded when the id really changed
 * <em>and</em> every other UI of the session was removed; a UI that could not be closed or
 * removed counts as a failed rotation (SB65), a push connection that could not be
 * disconnected does not, because a removed UI accepts no further client message. Both
 * callers of this release fail closed: when the session had an id and the rotation did not
 * succeed, {@code LoginView} and the OAuth2 callback undo the login and end the session with
 * the reason {@value #REASON_ROTATION_FAILED}.
 *
 * <p><strong>The security-version snapshot fails closed (SL212, since 00.87.00; CWE-636,
 * CWE-613, CWE-755).</strong> With a {@link JCustosVersionStore} and a {@link SubjectIdResolver}
 * registered, the snapshot is what the drift check compares; a session without one is never
 * checked. Until 00.87.00 an exception of the resolver, the store or the recording was logged
 * and the login stood - a later revocation of the account's rights never reached the session.
 * Now {@link #afterLogin(RotationHook, JCustosVersion)} ends the session in that case,
 * audits {@code SessionInvalidated} with {@value #REASON_SNAPSHOT_CAPTURE_FAILED} and reports
 * {@link SnapshotCapture#FAILED} in the {@link Outcome}; the login paths of this release refuse
 * the login then. Only without a store or without a resolver is a session without snapshot an
 * opt-out ({@link SnapshotCapture#NOT_CONFIGURED}).
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class LoginSessionRotation {

  /** Audit reason when the policy does not supply one. */
  public static final String DEFAULT_REASON = "RotationAfterLogin";

  /**
   * Audit reason of the {@code SessionInvalidated} event when a login is undone because the
   * session id could not be rotated after it (JS-SEC-146, XR09-2, CWE-384). Used by
   * {@code LoginView} and {@code AbstractOAuth2CallbackView}.
   *
   * @since 00.84.00
   */
  public static final String REASON_ROTATION_FAILED = "RotationAfterLoginFailed";

  /**
   * Audit reason of the {@code SessionInvalidated} event when a session is ended because its
   * security-version snapshot could not be captured while drift detection is configured (SL212,
   * CWE-636, CWE-613): at the login by {@link #afterLogin(RotationHook, JCustosVersion)}, later by
   * {@code JCustosVersionEnforcerListener} and {@code VaadinJCustosVersionChangeBridge} for a
   * session that has a subject but no snapshot.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_SNAPSHOT_CAPTURE_FAILED = "SnapshotCaptureFailed";

  /**
   * Audit reason of the additional {@code SessionInvalidated} event emitted when the rotation
   * after a login closed and removed UIs that existed in the session before the login (SB65,
   * CWE-384). Expected when the user had other tabs open in the same session; frequent
   * occurrences can point at session fixation attempts.
   *
   * @since 00.84.30
   */
  public static final String REASON_PRE_LOGIN_UIS_DETACHED = "PreLoginUisDetached";

  /**
   * JS-SEC-027: warns once (not per login) when a JCustosVersionStore is
   * registered but no SubjectIdResolver is resolvable, so drift detection is
   * silently inert.
   */
  private static final AtomicBoolean DRIFT_INERT_WARNED = new AtomicBoolean(false);

  /**
   * Publishes the {@code SessionInvalidated} of a retired pre-login session id (SC088, since
   * 00.87.00): a failing audit sink is reported as {@code audit/sink-failure}, never propagated.
   */
  private static final SafeAuditPublisher AUDIT = new SafeAuditPublisher(LoginSessionRotation.class);

  /**
   * SC057 (CWE-779): a resolver that answers no tenant for many subjects must not write one
   * line per login; the warning carries the number of occurrences instead.
   */
  private static final RateLimitedWarning TENANT_WARNINGS =
      new RateLimitedWarning(SafeAuditPublisher.WARNING_INTERVAL);

  /**
   * SB91: the beginning of the WARN line logged when a snapshot is captured on a service
   * without a registered {@code JCustosVersionEnforcerListener}.
   *
   * @since 00.85.00
   */
  public static final String ENFORCER_MISSING_WARNING = "JCustosVersion drift detection is inert: "
      + "a JCustosVersionStore is registered and a login snapshot is captured, but no "
      + "JCustosVersionEnforcerListener is registered on this VaadinService";

  /**
   * SB91: the beginning of the WARN line logged when an observable version store is registered
   * but no {@code VaadinJCustosVersionChangeBridge} on the service.
   *
   * @since 00.85.00
   */
  public static final String CHANGE_BRIDGE_MISSING_WARNING = "starter/version-change-bridge-skipped: "
      + "the registered JCustosVersionStore is an ObservableJCustosVersionStore, but no "
      + "VaadinJCustosVersionChangeBridge is registered on this VaadinService";

  private LoginSessionRotation() {
    throw new AssertionError("no instances");
  }

  /**
   * Receives the session ids of a rotation.
   *
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  @FunctionalInterface
  public interface RotationHook {

    /**
     * Called once after the id rotated, the policy observed the login and the rotation was
     * audited. Exceptions are logged and never block the login.
     *
     * <p>Both ids are live servlet session ids - session credentials (SC058, JS-SEC-117,
     * CWE-532): the hook gets them to re-key its own stores (for instance
     * {@code SessionStore.rekey}). Never log them; a log line takes
     * {@code SessionRef.of(id)}.
     *
     * @param previousSessionId the id before the rotation (may be {@code null} when the
     *                          transport exposed none); a credential, see above
     * @param currentSessionId  the surviving id; the value of the session cookie, see above
     */
    void onSessionRotated(String previousSessionId, String currentSessionId);
  }

  /**
   * What became of the security-version snapshot of a login (SL212).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public enum SnapshotCapture {
    /** The snapshot was recorded with the session. */
    CAPTURED,
    /**
     * No {@link JCustosVersionStore} or no {@link SubjectIdResolver} is registered: drift
     * detection is not in use, and the session has no snapshot by design.
     */
    NOT_CONFIGURED,
    /** No Vaadin session or no subject is bound: there is nothing to record. */
    NO_SUBJECT,
    /**
     * Store and resolver are registered, but the resolver, the store or the recording failed,
     * or the resolver returned no tenant for the subject (SC057).
     * {@link #afterLogin(RotationHook, JCustosVersion)} has ended the session.
     */
    FAILED
  }

  /**
   * What {@link #afterLogin(RotationHook)} did.
   *
   * @param sessionBound      {@code false} when no {@link VaadinSession} is bound to the
   *                          thread - nothing was done
   * @param rotated           {@code true} when the HTTP session id changed and every other
   *                          UI of the session was removed (SB65); {@code false} when the id
   *                          did not change or a UI that existed before the login could not
   *                          be removed
   * @param previousSessionId the id before the call; {@code null} without a session. A live
   *                          servlet session id - never log it (SC058, CWE-532)
   * @param currentSessionId  the id after the call; equals {@code previousSessionId} when
   *                          the id did not change. The value of the session cookie of the
   *                          user who just signed in - never log it (SC058, CWE-532);
   *                          {@link #toString()} prints the {@link SessionRef} of both ids
   * @param detachedUis       the number of UIs other than the current one that were closed
   *                          and removed from the session after the id changed (SB65, since
   *                          00.84.30); {@code 0} when the id did not change
   * @param snapshotCapture   what became of the security-version snapshot (SL212, since
   *                          00.87.00); {@link SnapshotCapture#FAILED} means the session has
   *                          been ended and the login must not stand
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public record Outcome(boolean sessionBound, boolean rotated,
                        String previousSessionId, String currentSessionId,
                        int detachedUis, SnapshotCapture snapshotCapture) {

    /**
     * @throws NullPointerException when {@code snapshotCapture} is {@code null}
     */
    public Outcome {
      Objects.requireNonNull(snapshotCapture, "snapshotCapture must not be null");
    }

    /**
     * The shape of 00.84.30 to 00.86.00: an outcome without a statement on the snapshot,
     * {@link SnapshotCapture#NOT_CONFIGURED}.
     *
     * @param sessionBound      see {@link #sessionBound()}
     * @param rotated           see {@link #rotated()}
     * @param previousSessionId see {@link #previousSessionId()}
     * @param currentSessionId  see {@link #currentSessionId()}
     * @param detachedUis       see {@link #detachedUis()}
     */
    public Outcome(boolean sessionBound, boolean rotated,
                   String previousSessionId, String currentSessionId, int detachedUis) {
      this(sessionBound, rotated, previousSessionId, currentSessionId, detachedUis,
          SnapshotCapture.NOT_CONFIGURED);
    }

    /**
     * The shape of 00.84.00: an outcome without removed UIs.
     *
     * @param sessionBound      see {@link #sessionBound()}
     * @param rotated           see {@link #rotated()}
     * @param previousSessionId see {@link #previousSessionId()}
     * @param currentSessionId  see {@link #currentSessionId()}
     */
    public Outcome(boolean sessionBound, boolean rotated,
                   String previousSessionId, String currentSessionId) {
      this(sessionBound, rotated, previousSessionId, currentSessionId, 0);
    }

    /**
     * @return {@code true} when the security-version snapshot could not be captured and the
     *     session has been ended (SL212): the caller refuses the login
     * @since 00.87.00
     */
    @ExperimentalJCustosApi
    public boolean snapshotCaptureFailed() {
      return snapshotCapture == SnapshotCapture.FAILED;
    }

    /**
     * The text form with the {@link SessionRef} of both ids instead of the ids (SC058,
     * JS-SEC-117, CWE-532). Until 00.87.00 the record default printed the live session ids, and
     * a log line such as {@code "session rotated: {}"} handed the session to every reader of
     * the log. The accessors still return the ids.
     *
     * @return {@code Outcome[sessionBound=..., rotated=..., previousSessionRef=...,
     *     currentSessionRef=..., detachedUis=..., snapshotCapture=...]}
     * @since 00.87.00
     */
    @Override
    public String toString() {
      // JS-SEC-117 (CWE-532): the ids are live session credentials; only their references print
      return "Outcome[sessionBound=" + sessionBound + ", rotated=" + rotated
          + ", previousSessionRef=" + SessionRef.ofNullable(previousSessionId)
          + ", currentSessionRef=" + SessionRef.ofNullable(currentSessionId)
          + ", detachedUis=" + detachedUis + ", snapshotCapture=" + snapshotCapture + "]";
    }
  }

  /**
   * Runs the post-login sequence without a hook.
   *
   * @return what was done
   */
  public static Outcome afterLogin() {
    return afterLogin(null);
  }

  /**
   * Runs the post-login sequence for the session bound to the current thread.
   *
   * @param hook receives the old and the new session id after a rotation; may be
   *             {@code null}
   * @return what was done; never {@code null}
   */
  public static Outcome afterLogin(RotationHook hook) {
    return afterLogin(hook, null);
  }

  /**
   * Runs the post-login sequence and records {@code expected} as the security-version snapshot
   * of the session (SC020, CWE-367, CWE-613).
   *
   * <p>The snapshot has to be the version the subject had <em>when its credentials were
   * verified</em>. {@link #afterLogin(RotationHook)} reads the version only now, at the end of
   * the login, so a password reset, a lockout or a revoked role between the check and this call
   * becomes part of the new session and is never seen as drift. A caller that read the version
   * earlier - {@link LoginView} right after {@link LoginView#checkCredentials()},
   * {@link SecondFactorLogin} when the password step ended, the OAuth2 callback right after
   * binding - passes it here. When the store holds a higher version by now, the first checked
   * request of the session ends it with {@code SessionStale}.
   *
   * <p>SL212 (CWE-636, CWE-613): when drift detection is configured and the snapshot cannot be
   * captured, the session is ended here - the assurance forgotten, the subject, the snapshot and
   * a bound token credential cleared, {@code SessionInvalidated} audited with
   * {@value #REASON_SNAPSHOT_CAPTURE_FAILED}, the Vaadin session closed and the HTTP session
   * invalidated - and the outcome reports {@link SnapshotCapture#FAILED}. The caller refuses
   * the login then; it does not end the session a second time.
   *
   * @param hook     receives the old and the new session id after a rotation; may be
   *                 {@code null}
   * @param expected the version read for the subject bound now, when its credentials were
   *                 verified; {@code null} reads the current version, as
   *                 {@link #afterLogin(RotationHook)} does
   * @return what was done; never {@code null}
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Outcome afterLogin(RotationHook hook, JCustosVersion expected) {
    // SB82 (CWE-863): every login starts without the facts of an earlier federated login
    VaadinFederatedLogin.clear();
    // S4a (CWE-384): a login that completes by any route ends a login waiting for its second
    // factor; SecondFactorLogin.complete has taken its own state before it gets here
    SecondFactorLogin.clear();
    Outcome outcome = rotateAndNotify(hook);
    SnapshotCapture capture = captureJCustosVersionSnapshot(expected);
    if (capture == SnapshotCapture.FAILED) {
      // SL212 (CWE-636, CWE-613): a session whose security version nobody can compare would keep
      // revoked rights until it ends - fail closed, as for a rotation that failed (XR09-D1)
      HasLogger.staticLogger().warn("Login refused: the security-version snapshot could not be "
          + "captured, so a later revocation of the account's rights would not reach the session; "
          + "the session is ended ({})", REASON_SNAPSHOT_CAPTURE_FAILED);
      VaadinAuthenticationAssurance.forgetCurrent();
      VaadinSessionRevocation.endCurrentSession(REASON_SNAPSHOT_CAPTURE_FAILED);
    }
    return new Outcome(outcome.sessionBound(), outcome.rotated(), outcome.previousSessionId(),
        outcome.currentSessionId(), outcome.detachedUis(), capture);
  }

  /**
   * SL212 (CWE-636, CWE-613): records the security-version snapshot of the session bound to the
   * current thread when it has none - the second chance of the drift check for a session whose
   * subject was bound without {@link #afterLogin(RotationHook, JCustosVersion)}, or whose
   * capture failed. The snapshot is the version the store holds now. The caller holds the
   * session lock. Called by {@code JCustosVersionEnforcerListener}, which ends the session on
   * {@link SnapshotCapture#FAILED}.
   *
   * <p>A session without a subject returns {@link SnapshotCapture#NO_SUBJECT} before the store
   * and the resolver are looked up, so a lookup that throws never ends an anonymous session.
   *
   * <p><strong>Limit:</strong> because the snapshot is the version of <em>now</em>, a revocation
   * that raised the version between the binding of the subject and this first checked request
   * becomes part of the snapshot and is not seen as drift. Only revocations after this capture
   * are enforced. Such a session used to pass for good, so this is no relaxation; a deployment
   * that must see the earlier revocation binds subjects through
   * {@link #afterLogin(RotationHook, JCustosVersion)} with the version read at the credential
   * check, or registers an {@code ObservableJCustosVersionStore} with the
   * {@code VaadinJCustosVersionChangeBridge}, which ends the sessions of the subject when the
   * version is raised.
   *
   * @return {@link SnapshotCapture#CAPTURED} when the session has a snapshot now - recorded here
   *     or before; {@link SnapshotCapture#NOT_CONFIGURED} without a store or a resolver;
   *     {@link SnapshotCapture#NO_SUBJECT} without a session or a bound subject;
   *     {@link SnapshotCapture#FAILED} when the resolver, the store or the recording failed
   *     (logged with the exception class)
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static SnapshotCapture captureMissingSnapshot() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return SnapshotCapture.NO_SUBJECT;
    }
    if (VaadinJCustosVersionContext.current(session).isPresent()) {
      return SnapshotCapture.CAPTURED;
    }
    // An anonymous session has nothing to compare: it must pass before any lookup, so a lookup
    // that throws (an ambiguous SubjectIdResolver registration) never ends a session that has
    // no subject - the public login page and its heartbeats stay usable.
    if (CurrentSubject.current().isEmpty()) {
      return SnapshotCapture.NO_SUBJECT;
    }
    try {
      if (JCustosServiceResolver.findJCustosVersionStore().isEmpty()
          || JCustosServiceResolver.findSubjectIdResolver().isEmpty()) {
        return SnapshotCapture.NOT_CONFIGURED;
      }
    } catch (RuntimeException lookupFailure) {
      HasLogger.staticLogger().warn("JCustosVersion snapshot capture failed: {}",
          lookupFailure.getClass().getName());
      return SnapshotCapture.FAILED;
    }
    return captureJCustosVersionSnapshot(null);
  }

  /**
   * The security version of the subject bound right now (SC020): what a login path reads when
   * the credentials were verified and passes to {@link #afterLogin(RotationHook, JCustosVersion)}
   * later.
   *
   * @return the version; empty without a {@code JCustosVersionStore}, without a
   *         {@code SubjectIdResolver}, without a bound subject, or when the store cannot be read
   *         (logged) - {@code afterLogin} then reads the version itself, as before 00.87.00
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static Optional<JCustosVersion> securityVersionOfBoundSubject() {
    return readVersionOfBoundSubject()
        .fold(reading -> reading.map(VersionReading::version), failure -> Optional.empty());
  }

  /**
   * SC020: the key and the version of a subject, read when its credentials were verified.
   *
   * @param key     the key the version was read under
   * @param version the version the store held
   */
  record VersionReading(JCustosVersionKey key, JCustosVersion version) {
    VersionReading {
      Objects.requireNonNull(key, "key must not be null");
      Objects.requireNonNull(version, "version must not be null");
    }
  }

  /** SC020: failure code of a version read whose store, resolver or key failed. */
  static final String VERSION_UNREADABLE = "login/version-unavailable";

  /** SC020: {@link #readVersionOf(Object)} for the subject bound right now. */
  static Result<Optional<VersionReading>, String> readVersionOfBoundSubject() {
    Optional<Object> subject = CurrentSubject.current();
    return subject.isEmpty() ? Result.success(Optional.empty()) : readVersionOf(subject.get());
  }

  /**
   * SC020: reads the security version of {@code subject} under the key the snapshot uses -
   * the registered resolver's tenant and id, never the identity-handle fallback.
   *
   * @return the reading; empty when drift detection is not configured (no store, no resolver);
   *         {@link #VERSION_UNREADABLE} when the resolver or the store failed, or the resolver
   *         returned no tenant (SC057)
   */
  static Result<Optional<VersionReading>, String> readVersionOf(Object subject) {
    Objects.requireNonNull(subject, "subject must not be null");
    try {
      Optional<JCustosVersionStore> store = JCustosServiceResolver.findJCustosVersionStore();
      Optional<SubjectIdResolver<Object>> resolver = JCustosServiceResolver.findSubjectIdResolver();
      if (store.isEmpty() || resolver.isEmpty()) {
        return Result.success(Optional.empty());
      }
      TenantId tenant = resolver.get().tenantFor(subject);
      if (tenant == null) {
        // SC057: never the version of (DEFAULT, subject) - that is another account's
        warnTenantUnresolved();
        return Result.failure(VERSION_UNREADABLE);
      }
      JCustosVersionKey key = new JCustosVersionKey(tenant, resolver.get().resolve(subject));
      JCustosVersion version = store.get().current(key);
      return Result.success(Optional.of(new VersionReading(key, version)));
    } catch (RuntimeException readFailure) {
      // the class only: the message may name the account
      HasLogger.staticLogger().warn("The security version of a login could not be read: {}",
          readFailure.getClass().getName());
      return Result.failure(VERSION_UNREADABLE);
    }
  }

  private static Outcome rotateAndNotify(RotationHook hook) {
    if (VaadinSession.getCurrent() == null) {
      return new Outcome(false, false, null, null);
    }
    // JS-SEC-003 / JS-SEC-060 / JS-SEC-146 / XR09-2 (CWE-384): rotate the HTTP session id on
    // every successful login, first and independently of everything else - until the exit
    // review a SessionPolicy that could not be resolved left the id unchanged - and before
    // the policy runs, so SessionCreated names the surviving id.
    String previousSessionId = currentSessionId();
    boolean idChanged = rotateSessionId(previousSessionId);
    String currentSessionId = idChanged ? currentSessionId() : previousSessionId;
    // SB65 (CWE-384): the session object survived the rotation, and with it every UI and push
    // connection opened under the old id. Only the UI of this login may live on.
    Detachment detachment = idChanged
        ? detachPreLoginUis(VaadinSession.getCurrent(), UI.getCurrent(), previousSessionId)
        : Detachment.NONE;
    // S5a (CWE-384): the assurance follows the id before the hook can record under the new one
    VaadinAuthenticationAssurance.RotationOutcome assurance =
        VaadinAuthenticationAssurance.afterRotation(previousSessionId, currentSessionId, idChanged);
    if (assurance == VaadinAuthenticationAssurance.RotationOutcome.DISCARDED_OTHER_SUBJECT
        || assurance == VaadinAuthenticationAssurance.RotationOutcome.DISCARDED_TARGET_OCCUPIED
        || assurance == VaadinAuthenticationAssurance.RotationOutcome.DISCARDED_AFTER_LOGOUT) {
      HasLogger.staticLogger().info("Login dropped the authentication assurance of the session: {}",
          assurance);
    }
    String reason = notifyPolicy();
    if (idChanged) {
      // XR09-2: audited and reported even when the policy failed
      auditRotation(previousSessionId, reason);
      if (detachment.detached() > 0) {
        auditRotation(previousSessionId, REASON_PRE_LOGIN_UIS_DETACHED);
      }
      notifySessionRotated(hook, previousSessionId, currentSessionId);
    }
    return new Outcome(true, idChanged && detachment.complete(), previousSessionId,
        currentSessionId, detachment.detached());
  }

  /**
   * What {@link #detachPreLoginUis(VaadinSession, UI)} achieved.
   *
   * @param detached the number of other UIs closed and removed
   * @param complete {@code false} when at least one other UI could not be removed, or the
   *                 retired id could not be recorded or the push connection of the current
   *                 UI not be guarded
   */
  private record Detachment(int detached, boolean complete) {
    private static final Detachment NONE = new Detachment(0, true);
  }

  /**
   * SB65 (CWE-384, CWE-613): records the retired id, closes and removes every UI of the session
   * other than {@code current}, each after its push connection was disconnected, disconnects
   * the push connection of {@code current} and gives it a connection that refuses a transport
   * opened under the retired id. A WebSocket push connection resolves every frame against the
   * {@code HttpSession} object of its handshake, which {@code changeSessionId()} keeps, so a UI
   * or socket opened under a planted pre-login id would otherwise act in the authenticated
   * session. The recorded id lets {@link RetiredSessionIdGuard} refuse the requests that
   * resolved the session under that id before the rotation and wait for the lock this login
   * holds. Runs in the request thread of the login, which holds the session lock already; the
   * lock is taken again (reentrant) for callers that do not.
   *
   * <p>A failed {@code disconnect()} is logged and tolerated - a removed UI accepts no further
   * client message, and removing it disables its push. A UI that cannot be closed or removed,
   * a retired id that cannot be recorded and a push connection of {@code current} that cannot
   * be guarded make the detachment incomplete, which the caller reports as a failed rotation.
   * Failures are logged with the exception class only (XR09-3, CWE-532).
   */
  private static Detachment detachPreLoginUis(VaadinSession session, UI current,
                                              String retiredSessionId) {
    if (session == null) {
      return Detachment.NONE;
    }
    int detached = 0;
    boolean complete = true;
    session.lock();
    try {
      // first, so that nothing below can be overtaken by a request waiting for this lock
      RetiredSessionIdGuard.retire(session, retiredSessionId, VaadinRequest.getCurrent());
      for (UI each : List.copyOf(session.getUIs())) {
        if (each == current) {
          continue;
        }
        disconnectPush(each);
        if (closeAndRemove(session, each)) {
          detached++;
        } else {
          complete = false;
        }
      }
      if (current != null) {
        // its socket, too, was opened under the old id and holds the handshake session object;
        // the browser reconnects with the rotated cookie - and a handshake made under the old
        // id, waiting for this lock, must not take its place
        disconnectPush(current);
        RetiredSessionIdGuard.guardPush(current);
      }
    } catch (RuntimeException detachFailure) {
      HasLogger.staticLogger().warn("Closing the pre-login UIs of the session after the login "
          + "failed: {}", detachFailure.getClass().getName());
      complete = false;
    } finally {
      session.unlock();
    }
    if (detached > 0) {
      HasLogger.staticLogger().info("Login closed {} UI(s) that existed in the session before "
          + "the login (other tabs, or a planted session).", detached);
    }
    return new Detachment(detached, complete);
  }

  private static void disconnectPush(UI ui) {
    try {
      PushConnection push = ui.getInternals().getPushConnection();
      if (push != null && push.isConnected()) {
        push.disconnect();
      }
    } catch (RuntimeException disconnectFailure) {
      // tolerated: removing the UI disables its push, and a removed UI is not found again
      HasLogger.staticLogger().warn("Disconnecting a push connection after the login failed: {}",
          disconnectFailure.getClass().getName());
    }
  }

  /**
   * @return {@code true} when {@code ui} was closed and is no longer part of {@code session};
   *     a UI whose {@code close()} fails is still removed, but reported as not detached
   */
  private static boolean closeAndRemove(VaadinSession session, UI ui) {
    AtomicBoolean closed = new AtomicBoolean(false);
    try {
      // VaadinSession.removeUI wants the removed UI as the current one
      ui.accessSynchronously(() -> {
        try {
          ui.close();
          closed.set(true);
        } finally {
          // removed even when close() failed, so no client message reaches it any more
          session.removeUI(ui);
        }
      });
    } catch (RuntimeException closeFailure) {
      HasLogger.staticLogger().warn("A UI that existed before the login could not be closed: {}",
          closeFailure.getClass().getName());
    }
    return closed.get() && session.getUIById(ui.getUIId()) != ui;
  }

  /**
   * Tells the {@link SessionPolicy} about the login, with the id that lives on.
   *
   * @return the audit reason of the rotation: the reason of an
   *     {@link SessionDecision.Invalidate Invalidate} decision, otherwise - also when the
   *     policy failed - {@value #DEFAULT_REASON}
   */
  private static String notifyPolicy() {
    try {
      SessionPolicy<Object> policy = JCustosServiceResolver.sessionPolicy();
      Optional<SessionContext<Object>> context = buildSessionContext();
      if (context.isEmpty()) {
        return DEFAULT_REASON;
      }
      // JS-SEC-117 (CWE-532, CWE-522): the policy sees the reference. It emits SessionCreated
      // from it, and a policy is no place for the session cookie.
      SessionDecision decision = policy.onLogin(withReference(context.get()));
      return decision instanceof SessionDecision.Invalidate invalidate
          ? invalidate.reason()
          : DEFAULT_REASON;
    } catch (RuntimeException policyFailure) {
      // XR09-3 (CWE-532): the class only - the message of a failure may name the session
      HasLogger.staticLogger().warn("SessionPolicy.onLogin notification failed: {}",
          policyFailure.getClass().getName());
      return DEFAULT_REASON;
    }
  }

  /**
   * Rotates the underlying HTTP session id while preserving the
   * {@link VaadinSession} (and therefore the just-bound subject). Standard
   * session-fixation mitigation: callers that pass credentials over a
   * pre-existing session id cannot replay the post-login session because
   * the id changes here.
   *
   * @return {@code true} when the id changed, {@code false} when no request is bound, the
   *         container refused or the transport cannot rotate (a WebSocket frame carries no
   *         {@code Set-Cookie}, so its request reports the old id again)
   */
  private static boolean rotateSessionId(String previousSessionId) {
    VaadinRequest request = VaadinRequest.getCurrent();
    if (request == null) {
      return false;
    }
    try {
      if (request instanceof VaadinServletRequest servletRequest) {
        HttpServletRequest http = servletRequest.getHttpServletRequest();
        http.changeSessionId();
      } else {
        // Non-servlet transport: the legacy path copies the attributes into a
        // fresh session. Deprecated for removal from Flow 25.4, kept only here.
        VaadinService.reinitializeSession(request);
      }
    } catch (RuntimeException rotationFailure) {
      // XR09-3 (CWE-532): the class only - a container's message can carry the session id
      HasLogger.staticLogger().warn("Session id rotation after login failed: {}",
          rotationFailure.getClass().getName());
      return false;
    }
    String currentSessionId = currentSessionId();
    if (currentSessionId != null && currentSessionId.equals(previousSessionId)) {
      // JS-SEC-146 (CWE-384): do not report a rotation that did not happen.
      HasLogger.staticLogger().warn("Session id rotation after login had no effect: the transport "
          + "of this request cannot change the session id (a login over a WebSocket-only push "
          + "channel keeps its pre-login id).");
      return false;
    }
    return true;
  }

  private static String currentSessionId() {
    try {
      VaadinSession vaadin = VaadinSession.getCurrent();
      WrappedSession wrapped = vaadin == null ? null : vaadin.getSession();
      return wrapped == null ? null : wrapped.getId();
    } catch (RuntimeException invalidated) {
      return null;
    }
  }

  private static void notifySessionRotated(RotationHook hook, String previousSessionId,
                                           String currentSessionId) {
    if (hook == null) {
      return;
    }
    try {
      hook.onSessionRotated(previousSessionId, currentSessionId);
    } catch (RuntimeException hookFailure) {
      // XR09-3 (CWE-532): the hook works with the live ids; its message may carry them
      HasLogger.staticLogger().warn("onSessionRotated hook failed: {}",
          hookFailure.getClass().getName());
    }
  }

  /**
   * JS-SEC-117 (CWE-532, CWE-522): the context a {@link SessionPolicy} observes carries the
   * reference of the session id; the live id stays inside this class and the hook.
   */
  static SessionContext<Object> withReference(SessionContext<Object> context) {
    return new SessionContext<>(context.subject(), SessionRef.ofNullable(context.sessionId()),
        context.createdAt(), context.lastActivity(), context.clientAddress(),
        context.attributes());
  }

  private static void auditRotation(String oldSessionId, String reason) {
    // JS-SEC-117: the retired id is still a credential until the container forgets it.
    // SC088 (CWE-778, CWE-390): never block login because the audit sink failed, but report the
    // lost event; the subject id, the event and the sink are resolved inside the guard
    AUDIT.publish(null, () -> new SessionInvalidated(
        Instant.now(),
        auditIdOf(CurrentSubject.current().orElse(null)),
        SessionRef.ofNullable(oldSessionId),
        reason == null ? DEFAULT_REASON : reason));
  }

  /** Test seam (SC088): the publisher of the rotation's {@code SessionInvalidated}. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }

  // Package-private for direct testing of the id-derivation (R14): the
  // auditRotation() path itself needs a live Vaadin session, so the
  // security-relevant logic — never leak subject.toString() — is unit-tested
  // in isolation (through LoginView.subjectIdOf, which delegates here).
  static String subjectIdOf(SessionContext<Object> context) {
    return auditIdOf(context.subject());
  }

  /**
   * R14 / JS-SEC-097 (CWE-532, CWE-1041): never {@code subject.toString()} - an application
   * user object commonly serialises an e-mail address, a hash or an internal id. The id is
   * {@link CurrentSubject#subjectIdOf(Object)}: the registered {@link SubjectIdResolver},
   * otherwise the identity handle, as navigation and session lifetime derive it. Until
   * 00.84.00 the rotation audit carried an empty id without a resolver. Empty only when no
   * subject is bound.
   */
  private static String auditIdOf(Object subject) {
    return subject == null ? "" : CurrentSubject.subjectIdOf(subject);
  }

  /**
   * Builds a {@link SessionContext} from the current Vaadin runtime —
   * subject (best-effort, looked up via the active
   * {@link SubjectStore} keyed on the application's subject type),
   * sessionId + createdAt from the {@link WrappedSession}, lastActivity
   * = createdAt for a fresh login, clientAddress from the
   * {@link VaadinRequest}.
   *
   * @return populated context, or empty when no Vaadin session is bound
   */
  private static Optional<SessionContext<Object>> buildSessionContext() {
    VaadinSession vaadin = VaadinSession.getCurrent();
    if (vaadin == null) {
      return Optional.empty();
    }
    WrappedSession wrapped = vaadin.getSession();
    Instant createdAt = wrapped == null
        ? Instant.now()
        : Instant.ofEpochMilli(wrapped.getCreationTime());
    String sessionId = wrapped == null ? null : wrapped.getId();
    // JS-SEC-061 (CWE-348): the client address comes from the registered
    // ClientAddressResolver, never from getRemoteAddr() directly, so a
    // reverse-proxy deployment cannot be keyed on a forgeable header.
    String clientAddress = VaadinClientAddress.current().orElse(null);
    Object subject = CurrentSubject.current().orElse(null);
    return Optional.of(new SessionContext<>(
        subject, sessionId, createdAt, createdAt, clientAddress, Map.of()));
  }

  /**
   * Phase 4c-Followup: capture of the
   * {@link JCustosVersion} snapshot into
   * {@link VaadinJCustosVersionContext} so the
   * {@code JCustosVersionEnforcerListener} can detect drift on
   * subsequent requests. Since 00.87.00 a failed capture is reported,
   * and the login fails closed (SL212).
   * <p>
   * Runs after the rotation so the recorded {@code sessionId}
   * matches the new servlet session. The capture is a strict
   * three-way no-op when any prerequisite is missing:
   * <ol>
   *   <li>No SPI-registered {@link JCustosVersionStore} (Phase 4a
   *       not wired) — skip.</li>
   *   <li>No SPI-registered {@link SubjectIdResolver} — the
   *       framework cannot derive a {@link SubjectId} from the
   *       application's typed user, so skip.</li>
   *   <li>No active Vaadin session / no current subject — skip.</li>
   * </ol>
   * With store and resolver in place, a service without a registered
   * {@code JCustosVersionEnforcerListener} ({@link VersionEnforcement}) is reported with a
   * WARN line once per service: the snapshot would never be compared (SB91). The login goes
   * on, and the snapshot is captured all the same.
   * A resolver whose {@code tenantFor} returns {@code null} is reported as
   * {@link SnapshotCapture#FAILED} as well, with the rate-limited warning
   * {@value JCustosVersionEnforcer#TENANT_UNRESOLVED} (SC057, since 00.87.00); until then the
   * snapshot was recorded under {@link TenantId#DEFAULT}, the version of another account.
   * An exception thrown by the resolver, the store, or
   * {@link VaadinJCustosVersionContext#record} is logged with its class - never its message,
   * which may name the account (SL210) - and reported as {@link SnapshotCapture#FAILED}; since
   * 00.87.00 the login then fails closed (SL212). Until then the exception was swallowed and
   * the session lived on without a snapshot, unchecked.
   * <p>
   * SC020 (CWE-367): with {@code expected} set the snapshot is that version, read when the
   * credentials were verified, not the version the store holds now; a change in between is
   * drift the next request finds.
   *
   * @param expected the version read when the credentials were verified; {@code null} reads
   *                 the current one
   * @return what became of the snapshot
   */
  private static SnapshotCapture captureJCustosVersionSnapshot(JCustosVersion expected) {
    try {
      Optional<JCustosVersionStore> storeOpt = JCustosServiceResolver.findJCustosVersionStore();
      if (storeOpt.isEmpty()) {
        return SnapshotCapture.NOT_CONFIGURED;
      }
      Optional<SubjectIdResolver<Object>> resolverOpt =
          JCustosServiceResolver.findSubjectIdResolver();
      if (resolverOpt.isEmpty()) {
        // JS-SEC-027 (CWE-636): a version store is registered but no
        // SubjectIdResolver — the snapshot is never captured, so the drift
        // enforcer no-ops on every navigation (mid-session revocation is silently
        // not enforced). Warn once so a manual-SPI integrator gets a runtime
        // signal (the DX bootstrap fails this as a STRICT/ERROR diagnostic).
        if (DRIFT_INERT_WARNED.compareAndSet(false, true)) {
          HasLogger.staticLogger().warn("JCustosVersion drift detection is inert: a JCustosVersionStore "
              + "is registered but no SubjectIdResolver is resolvable, so no login snapshot is "
              + "captured and mid-session role/permission revocation will not be enforced. "
              + "Register a SubjectIdResolver.");
        }
        return SnapshotCapture.NOT_CONFIGURED;
      }
      warnWhenNotEnforced(storeOpt.get());
      Object subject = CurrentSubject.current().orElse(null);
      if (subject == null) {
        return SnapshotCapture.NO_SUBJECT;
      }
      VaadinSession session = VaadinSession.getCurrent();
      if (session == null) {
        return SnapshotCapture.NO_SUBJECT;
      }
      SubjectIdResolver<Object> resolver = resolverOpt.get();
      SubjectId subjectId = resolver.resolve(subject);
      TenantId tenant = resolver.tenantFor(subject);
      if (tenant == null) {
        // SC057 (CWE-613, CWE-754): a snapshot under DEFAULT would follow the security version
        // of another account, and no snapshot at all would leave the session unchecked - the
        // login fails closed, as for a resolver that throws (SL212)
        warnTenantUnresolved();
        return SnapshotCapture.FAILED;
      }
      JCustosVersion snapshot = expected != null
          ? expected
          : storeOpt.get().current(new JCustosVersionKey(tenant, subjectId));
      WrappedSession wrapped = session.getSession();
      String sessionId = wrapped == null ? null : wrapped.getId();
      // JS-SEC-117: the snapshot's id only labels the SessionStale event of a drift.
      VaadinJCustosVersionContext.record(session, subjectId, tenant, snapshot,
          SessionRef.ofNullable(sessionId));
      return SnapshotCapture.CAPTURED;
    } catch (RuntimeException captureFailure) {
      // SL210 (XR09-3, CWE-532): the class only - the message of a resolver or a store may name
      // the subject or the tenant it was asked for
      HasLogger.staticLogger().warn("JCustosVersion snapshot capture failed: {}",
          captureFailure.getClass().getName());
      return SnapshotCapture.FAILED;
    }
  }

  /** SC057: rate-limited, without the subject id - it is personal data. */
  private static void warnTenantUnresolved() {
    TENANT_WARNINGS.occurred(count -> HasLogger.staticLogger().warn("{}: the SubjectIdResolver"
        + " returned no tenant for the subject of a login, so its security version cannot be"
        + " read; the login is refused ({} occurrence(s) so far). A multi-tenant resolver must"
        + " never return null from tenantFor", JCustosVersionEnforcer.TENANT_UNRESOLVED, count));
  }

  /**
   * SB91 (CWE-636, CWE-613): a store, a resolver and a snapshot look like a working check, but
   * without the enforcer listener nobody compares the snapshot - a revoked subject keeps its
   * session. Warns once per service; a service that cannot be determined is not judged.
   */
  private static void warnWhenNotEnforced(JCustosVersionStore store) {
    VaadinService service = VaadinService.getCurrent();
    if (service == null) {
      return;
    }
    WarnedOnService warned = service.getContext()
        .getAttribute(WarnedOnService.class, WarnedOnService::new);
    if (!VersionEnforcement.isRegistered(service)) {
      if (warned.enforcerMissing.compareAndSet(false, true)) {
        HasLogger.staticLogger().warn(ENFORCER_MISSING_WARNING + ", so mid-session revocation "
            + "will not be enforced. Call VaadinJCustosStarter.serviceInit(event, LoginView.class) "
            + "after the bootstrap, in the same VaadinServiceInitListener.");
      }
    } else if (store instanceof ObservableJCustosVersionStore
        && !VersionEnforcement.isChangeBridgeRegistered(service)
        && warned.changeBridgeMissing.compareAndSet(false, true)) {
      HasLogger.staticLogger().warn(CHANGE_BRIDGE_MISSING_WARNING + " (registered after "
          + "VaadinJCustosStarter.serviceInit(...) ran?); open sessions learn of a version change "
          + "with their next request only. Call VaadinJCustosStarter.serviceInit(...) after the "
          + "bootstrap.");
    }
  }

  /** The SB91 warnings already logged for one service. */
  private static final class WarnedOnService {
    private final AtomicBoolean enforcerMissing = new AtomicBoolean(false);
    private final AtomicBoolean changeBridgeMissing = new AtomicBoolean(false);
  }
}
