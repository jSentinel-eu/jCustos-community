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
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation.SnapshotCapture;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer.EnforcementOutcome;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterListener;
import com.vaadin.flow.router.ListenerPriority;
import com.vaadin.flow.server.RequestHandler;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.UIInitListener;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinRequestInterceptor;
import com.vaadin.flow.server.VaadinResponse;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.shared.Registration;

import java.io.IOException;
import java.io.Serial;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * Vaadin adapter for {@link JCustosVersionEnforcer}.
 * <p>
 * Registered ahead of {@code AuthorizationListener} (priority
 * {@code Integer.MAX_VALUE}) so a drifted session is refused
 * before any annotation evaluation runs. Reads the per-session
 * snapshot from {@link VaadinJCustosVersionContext}.
 *
 * <p><strong>A session without a snapshot (SL212, since 00.87.00; CWE-636, CWE-613).</strong>
 * Until 00.87.00 such a session passed every check untouched - also when its snapshot was
 * missing only because the store or the {@code SubjectIdResolver} failed at the login, so a
 * later revocation of the account's rights never reached it. Now the check records the
 * missing snapshot through {@code LoginSessionRotation.captureMissingSnapshot()} when a
 * {@code JCustosVersionStore} and a {@code SubjectIdResolver} are registered and a subject is
 * bound; when that fails as well, it audits {@code SessionInvalidated} with
 * {@code LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED} and ends the session as on a
 * drift. Without a registered store or resolver, or without a subject, a session without a
 * snapshot still passes: drift detection is not in use.
 *
 * <p>On drift during a navigation:
 * <ol>
 *   <li>{@link JCustosVersionEnforcer#enforce enforce} publishes
 *       a {@code SessionStale} audit event.</li>
 *   <li>The cached subject is dropped from the {@code SubjectStore} so the
 *       next navigation is evaluated as unauthenticated — revocation is
 *       actually enforced, not just deflected once (JS-SEC-002 / CWE-613).</li>
 *   <li>The recorded snapshot is cleared from the session, and a bound token
 *       credential is dropped as on the other paths (exit review RF20,
 *       CWE-613).</li>
 *   <li>The Vaadin session is closed and the HTTP session invalidated, as on
 *       a client message (SB63, CWE-613): a drifted session does not live on
 *       as an anonymous one in which the other tabs keep their restricted
 *       views. Vaadin destroys it when the navigating request ends; the next
 *       request of every other tab receives session-expired. Until 00.84.30
 *       the session stayed open on the login view.</li>
 *   <li>{@code BeforeEnterEvent#rerouteTo} sends the user to the
 *       supplied target — typically the login view, which the navigating
 *       request still renders.</li>
 * </ol>
 *
 * <p>On drift during a client message (a UIDL request, or a message that arrives through
 * the push channel with {@code Transport.WEBSOCKET}) the subject, the snapshot and a bound
 * token credential are dropped, the Vaadin session is closed, the HTTP session invalidated
 * and the message is <em>not</em> executed: the client receives Vaadin's session-expired
 * message (JS-SEC-155, CWE-613). A download, an upload or a {@code StreamResource} request of
 * a drifted session is ended the same way and answered with {@code 403} instead of being
 * served (exit review XR03). A heartbeat is checked as well and answered with {@code 403}
 * (SL211, since 00.87.00), so a tab that only receives server push learns of a drift at the
 * latest one heartbeat interval later. Page loads and static resources are not checked.
 * A check that throws stops an XHR request through Vaadin's error handling; on the push
 * channel it ends the session, because the push handler would execute the message
 * otherwise (exit review XR05).
 *
 * <p><strong>Registration.</strong> {@link #register(ServiceInitEvent)} wires all three
 * entry points. Applications that register by hand need the navigation listener on every
 * UI, {@code ServiceInitEvent.addRequestHandler(listener)} and
 * {@code ServiceInitEvent.addVaadinRequestInterceptor(listener)}; without the interceptor
 * a WebSocket-only push transport is checked on navigation only. They also call
 * {@link VersionEnforcement#markRegistered(com.vaadin.flow.server.VaadinService)}:
 * {@link #register(ServiceInitEvent)} sets that mark, and without it the login and the
 * diagnostics report the version store as not enforced (SB91).
 *
 * <p><strong>Serialisation (ER42, CWE-579).</strong> The listener itself is not serialisable -
 * its enforcer is not. {@link #register(ServiceInitEvent)} therefore attaches a small,
 * serialisable navigation check to every UI instead of the listener, and a UI serialised with
 * its session finds the listener of the node it is deserialised on again. An application that
 * attaches the listener itself to a UI cannot serialise that UI; it registers through
 * {@link #register(ServiceInitEvent)} instead.
 *
 * <p><strong>Enforcer resolved per request.</strong> {@link #resolvingPerRequest} builds a
 * listener that asks a supplier for the enforcer whenever a session with a recorded snapshot
 * is checked, instead of taking it at construction. The starter uses it, so the check works
 * however {@code VaadinJCustosStarter.serviceInit(...)} and the bootstrap that registers the
 * version store are ordered (SB91). Without an enforcer the check passes the request.
 *
 * <p>The target route is supplied as a {@code Class<?>} so apps
 * keep type-safety with their {@code LoginView} subclass and so
 * the listener stays adapter-internal — there is no global
 * configuration of "the login route" here.
 */
@ExperimentalJCustosApi
@ListenerPriority(Integer.MAX_VALUE)
public final class JCustosVersionEnforcerListener
    implements BeforeEnterListener, RequestHandler, VaadinRequestInterceptor, HasLogger {

  private final Supplier<Optional<JCustosVersionEnforcer>> enforcer;
  private final Class<? extends Component> rerouteTargetOnStale;

  /**
   * @param enforcer              the adapter-neutral enforcer; non-null
   * @param rerouteTargetOnStale  navigation target for drifted sessions;
   *                              non-null. Typically the application's
   *                              {@code LoginView} subclass
   */
  public JCustosVersionEnforcerListener(JCustosVersionEnforcer enforcer,
                                         Class<? extends Component> rerouteTargetOnStale) {
    this(fixed(requireNonNull(enforcer, "enforcer must not be null")), rerouteTargetOnStale);
  }

  private JCustosVersionEnforcerListener(Supplier<Optional<JCustosVersionEnforcer>> enforcer,
                                         Class<? extends Component> rerouteTargetOnStale) {
    this.enforcer = enforcer;
    this.rerouteTargetOnStale = requireNonNull(rerouteTargetOnStale,
        "rerouteTargetOnStale must not be null");
  }

  /**
   * A listener that resolves its enforcer per check (SB91): {@code enforcer} is asked whenever
   * a session with a recorded snapshot is checked, so a version store registered after the
   * listener is still enforced. While the supplier returns empty the check passes the request,
   * as it does for a session without a snapshot. A supplier that throws is treated as a
   * failed check - see the class description.
   *
   * @param enforcer             supplies the enforcer of the moment, or empty while no
   *                             version store is registered; non-null, must not return
   *                             {@code null}
   * @param rerouteTargetOnStale navigation target for drifted sessions; non-null
   * @return the listener; register it with {@link #register(ServiceInitEvent)}
   * @since 00.85.00
   */
  public static JCustosVersionEnforcerListener resolvingPerRequest(
      Supplier<Optional<JCustosVersionEnforcer>> enforcer,
      Class<? extends Component> rerouteTargetOnStale) {
    return new JCustosVersionEnforcerListener(
        requireNonNull(enforcer, "enforcer must not be null"), rerouteTargetOnStale);
  }

  private static Supplier<Optional<JCustosVersionEnforcer>> fixed(JCustosVersionEnforcer enforcer) {
    Optional<JCustosVersionEnforcer> always = Optional.of(enforcer);
    return () -> always;
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    Optional<VaadinJCustosVersionContext.Snapshot> snapshotOpt =
        VaadinJCustosVersionContext.current();
    if (snapshotOpt.isEmpty()) {
      VaadinSession session = VaadinSession.getCurrent();
      if (endsWithoutSnapshot(session)) {
        SessionTermination.closeAndInvalidate(session);
        event.rerouteTo(rerouteTargetOnStale);
      }
      return;
    }
    Optional<JCustosVersionEnforcer> currentEnforcer = enforcer.get();
    if (currentEnforcer.isEmpty()) {
      return;
    }
    VaadinJCustosVersionContext.Snapshot snapshot = snapshotOpt.get();
    String route = event.getNavigationTarget() == null
        ? null
        : event.getNavigationTarget().getName();
    EnforcementOutcome outcome = currentEnforcer.get().enforce(
        snapshot.subjectId(),
        snapshot.tenant(),
        snapshot.snapshot(),
        // JS-SEC-117: SessionStale carries the reference, also for a snapshot an
        // application recorded with the raw id
        SessionRef.ofNullable(snapshot.sessionId()),
        route);
    if (outcome instanceof EnforcementOutcome.SessionStale) {
      // JS-SEC-002 (CWE-613): drop the cached subject so the very next
      // navigation is evaluated as unauthenticated. Clearing only the version
      // snapshot left the revoked subject bound and authoritative — the
      // enforcer then no-op'd (snapshot gone) and the AuthorizationListener
      // granted against the stale subject, so revocation was never enforced
      // beyond the single reroute.
      // JS-SEC-097: best effort through the shared facade; a failure never blocks the reroute.
      // RF20 (CWE-613): the bound token credential goes as well - the UIDL, push and bridge
      // paths dropped it, this one kept it.
      // SB63 (CWE-613): the title of JS-SEC-002 already asked for the session to be
      // invalidated. Dropping only the identity left the session open as an anonymous one;
      // with the snapshot gone no later check found the drift again, and another tab of the
      // session kept its restricted view operable. The session is closed and invalidated,
      // as the request handler does.
      SessionTermination.endOnNavigation(VaadinSession.getCurrent());
      event.rerouteTo(rerouteTargetOnStale);
    }
  }

  /**
   * Wires the listener into a service: the navigation listener on every UI, the request
   * handler for UIDL requests and the request interceptor for messages that arrive through
   * the push channel (JS-SEC-155). Marks the service through
   * {@link VersionEnforcement#markRegistered(com.vaadin.flow.server.VaadinService)}, so the
   * login and the diagnostics know that the version store is enforced (SB91).
   *
   * @param event the service-init event of the application's {@code VaadinServiceInitListener}
   * @since 00.84.00
   */
  public void register(ServiceInitEvent event) {
    requireNonNull(event, "event must not be null");
    event.addRequestHandler(this);
    event.addVaadinRequestInterceptor(this);
    // ER42 (CWE-579): the UI holds a serialisable check, not this instance - its enforcer
    // supplier cannot be serialised, and the UI travels with the session
    VersionEnforcement.addListener(event.getSource(), this);
    event.getSource().addUIInitListener((UIInitListener) uiInit -> {
      UI ui = uiInit.getUI();
      Registration registration = ui.addBeforeEnterListener(new NavigationCheck(this));
      ui.addDetachListener(detach -> registration.remove());
    });
    VersionEnforcement.markRegistered(event.getSource());
  }

  /**
   * ER42 (CWE-579): the navigation check that {@link #register(ServiceInitEvent)} attaches to
   * every UI. The UI is serialised with the Vaadin session when the container persists or
   * replicates it; the listener cannot be, because its enforcer and the supplier of the
   * enforcer are not serialisable. The check holds the listener only transiently. After
   * deserialisation it finds the listeners registered on the current {@code VaadinService}
   * through {@link VersionEnforcement} and runs each of them, so the drift check on navigation
   * stays in force on the node the session moved to. A node on which no listener is registered
   * checks nothing - as its request handlers and interceptors do - and says so once in the log;
   * the diagnostics report such a node as {@code vaadin/version-enforcer-missing}.
   * <p>
   * Carries the priority of the listener, so it still runs ahead of the
   * {@code AuthorizationListener}.
   */
  @ListenerPriority(Integer.MAX_VALUE)
  static final class NavigationCheck implements BeforeEnterListener {

    @Serial
    private static final long serialVersionUID = 1L;

    private static final AtomicBoolean NO_LISTENER_WARNED = new AtomicBoolean(false);

    private transient JCustosVersionEnforcerListener listener;

    NavigationCheck(JCustosVersionEnforcerListener listener) {
      this.listener = requireNonNull(listener, "listener must not be null");
    }

    @Override
    public void beforeEnter(BeforeEnterEvent event) {
      JCustosVersionEnforcerListener attached = listener;
      if (attached != null) {
        attached.beforeEnter(event);
        return;
      }
      VaadinService service = VaadinService.getCurrent();
      List<JCustosVersionEnforcerListener> registered =
          service == null ? List.of() : VersionEnforcement.listeners(service);
      if (registered.isEmpty()) {
        if (NO_LISTENER_WARNED.compareAndSet(false, true)) {
          HasLogger.staticLogger().warn("A deserialised UI found no JCustosVersionEnforcerListener "
              + "registered on this VaadinService - the security version is not checked on "
              + "navigation. Register the listener with register(event) on every node.");
        }
        return;
      }
      for (JCustosVersionEnforcerListener each : registered) {
        each.beforeEnter(event);
      }
    }
  }

  /**
   * JS-SEC-082 / JS-SEC-155 / XR03 (CWE-613, CWE-667): drift enforcement per request. A
   * session whose roles were revoked kept working inside the current view because only
   * navigations were checked, and kept downloading and uploading because only UIDL requests
   * were. Applications register the same instance through
   * {@code ServiceInitEvent.addRequestHandler(listener)}; the handler then runs ahead of the
   * framework handlers. Vaadin calls it <em>without</em> the session lock, so it takes the
   * lock for the check. On drift it drops the subject, clears the snapshot, closes the
   * Vaadin session, invalidates the HTTP session and <em>consumes</em> the request: a client
   * message is answered with Vaadin's session-expired message and its RPC invocations are
   * never executed; a download or upload is answered with {@code 403} and never served.
   *
   * @return {@code true} when the session was ended and the request answered
   * @since 00.84.00
   */
  @Override
  public boolean handleRequest(VaadinSession session, VaadinRequest request, VaadinResponse response)
      throws IOException {
    if (session == null || !SessionTermination.isCheckedRequest(request)) {
      return false;
    }
    boolean ended = SessionTermination.underLock(session, Boolean.FALSE, locked -> {
      boolean stale = dropIdentityIfStale(locked);
      if (stale) {
        SessionTermination.closeInvalidateAndDestroy(locked);
      }
      return stale;
    });
    if (!ended) {
      return false;
    }
    SessionTermination.answerEnded(request, response);
    return true;
  }

  /**
   * JS-SEC-155 (CWE-613): drift enforcement for client messages that arrive through the push
   * channel ({@code Transport.WEBSOCKET}); these never reach a request handler. The session
   * is ended before Vaadin's push handler looks it up, so the message is not executed. A
   * check that fails with an exception ends the session the same way (exit review XR05).
   *
   * @since 00.84.00
   */
  @Override
  public void requestStart(VaadinRequest request, VaadinResponse response) {
    Optional<VaadinSession> pushSession;
    try {
      if (request == null || !SessionTermination.isPushMessage(request)) {
        return;
      }
      pushSession = SessionTermination.sessionOf(request);
    } catch (RuntimeException unreadableRequest) {
      logger().warn("Security-version check for a push message skipped, the request could not be "
          + "read: {}", unreadableRequest.getClass().getName());
      return;
    }
    pushSession.ifPresent(session -> {
      try {
        SessionTermination.underLock(session, Boolean.FALSE, locked -> {
          boolean stale = dropIdentityIfStale(locked);
          if (stale) {
            // the request will end without a session, so nobody else destroys this one
            SessionTermination.closeInvalidateAndDestroy(locked);
          }
          return stale;
        });
      } catch (RuntimeException checkFailure) {
        // XR05 (CWE-636): fail closed, as the XHR path does
        logger().warn("Security-version check for a push message failed ({}); the session is ended",
            checkFailure.getClass().getName());
        SessionTermination.endAfterFailedCheck(session);
      }
    });
  }

  @Override
  public void handleException(VaadinRequest request, VaadinResponse response,
                              VaadinSession vaadinSession, Exception t) {
    // nothing to add - the framework reports the failure
  }

  @Override
  public void requestEnd(VaadinRequest request, VaadinResponse response, VaadinSession session) {
    // nothing to release - the check holds the session lock only while it runs
  }

  /**
   * SL212 (CWE-636, CWE-613): for the locked, current session without a snapshot - records the
   * missing snapshot, or, when that fails while drift detection is configured, audits the end
   * and clears the identity. The caller closes the session then.
   *
   * @return {@code true} when the session must be ended
   */
  private boolean endsWithoutSnapshot(VaadinSession session) {
    if (session == null
        || LoginSessionRotation.captureMissingSnapshot() != SnapshotCapture.FAILED) {
      return false;
    }
    logger().warn("Security-version check: the session has a subject but no snapshot, and none "
        + "could be captured; the session is ended ({})",
        LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED);
    VaadinSessionRevocation.auditInvalidated(session,
        LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED);
    SessionTermination.clearIdentity(session);
    return true;
  }

  /** Drops the identity of the locked, current session when its snapshot drifted. */
  private boolean dropIdentityIfStale(VaadinSession session) {
    Optional<VaadinJCustosVersionContext.Snapshot> snapshotOpt =
        VaadinJCustosVersionContext.current(session);
    if (snapshotOpt.isEmpty()) {
      return endsWithoutSnapshot(session);
    }
    Optional<JCustosVersionEnforcer> currentEnforcer = enforcer.get();
    if (currentEnforcer.isEmpty()) {
      return false;
    }
    VaadinJCustosVersionContext.Snapshot snapshot = snapshotOpt.get();
    EnforcementOutcome outcome = currentEnforcer.get().enforce(
        snapshot.subjectId(),
        snapshot.tenant(),
        snapshot.snapshot(),
        // JS-SEC-117: SessionStale carries the reference, also for a snapshot an
        // application recorded with the raw id
        SessionRef.ofNullable(snapshot.sessionId()),
        null);
    if (!(outcome instanceof EnforcementOutcome.SessionStale)) {
      return false;
    }
    SessionTermination.clearIdentity(session);
    return true;
  }
}
