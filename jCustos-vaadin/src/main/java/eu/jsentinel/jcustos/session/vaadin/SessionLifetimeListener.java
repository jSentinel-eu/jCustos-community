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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginListener;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicies;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.PushConfiguration;
import com.vaadin.flow.dom.DomEvent;
import com.vaadin.flow.dom.Element;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterListener;
import com.vaadin.flow.router.ListenerPriority;
import com.vaadin.flow.router.NavigationTrigger;
import com.vaadin.flow.server.RequestHandler;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.UIInitEvent;
import com.vaadin.flow.server.UIInitListener;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinRequestInterceptor;
import com.vaadin.flow.server.VaadinResponse;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServiceInitListener;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import com.vaadin.flow.shared.Registration;
import com.vaadin.flow.shared.ui.Transport;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OptionalDataException;
import java.io.Serial;
import java.io.Serializable;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Enforces the {@link SessionPolicy} lifetime (idle timeout, absolute lifetime) and the
 * revocation state of a session on every way a client reaches the server:
 *
 * <ul>
 *   <li>as a {@link BeforeEnterListener} on every navigation - this covers page loads;</li>
 *   <li>as a {@link RequestHandler} on every UIDL request sent over XHR - button clicks,
 *       grid paging, {@code @ClientCallable} (JS-SEC-082, CWE-613) - and on every download,
 *       upload and {@code StreamResource} request ({@code DownloadHandler},
 *       {@code UploadHandler}, {@code StreamResource}, {@code StreamReceiver}; exit review
 *       XR03) - and on every heartbeat (SL211, since 00.87.00), so a view that only receives
 *       server push still ends at its idle timeout or absolute lifetime, at the latest one
 *       heartbeat interval later (Vaadin's default is five minutes). Page loads and static
 *       resources are not checked here;</li>
 *   <li>as a {@link VaadinRequestInterceptor} on every client message that travels through
 *       the push channel, which is how {@code Transport.WEBSOCKET} delivers them and which
 *       never reaches a request handler (JS-SEC-155, CWE-613).</li>
 * </ul>
 *
 * <p>A request handler an application registers itself through
 * {@code ServiceInitEvent.addRequestHandler} runs <em>before</em> this one when it is added
 * later, and a plain request outside the stream paths is not checked; such a handler checks
 * the session itself.
 *
 * <p>The navigation listener runs at {@link Integer#MAX_VALUE} priority so it fires
 * <em>before</em> the
 * {@code eu.jsentinel.jcustos.authorization.impl.AuthorizationListener}
 * (priority {@code MAX_VALUE - 1}). When the session is idle, past its absolute lifetime
 * or revoked, the listener:
 * <ol>
 *   <li>removes the cached subject from the {@link SubjectStore}, together with the
 *       security-version snapshot and a bound token credential;</li>
 *   <li>emits a {@link SessionExpired} audit event with an {@code IdleTimeout} or
 *       {@code AbsoluteLifetimeExceeded} reason, or {@code SessionInvalidated} with the
 *       reason {@code Revoked} - or {@code StoreUnavailable} when the session store could not
 *       be read and {@code VaadinSessionRevocation.onStoreFailure(StoreFailurePolicy.REFUSE)}
 *       is set (SC084, since 00.87.00);</li>
 *   <li>closes the Vaadin session and invalidates the HTTP session - on a navigation as well
 *       as on a client message, whatever the reason (SB63; until 00.84.30 a navigation closed
 *       the session for a revocation only and left it open, anonymous and with all its other
 *       UIs, after an idle timeout or an exceeded lifetime);</li>
 *   <li>on a navigation forwards to the configured {@link LoginView} (resolved through the
 *       registered {@link LoginListener}) - the surrounding request still renders it, and
 *       the next request of every other tab of the session receives session-expired; on a
 *       client message answers with Vaadin's session-expired message <em>instead of</em>
 *       executing the message (JS-SEC-155).</li>
 * </ol>
 *
 * <p><strong>Locking (JS-SEC-155, CWE-667).</strong> Vaadin calls a plain request handler
 * and a request interceptor <em>without</em> the session lock. Both entry points take the
 * lock themselves before they read or write session state; with
 * {@code sessionLockCheckStrategy=throw}, which Vaadin applies outside production mode,
 * every unlocked access would otherwise fail the request.
 *
 * <p><strong>Activity (JS-SEC-155, SC018, CWE-613).</strong> The listener keeps its own
 * last-activity instant in a session attribute, and only signals that need a person advance
 * it:
 * <ul>
 *   <li>a navigation the browser starts ({@link #beforeEnter(BeforeEnterEvent)}): a page load
 *       or a reload, a router link, the browser's back and forward buttons, a client-side
 *       navigation - the triggers in {@link #PERSON_NAVIGATION_TRIGGERS}. A navigation the
 *       server starts - {@code UI.navigate}, a forward or reroute, an error view, a
 *       {@code UI.refreshCurrentRoute} - is checked but is no activity (SC018, since
 *       00.87.00): it may run from a poll listener, from {@code ui.access} or from a timer,
 *       as in a kiosk dashboard that rotates between views. A {@code UI.navigate} that a click
 *       or a key press started has already been stamped by that input. One exception remains:
 *       {@code Page.reload()} or {@code Page.setLocation(...)} called by server code makes the
 *       browser load the page, and that load cannot be told apart from a reload by the user,
 *       so it counts; an application that reloads an unattended view on a timer keeps the
 *       session alive and must not do so;</li>
 *   <li>user input: {@code pointerdown} (mouse, pen, touch), {@code keydown} and
 *       {@code input} (dictation, pasting from the context menu) on the root element of every
 *       UI, the {@code body}. The listeners are throttled to one round trip per
 *       {@value #USER_INPUT_THROTTLE_MILLIS} ms - the first event is sent at once -, accept
 *       only events the browser marks as {@code isTrusted}, and count in a modal dialog as
 *       well (the UI is inert then);</li>
 *   <li>{@link #recordUserActivity(VaadinSession)}, for input that does not bubble up to the
 *       {@code body}.</li>
 * </ul>
 * Every client message is <em>checked</em>, but none advances the activity by arriving: since
 * SC018 (00.87.00) neither a UIDL request over XHR nor a message over the push channel counts.
 * Until then every message counted and only the request carrying an automatic poll took its
 * stamp back, so the acknowledgement a {@code Grid}, {@code TreeGrid}, {@code ComboBox} or
 * {@code VirtualList} sends after every data refresh ({@code confirmUpdate}) kept a view that
 * refreshes itself by poll or push alive until its absolute lifetime. Polls, push updates,
 * {@code executeJs} results, viewport requests and property synchronisation started by server
 * code are no activity now, without a special case for any of them. Vaadin's
 * {@link VaadinSession#getLastRequestTimestamp() last request timestamp} is not used: it is
 * stamped for every request. A download or upload is checked but is no activity either: an
 * image or a chart served as a {@code StreamResource} is fetched by the browser on its own.
 * An application that wants an unattended kiosk or control-room view to stay signed in has to
 * lengthen the idle timeout of its {@code SessionPolicy} explicitly.
 *
 * <p><strong>Failures (exit review XR05, CWE-636).</strong> A check that throws on the XHR
 * path stops the request: the exception reaches Vaadin's error handling and the RPC is not
 * executed. On the push channel the interceptor would let the message through, so there the
 * session is ended instead. A {@code SessionStore} that cannot be read is the documented
 * exception: the revocation check is skipped with a warning and the lifetime check still
 * runs (JS-SEC-131).
 *
 * <p><strong>Serialisation (ER42, CWE-579).</strong> The listener is registered on every UI
 * and travels with the Vaadin session when the container persists or replicates it. It
 * survives Java serialisation with its clock: a {@code java.time} clock, fixed or system, is
 * restored as it was; a clock that is not serialisable is replaced by
 * {@link Clock#systemUTC()}.
 *
 * <p>The listener is loaded via
 * {@code META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener}.
 * Demos can register it by adding the FQN to that file.
 */
@ListenerPriority(Integer.MAX_VALUE)
public class SessionLifetimeListener
    implements VaadinServiceInitListener, UIInitListener, BeforeEnterListener, RequestHandler,
               VaadinRequestInterceptor, HasLogger, Serializable {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Session attribute under which the last-activity instant is stored. */
  static final String LAST_ACTIVITY_ATTRIBUTE =
      "eu.jsentinel.jcustos.session.lastActivity";

  /**
   * SC018 (CWE-613): the DOM events on the root element of a UI that count as user activity.
   * All three bubble, and the browser composes them out of the shadow roots of web components.
   * {@code wheel} is deliberately left out (decision SC018-D1): reading with the mouse wheel
   * alone does not keep a session alive.
   *
   * @since 00.87.00
   */
  static final List<String> USER_INPUT_EVENTS = List.of("pointerdown", "keydown", "input");

  /**
   * SC018: the throttle of the user-input listeners. At most one round trip per period and
   * event type; the first event is sent at once. Far below any sensible idle timeout.
   *
   * @since 00.87.00
   */
  static final int USER_INPUT_THROTTLE_MILLIS = 30_000;

  /**
   * SC018: the client-side filter of the user-input listeners. An event that a script of the
   * page dispatches is not {@code isTrusted} and is not sent; the server accepts the event only
   * when the filter matched.
   *
   * @since 00.87.00
   */
  static final String TRUSTED_EVENT_FILTER = "event.isTrusted";

  /**
   * SC018 (CWE-613): the navigation triggers that only the browser starts, and that count as
   * activity: {@code PAGE_LOAD}, {@code REFRESH} (a reload of a {@code @PreserveOnRefresh}
   * route), {@code ROUTER_LINK}, {@code HISTORY} and {@code CLIENT_SIDE}. The server-side
   * triggers {@code UI_NAVIGATE}, {@code PROGRAMMATIC} and {@code REFRESH_ROUTE} do not count.
   *
   * @since 00.87.00
   */
  static final Set<NavigationTrigger> PERSON_NAVIGATION_TRIGGERS = EnumSet.of(
      NavigationTrigger.PAGE_LOAD,
      NavigationTrigger.REFRESH,
      NavigationTrigger.ROUTER_LINK,
      NavigationTrigger.HISTORY,
      NavigationTrigger.CLIENT_SIDE);

  /** JS-SEC-035 (CWE-613): warn once when session-lifetime enforcement is inert. */
  private static final AtomicBoolean NOOP_POLICY_WARNED = new AtomicBoolean(false);

  /**
   * Publishes {@code SessionExpired} (SC088, since 00.87.00): a failing audit sink is reported as
   * {@code audit/sink-failure}, never propagated.
   */
  private static final SafeAuditPublisher AUDIT =
      new SafeAuditPublisher(SessionLifetimeListener.class);

  /**
   * SB28 (CWE-613): warn once per policy class that inherits the default
   * {@code evaluate(SessionMetadata)} and therefore enforces no lifetime.
   */
  private static final Set<Class<?>> INHERITED_EVALUATE_WARNED = ConcurrentHashMap.newKeySet();

  /** JS-SEC-155 (CWE-384): warn once when the push transport cannot rotate a session id. */
  private static final AtomicBoolean WEBSOCKET_TRANSPORT_WARNED = new AtomicBoolean(false);

  /**
   * Transient because {@link Clock} itself is not serialisable; {@code writeObject} stores it
   * when the concrete clock is, and {@code readObject} restores it (ER42).
   */
  private transient Clock clock;

  /** Default — uses {@link Clock#systemUTC()}. */
  public SessionLifetimeListener() {
    this(Clock.systemUTC());
  }

  /** Test seam: inject a fixed clock. */
  public SessionLifetimeListener(Clock clock) {
    this.clock = clock;
  }

  /**
   * ER42 (CWE-579): writes the clock after the default fields when the concrete clock is
   * serialisable - every clock of {@code java.time} is - and {@code null} otherwise.
   *
   * @param out the stream the listener is written to
   * @throws IOException if the stream cannot be written
   */
  @Serial
  private void writeObject(ObjectOutputStream out) throws IOException {
    out.defaultWriteObject();
    out.writeObject(clock instanceof Serializable ? clock : null);
  }

  /**
   * ER42 (CWE-579): restores the clock written by {@code writeObject}. A clock that could not
   * be written, or a stream without one, is replaced by {@link Clock#systemUTC()}. Until
   * 00.87.00 the clock was {@code null} after deserialisation and every check failed with a
   * {@link NullPointerException}.
   *
   * @param in the stream the listener is read from
   * @throws IOException            if the stream cannot be read
   * @throws ClassNotFoundException if the class of the stored clock cannot be found
   */
  @Serial
  private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
    in.defaultReadObject();
    Object stored = readOptionalObject(in);
    this.clock = stored instanceof Clock restored ? restored : Clock.systemUTC();
  }

  private static Object readOptionalObject(ObjectInputStream in)
      throws IOException, ClassNotFoundException {
    try {
      return in.readObject();
    } catch (OptionalDataException endOfCustomData) {
      return null;
    }
  }

  @Override
  public void serviceInit(ServiceInitEvent event) {
    VaadinService service = event.getSource();
    // SC103 (CWE-636): the bootstrap, the diagnostics and the starter's guard read the mark
    CoreListeners.markRegistered(service, SessionLifetimeListener.class);
    service.addUIInitListener(this);
    // JS-SEC-131 (CWE-613): a revoke has to reach the live session, so the service's
    // sessions are tracked from their start to their destruction.
    service.addSessionInitListener(init -> VaadinSessionRevocation.track(init.getSession()));
    service.addSessionDestroyListener(destroy -> VaadinSessionRevocation.untrack(destroy.getSession()));
    // JS-SEC-082 (CWE-613): RPC round-trips never reach beforeEnter - enforce per UIDL request too.
    event.addRequestHandler(this);
    // JS-SEC-155 (CWE-613): with Transport.WEBSOCKET the messages bypass the request handlers.
    event.addVaadinRequestInterceptor(this);
  }

  @Override
  public void uiInit(UIInitEvent event) {
    UI ui = event.getUI();
    List<Registration> registrations = new ArrayList<>();
    registrations.add(ui.addBeforeEnterListener(this));
    // SC018 (CWE-613): only input of a person advances the activity, never a message as such
    registrations.addAll(addUserInputListeners(ui.getElement()));
    ui.addDetachListener(e -> registrations.forEach(Registration::remove));
    VaadinSession session = ui.getSession();
    if (session != null && session.hasLock()) {
      // SC018: recordUserActivity finds the listener - and its clock - through the session
      session.setAttribute(SessionLifetimeListener.class, this);
    }
    warnIfWebSocketOnly(ui.getPushConfiguration());
  }

  /**
   * SC018 (CWE-613): registers the throttled, trusted-only input listeners on {@code root},
   * which count in an inert UI (a modal dialog) as well.
   */
  private List<Registration> addUserInputListeners(Element root) {
    List<Registration> registrations = new ArrayList<>(USER_INPUT_EVENTS.size());
    for (String type : USER_INPUT_EVENTS) {
      registrations.add(root.addEventListener(type, this::userInput)
          .setFilter(TRUSTED_EVENT_FILTER)
          .throttle(USER_INPUT_THROTTLE_MILLIS)
          .allowInert());
    }
    return registrations;
  }

  /**
   * SC018: a user-input event reached the server. The request that carries it has already
   * passed the check of {@link #handleRequest} or {@link #requestStart}, so an ended session
   * was ended before this listener could revive it. Stamped whether or not a subject is bound:
   * the click on "Sign in" after a long anonymous visit is activity as well.
   */
  private void userInput(DomEvent event) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session != null) {
      session.setAttribute(LAST_ACTIVITY_ATTRIBUTE, Instant.now(clock));
    }
  }

  /**
   * SC018 (CWE-613): records user activity for input that does not reach the root element of
   * the UI as {@code pointerdown}, {@code keydown} or {@code input} - a web component that
   * stops the propagation of its events, or a {@code @ClientCallable} fed by a device channel.
   *
   * <p>Call it only for input of a person. <strong>Never</strong> call it from automatic paths
   * - a poll or push listener, a timer, {@code ui.access} from a background thread, a data
   * refresh: that would keep an unattended session alive, which is exactly what the idle
   * timeout prevents.
   *
   * <p>The session is checked first, as on every request: the activity is recorded only for a
   * session with a bound subject that is neither revoked nor past its idle timeout or absolute
   * lifetime. An ended session is not ended here - the next request does that - and is never
   * extended. Without a {@code SessionLifetimeListener} on the service nothing is recorded.
   *
   * @param session the current session; the caller holds its lock
   * @return {@code true} when the activity was recorded
   * @throws IllegalStateException when the caller does not hold the session lock
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static boolean recordUserActivity(VaadinSession session) {
    if (session == null) {
      throw new IllegalArgumentException("session must not be null");
    }
    if (!session.hasLock()) {
      // explicit: VaadinSession.checkHasLock only asserts in production mode
      throw new IllegalStateException("recordUserActivity requires the lock of the session");
    }
    SessionLifetimeListener listener = session.getAttribute(SessionLifetimeListener.class);
    return listener != null && listener.recordIfLive(session);
  }

  private boolean recordIfLive(VaadinSession session) {
    if (SubjectStores.findSubjectStore().isEmpty()
        || CurrentSubject.currentPropagatingFailures().isEmpty()
        || sessionCreatedAt(session) == null
        || check(session, false).isPresent()) {
      return false;
    }
    session.setAttribute(LAST_ACTIVITY_ATTRIBUTE, Instant.now(clock));
    return true;
  }

  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return;
    }
    // SC018 (CWE-613): checked always; activity only when the browser started the navigation -
    // a UI.navigate from a poll listener or from ui.access must not keep a session alive
    endIfDue(session, isPersonNavigation(event)).ifPresent(ending -> {
      // JS-SEC-131 / SB63 (CWE-613): an ended session - revoked, idle or past its lifetime -
      // does not live on as an anonymous one; its other UIs go with it.
      SessionTermination.endOnNavigation(session);
      forwardToLogin(event);
    });
  }

  /**
   * SC018 (CWE-613): whether the navigation was started by the browser and therefore needs a
   * person. An event without a trigger is no activity.
   */
  static boolean isPersonNavigation(BeforeEnterEvent event) {
    NavigationTrigger trigger = event.getTrigger();
    return trigger != null && PERSON_NAVIGATION_TRIGGERS.contains(trigger);
  }

  /**
   * JS-SEC-082 / JS-SEC-155 / XR03 (CWE-613, CWE-667): enforcement per request. Button
   * clicks, grid paging and {@code @ClientCallable} calls travel through the UIDL handler,
   * downloads and uploads through Vaadin's stream handler; neither reaches
   * {@link #beforeEnter(BeforeEnterEvent)}. This handler is registered through
   * {@link ServiceInitEvent#addRequestHandler} and therefore runs ahead of the framework
   * handlers. Vaadin calls it <em>without</em> the session lock, so it takes the lock for
   * the check. For an expired or revoked session it drops the subject, audits, closes the
   * Vaadin session, invalidates the HTTP session and <em>consumes</em> the request: a client
   * message is answered with Vaadin's session-expired message and its RPC invocations are
   * never executed; a download or upload is answered with {@code 403} and never served, and so
   * is a heartbeat (SL211). A heartbeat is checked but is no activity. Page loads and static
   * resources pass unchecked.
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
    // SC018 (CWE-613): checked, but no request is activity by arriving - neither a UIDL message
    // (it may be an automatic confirmUpdate) nor a download or upload (XR03) nor a heartbeat
    // (SL211); user input is recorded by the input listeners when the RPC runs, after this check
    boolean ended = SessionTermination.underLock(session, Boolean.FALSE, locked -> {
      Optional<Ending> ending = endIfDue(locked, false);
      ending.ifPresent(due -> SessionTermination.closeInvalidateAndDestroy(locked));
      return ending.isPresent();
    });
    if (!ended) {
      return false;
    }
    SessionTermination.answerEnded(request, response);
    return true;
  }

  /**
   * JS-SEC-155 (CWE-613): enforcement for client messages that arrive through the push
   * channel. With {@code @Push(transport = Transport.WEBSOCKET)} Vaadin's {@code PushHandler}
   * hands every message straight to the RPC handler; the request handlers are not consulted,
   * but {@code VaadinService.requestStart} - and with it every request interceptor - is. For
   * an expired or revoked session the interceptor ends the session before the push handler
   * looks it up, so the handler finds none, sends the session-expired message and drops the
   * RPC invocations. A check that fails with an exception ends the session the same way
   * (exit review XR05): the push handler would otherwise execute the message.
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
      logger().warn("Session check for a push message skipped, the request could not be read: {}",
          unreadableRequest.getClass().getName());
      return;
    }
    pushSession.ifPresent(session -> {
      try {
        SessionTermination.underLock(session, Boolean.FALSE, locked -> {
          // SC018 (CWE-613): checked, no activity - the input listeners record user input
          Optional<Ending> ending = endIfDue(locked, false);
          // the request will end without a session, so nobody else destroys this one
          ending.ifPresent(due -> SessionTermination.closeInvalidateAndDestroy(locked));
          return ending.isPresent();
        });
      } catch (RuntimeException checkFailure) {
        // XR05 (CWE-636): fail closed, as the XHR path does - the class only, the message may
        // carry what the failing component was asked for
        logger().warn("Session check for a push message failed ({}); the session is ended",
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
   * Drops the identity of the locked, current session and audits when the policy or the
   * store says the session is over. Closing the session is left to the caller, because it
   * differs between the entry points.
   */
  private Optional<Ending> endIfDue(VaadinSession session, boolean activity) {
    // SC097 (CWE-613): a session restored from a persisted or replicated HTTP session fired no
    // session-init event; it is adopted here, or ended when it was revoked meanwhile - its
    // identity is cleared and the end audited there already
    if (VaadinSessionRevocation.adoptIfUntracked(session)) {
      return Optional.of(ENDED_ON_ADOPTION);
    }
    Optional<Ending> ending = check(session, activity);
    ending.ifPresent(due -> enforce(session, due));
    return ending;
  }

  /**
   * Why a session ends: whose subject to drop and what to audit.
   *
   * @param reason      the {@link SessionExpired} reason, or the {@code SessionInvalidated}
   *                    reason when {@code invalidated}
   * @param invalidated whether the store side ended the session - revoked, or the store could
   *                    not be read under {@code StoreFailurePolicy.REFUSE} (SC084)
   */
  private record Ending(String subjectId, String sessionId, String reason, boolean invalidated) {

    /** A session past its lifetime, audited as {@link SessionExpired}. */
    Ending(String subjectId, String sessionId, String reason) {
      this(subjectId, sessionId, reason, false);
    }

    static Ending invalidated(String subjectId, String sessionId, String reason) {
      return new Ending(subjectId, sessionId, reason, true);
    }

    /** SC058 (JS-SEC-117, CWE-532): the session id is the raw servlet id; only its reference. */
    @Override
    public String toString() {
      return "Ending[subjectId=" + subjectId + ", sessionRef=" + SessionRef.ofNullable(sessionId)
          + ", reason=" + reason + "]";
    }
  }

  /**
   * SC097: a restored session that {@link VaadinSessionRevocation#adoptIfUntracked} ended; its
   * identity is cleared and the end audited, only the closing is left to the caller.
   */
  private static final Ending ENDED_ON_ADOPTION = new Ending("", "", "AdoptedAndEnded");

  /**
   * Evaluates revocation and lifetime for the bound subject. Advances the last-activity
   * attribute for an active session - unless {@code activity} is {@code false} - and returns
   * empty; returns the ending to enforce otherwise. The caller holds the session lock.
   */
  private Optional<Ending> check(VaadinSession session, boolean activity) {
    if (SubjectStores.findSubjectStore().isEmpty()) {
      return Optional.empty();
    }
    Instant now = Instant.now(clock);

    // JS-SEC-097 / XR05 (CWE-1041, CWE-636): the subject comes from the shared facade, but a
    // store that cannot be read is thrown, not read as "no subject" - here that would mean
    // "nothing to end" and let the request pass.
    Optional<Object> currentSubject = CurrentSubject.currentPropagatingFailures();
    if (currentSubject.isEmpty()) {
      // Nothing to expire, but a navigation by the browser is activity: a login later in this
      // session must not inherit a stamp from before the anonymous browsing.
      if (activity) {
        session.setAttribute(LAST_ACTIVITY_ATTRIBUTE, now);
      }
      return Optional.empty();
    }
    // JS-SEC-004 / JS-SEC-097 (CWE-532): the registered SubjectIdResolver, otherwise the
    // identity handle - never subject.toString(), and never blank (SessionMetadata rejects
    // a blank id). The same id the navigation and the login rotation derive.
    String subjectId = CurrentSubject.subjectIdOf(currentSubject.get());
    String sessionId = SessionTermination.sessionIdOf(session);

    // JS-SEC-131 (CWE-613): "Revoke" has to end the session, not only edit the store. The
    // audit names the subject as the node where Revoke was clicked does (decision F21): the
    // resolver's id, else the record's, else the identity handle.
    Optional<VaadinSessionRevocation.Revoked> revoked = VaadinSessionRevocation.revocationOf(session);
    if (revoked.isPresent()) {
      // SC084: also a store that could not be read under StoreFailurePolicy.REFUSE
      return Optional.of(Ending.invalidated(
          VaadinSessionRevocation.auditSubjectId(revoked.get().recordSubjectId()), sessionId,
          revoked.get().reason()));
    }

    Instant createdAt = sessionCreatedAt(session);
    if (createdAt == null) {
      return Optional.empty();
    }
    Instant lastActivity = lastActivityOf(session, createdAt);

    SessionMetadata metadata = new SessionMetadata(subjectId, createdAt, lastActivity);
    SessionPolicy<Object> policy = JCustosServiceResolver.sessionPolicy();
    if (policy instanceof NoopSessionPolicy && NOOP_POLICY_WARNED.compareAndSet(false, true)) {
      // JS-SEC-035 (CWE-613) / JS-SEC-065 (CWE-1188): since 00.84.00 the resolver default is
      // an enforcing TimeoutSessionPolicy, so a NoopSessionPolicy here is an explicit
      // registration — the integrator opted out of idle and absolute-lifetime enforcement.
      // Say so once (mirrors JS-SEC-027) so the choice is visible in the log.
      logger().warn("Session lifetime enforcement is switched off: NoopSessionPolicy is registered "
          + "explicitly, so SessionLifetimeListener enforces neither an idle timeout nor an "
          + "absolute-lifetime cap (the servlet container's idle timeout still applies). Remove the "
          + "registration to get the secure default (30 min idle, 12 h absolute).");
    }
    if (SessionPolicies.inheritsDefaultEvaluate(policy)
        && INHERITED_EVALUATE_WARNED.add(policy.getClass())) {
      // SB28 (CWE-613, CWE-636): a custom policy written against beforeNavigation alone
      // inherits evaluate(), which answers Active for every session, and has displaced the
      // secure default. Nothing below would ever end the session, so say so once.
      logger().warn(SessionPolicies.inheritedEvaluateMessage(policy, "SessionLifetimeListener"));
    }
    SessionPolicyDecision decision = policy.evaluate(metadata);

    return switch (decision) {
      case SessionPolicyDecision.Active ignored -> {
        if (activity) {
          session.setAttribute(LAST_ACTIVITY_ATTRIBUTE, now);
        }
        yield Optional.empty();
      }
      case SessionPolicyDecision.IdleTimeout ignored ->
          Optional.of(new Ending(subjectId, sessionId, SessionExpired.REASON_IDLE_TIMEOUT));
      case SessionPolicyDecision.AbsoluteLifetimeExceeded ignored ->
          Optional.of(new Ending(subjectId, sessionId, SessionExpired.REASON_ABSOLUTE_LIFETIME));
    };
  }

  private static void enforce(VaadinSession session, Ending ending) {
    SessionTermination.clearIdentity(session);
    if (ending.invalidated()) {
      VaadinSessionRevocation.auditInvalidated(ending.subjectId(), ending.sessionId(), ending.reason());
    } else {
      audit(ending.subjectId(), ending.reason());
    }
  }

  /**
   * JS-SEC-155 / SC018 (CWE-613): the listener's own activity attribute is the only activity
   * signal. Vaadin's {@code getLastRequestTimestamp()} is stamped for every UIDL message,
   * automatic polls included, and therefore kept a polling view alive for ever. The value may
   * not predate the session.
   */
  private static Instant lastActivityOf(VaadinSession session, Instant createdAt) {
    Optional<Instant> fromAttribute = lastActivityAttribute(session);
    return fromAttribute.isPresent() && fromAttribute.get().isAfter(createdAt)
        ? fromAttribute.get()
        : createdAt;
  }

  /**
   * JS-SEC-155 (CWE-384): start-up diagnostic for {@code @Push(transport = Transport.WEBSOCKET)}.
   * The lifetime, revocation and drift checks run for WebSocket messages through the request
   * interceptor, but an HTTP session id cannot be rotated over a WebSocket frame - there is
   * no response that could carry {@code Set-Cookie}. {@code LoginView} and the OAuth2
   * callback therefore refuse a login that arrives through the push channel (exit review
   * XR09-2); until then it kept its pre-login session id.
   *
   * @return {@code true} when the transport is WebSocket-only
   */
  boolean warnIfWebSocketOnly(PushConfiguration push) {
    if (push == null || !push.getPushMode().isEnabled() || push.getTransport() != Transport.WEBSOCKET) {
      return false;
    }
    if (WEBSOCKET_TRANSPORT_WARNED.compareAndSet(false, true)) {
      logger().warn("Push transport WEBSOCKET is active. Session lifetime, revocation and "
          + "security-version checks run per client message through the request interceptor, but "
          + "the HTTP session id cannot be rotated over a WebSocket frame (no Set-Cookie): a login "
          + "that arrives through the push channel is refused, because it would keep its pre-login "
          + "session id. Use Transport.WEBSOCKET_XHR (the Vaadin default), which sends client "
          + "messages over XHR.");
    }
    return true;
  }

  private static Instant sessionCreatedAt(VaadinSession session) {
    WrappedSession wrapped = session.getSession();
    if (wrapped == null) {
      return null;
    }
    long millis = wrapped.getCreationTime();
    return millis <= 0 ? null : Instant.ofEpochMilli(millis);
  }

  private static Optional<Instant> lastActivityAttribute(VaadinSession session) {
    Object value = session.getAttribute(LAST_ACTIVITY_ATTRIBUTE);
    return value instanceof Instant instant ? Optional.of(instant) : Optional.empty();
  }

  private static void forwardToLogin(BeforeEnterEvent event) {
    Optional<LoginListener<Object>> listener = LoginListeners.findLoginListener();
    if (listener.isEmpty()) {
      return;
    }
    Class<? extends LoginView> target = listener.get().loginNavigationTarget();
    if (target != null) {
      event.forwardTo(target);
    }
  }

  private static void audit(String subjectId, String reasonLabel) {
    // SC088 (CWE-778, CWE-390): never block navigation because the audit sink failed, but report
    // the lost event; the sink is resolved inside the guard as well
    AUDIT.publish(null, () -> new SessionExpired(
        Instant.now(), subjectId == null ? "" : subjectId, null, reasonLabel));
  }

  /** Test seam (SC088): the publisher of {@code SessionExpired}. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }
}
