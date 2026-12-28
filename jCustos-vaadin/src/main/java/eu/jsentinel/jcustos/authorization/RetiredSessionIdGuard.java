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

import eu.jsentinel.jcustos.session.vaadin.CoreListeners;
import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.server.BootstrapHandler;
import com.vaadin.flow.server.HandlerHelper;
import com.vaadin.flow.server.RequestHandler;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.UIInitEvent;
import com.vaadin.flow.server.UIInitListener;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinRequestInterceptor;
import com.vaadin.flow.server.VaadinResponse;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServiceInitListener;
import com.vaadin.flow.server.VaadinServletRequest;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import com.vaadin.flow.server.communication.AtmospherePushConnection;
import com.vaadin.flow.server.communication.PushConnection;
import com.vaadin.flow.server.communication.StreamRequestHandler;
import com.vaadin.flow.shared.ApplicationConstants;
import jakarta.servlet.SessionCookieConfig;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.atmosphere.cpr.AtmosphereResource;

import java.io.IOException;
import java.io.Serial;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Refuses the requests that still carry a session id a login has retired (SB65, CWE-384).
 *
 * <p>{@link LoginSessionRotation} rotates the session id with {@code changeSessionId()}, which
 * keeps the {@code HttpSession} object, and closes every UI that existed before the login.
 * That does not reach a request which resolved the {@code HttpSession} object under the
 * planted pre-login id <em>before</em> the rotation and then waited for the session lock the
 * login held: Vaadin looks the session up first and locks it afterwards, and the login holds
 * the lock for its whole run, credential check included. Without this guard such a request
 * would run inside the now authenticated session - a {@code v-r=init} would create a fresh UI
 * and hand its CSRF token to whoever planted the id, and a push connection opened under the
 * planted id would attach to the surviving UI of the login with the session-wide push id.
 *
 * <p>The rotation records the {@link SessionRef reference} of every retired id in the
 * {@link VaadinSession} together with the name of the session cookie. The guard then:
 * <ul>
 *   <li>as a {@link RequestHandler} that runs ahead of Vaadin's own handlers, takes the session
 *       lock for every request that can create a UI - {@code v-r=init}, and a page load when
 *       the service includes the initial UIDL ({@code eagerServerLoad}) - and keeps it until
 *       {@link #requestEnd} of the same request. The check and the creation of the UI
 *       therefore run under one hold of the lock: a login cannot rotate the id in between.
 *       A request that presents a retired id and not the current one is answered with
 *       {@code 403} before any UI exists;</li>
 *   <li>gives the UI of the login, and every UI created in a session with retired ids, a push
 *       connection that refuses to {@linkplain AtmospherePushConnection#connect attach} a
 *       transport whose handshake presented a retired id. Vaadin attaches a push connection
 *       under the session lock, so the check cannot be overtaken either; a WebSocket is
 *       recognised by the cookies of its handshake.</li>
 * </ul>
 * The session itself lives on - only the stale request fails. A request of the user's own
 * browser that was under way while the login ran (another tab reloading) fails the same way
 * and succeeds when repeated, because the browser then sends the rotated cookie.
 *
 * <p>Registered through {@code META-INF/services/com.vaadin.flow.server.VaadinServiceInitListener}.
 * The push connection of the login's UI is protected by {@link LoginSessionRotation} itself,
 * also where this listener is not registered.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class RetiredSessionIdGuard
    implements VaadinServiceInitListener, UIInitListener, RequestHandler, VaadinRequestInterceptor,
               HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Session attribute holding the {@link Retired} ids of the session. */
  static final String RETIRED_ATTRIBUTE = RetiredSessionIdGuard.class.getName() + ".retired";

  /** Request attribute: the session whose lock this request holds until its end. */
  static final String HELD_LOCK_ATTRIBUTE = RetiredSessionIdGuard.class.getName() + ".heldLock";

  /** Cookie name of the servlet specification when the container configures none. */
  static final String DEFAULT_SESSION_COOKIE = "JSESSIONID";

  /** How many retired ids a session remembers; one per login. */
  static final int MAX_RETIRED_IDS = 8;

  static final String REFUSED_MESSAGE = "Session id retired by a login";

  private static final String CACHE_CONTROL_HEADER = "Cache-Control";
  private static final String NO_CACHE = "no-cache";

  /**
   * The retired ids of a session.
   *
   * @param cookieName the name of the session cookie when the ids were retired
   * @param refs       the {@link SessionRef references} of the retired ids, oldest first
   */
  record Retired(String cookieName, List<String> refs) implements Serializable { }

  @Override
  public void serviceInit(ServiceInitEvent event) {
    // SC103 (CWE-636): the bootstrap, the diagnostics and the starter's guard read the mark
    CoreListeners.markRegistered(event.getSource(), RetiredSessionIdGuard.class);
    event.getSource().addUIInitListener(this);
    event.addRequestHandler(this);
    event.addVaadinRequestInterceptor(this);
  }

  // ── requests that can create a UI ─────────────────────────────────

  /**
   * Takes the session lock for a request that can create a UI and keeps it until
   * {@link #requestEnd}; refuses the request when it presents a retired id. Every other
   * request passes untouched.
   *
   * @return {@code true} when the request was refused and answered
   */
  @Override
  public boolean handleRequest(VaadinSession session, VaadinRequest request, VaadinResponse response)
      throws IOException {
    if (session == null || request == null || !createsUi(request)) {
      return false;
    }
    session.lock();
    // released in requestEnd: the check and the creation of the UI share one hold of the lock
    request.setAttribute(HELD_LOCK_ATTRIBUTE, session);
    boolean refuse;
    try {
      refuse = presentsRetiredId(session, servletRequestOf(request));
    } catch (RuntimeException checkFailure) {
      // fail closed; XR09-3 (CWE-532): the class only
      logger().warn("Check for a retired session id failed ({}); the request is refused",
          checkFailure.getClass().getName());
      refuse = true;
    }
    if (!refuse) {
      return false;
    }
    logger().warn("A request that can create a UI presented a session id retired by a login and "
        + "was refused (SB65: a request under way during the login, or a session fixation "
        + "attempt).");
    response.setHeader(CACHE_CONTROL_HEADER, NO_CACHE);
    response.setContentType(MediaType.TEXT_PLAIN.mime());
    response.sendError(HttpStatus.FORBIDDEN.code(), REFUSED_MESSAGE);
    return true;
  }

  @Override
  public void requestStart(VaadinRequest request, VaadinResponse response) {
    // nothing to do before the session is known
  }

  @Override
  public void handleException(VaadinRequest request, VaadinResponse response,
                              VaadinSession vaadinSession, Exception t) {
    // the lock is released in requestEnd, which follows
  }

  /** Releases the lock {@link #handleRequest} took for this request. */
  @Override
  public void requestEnd(VaadinRequest request, VaadinResponse response, VaadinSession session) {
    if (request == null || !(request.getAttribute(HELD_LOCK_ATTRIBUTE) instanceof VaadinSession held)) {
      return;
    }
    request.removeAttribute(HELD_LOCK_ATTRIBUTE);
    try {
      // VaadinSession.unlock releases the lock in a finally block, also when a pending task fails
      held.unlock();
    } catch (RuntimeException unlockFailure) {
      logger().warn("Releasing the session lock at the end of the request failed: {}",
          unlockFailure.getClass().getName());
    }
  }

  /**
   * {@code v-r=init}, or a page load for which the service renders the initial UIDL - the
   * requests for which Vaadin's bootstrap handlers create a UI.
   */
  static boolean createsUi(VaadinRequest request) {
    if (HandlerHelper.isRequestType(request, HandlerHelper.RequestType.INIT)) {
      return true;
    }
    if (request.getParameter(ApplicationConstants.REQUEST_TYPE_PARAMETER) != null
        || !"GET".equalsIgnoreCase(request.getMethod())
        || isStreamRequest(request)
        || request.getHeader(BootstrapHandler.SERVICE_WORKER_HEADER) != null
        || HandlerHelper.isNonHtmlInitiatedRequest(request)) {
      return false;
    }
    VaadinService service = request.getService();
    return service != null && service.getBootstrapInitialPredicate().includeInitialUidl(request);
  }

  private static boolean isStreamRequest(VaadinRequest request) {
    String pathInfo = request.getPathInfo();
    return pathInfo != null && pathInfo.length() > 1
        && pathInfo.substring(1).startsWith(StreamRequestHandler.DYN_RES_PREFIX);
  }

  // ── UIs and push connections ──────────────────────────────────────

  /** A UI created in a session with retired ids gets a guarded push connection. */
  @Override
  public void uiInit(UIInitEvent event) {
    UI ui = event.getUI();
    VaadinSession session = ui.getSession();
    try {
      if (session != null && retiredOf(session) != null) {
        guardPush(ui);
      }
    } catch (RuntimeException guardFailure) {
      logger().warn("Guarding the push connection of a new UI failed: {}",
          guardFailure.getClass().getName());
    }
  }

  /**
   * Replaces Vaadin's push connection of {@code ui} by one that refuses a transport whose
   * handshake presented a retired id. Call with the session lock held and after the previous
   * connection was disconnected.
   *
   * @return {@code true} when the connection of {@code ui} is guarded afterwards
   */
  static boolean guardPush(UI ui) {
    PushConnection current = ui.getInternals().getPushConnection();
    if (current instanceof GuardedPushConnection) {
      return true;
    }
    if (!(current instanceof AtmospherePushConnection)
        || !ui.getPushConfiguration().getPushMode().isEnabled()) {
      // no push, or a connection of the application's own: nothing Vaadin would attach to
      return false;
    }
    ui.getInternals().setPushConnection(new GuardedPushConnection(ui));
    return true;
  }

  /**
   * Vaadin's push connection, refusing to attach a transport that presented a retired id.
   * {@code PushHandler} calls {@link #connect} under the session lock, so a handshake made
   * under the planted id before the login cannot attach after it.
   */
  static final class GuardedPushConnection extends AtmospherePushConnection implements HasLogger {

    @Serial
    private static final long serialVersionUID = 1L;

    GuardedPushConnection(UI ui) {
      super(ui);
    }

    @Override
    public void connect(AtmosphereResource resource) {
      if (refuses(resource)) {
        logger().warn("A push connection presented a session id retired by a login and was "
            + "refused (SB65: a connection opened before the login, or a session fixation "
            + "attempt).");
        refuse(resource);
        return;
      }
      super.connect(resource);
    }

    private boolean refuses(AtmosphereResource resource) {
      try {
        VaadinSession session = getUI().getSession();
        return session != null && presentsRetiredId(session, resource.getRequest());
      } catch (RuntimeException checkFailure) {
        // fail closed; XR09-3 (CWE-532): the class only
        logger().warn("Check for a retired session id on a push connection failed ({}); the "
            + "connection is refused", checkFailure.getClass().getName());
        return true;
      }
    }

    /** As Vaadin's push handler answers a request without a session: session expired. */
    private void refuse(AtmosphereResource resource) {
      try {
        resource.getResponse().setContentType(MediaType.APPLICATION_JSON.mime());
        resource.getResponse().getWriter().write(VaadinService.createSessionExpiredJSON(true));
        resource.resume();
      } catch (IOException | RuntimeException answerFailure) {
        logger().debug("Answering a refused push connection failed ({}); closing it",
            answerFailure.getClass().getName());
        try {
          resource.close();
        } catch (IOException | RuntimeException closeFailure) {
          logger().debug("Closing a refused push connection failed: {}",
              closeFailure.getClass().getName());
        }
      }
    }
  }

  // ── the register of retired ids ───────────────────────────────────

  /**
   * Records {@code retiredId} as retired in {@code session}. Called by
   * {@link LoginSessionRotation} under the session lock, after the id changed.
   *
   * @param request the login request; supplies the name of the session cookie
   */
  static void retire(VaadinSession session, String retiredId, VaadinRequest request) {
    if (retiredId == null || retiredId.isBlank()) {
      return;
    }
    Retired previous = retiredOf(session);
    List<String> refs = new ArrayList<>(previous == null ? List.of() : previous.refs());
    String ref = SessionRef.of(retiredId);
    if (!refs.contains(ref)) {
      refs.add(ref);
    }
    while (refs.size() > MAX_RETIRED_IDS) {
      refs.removeFirst();
    }
    session.setAttribute(RETIRED_ATTRIBUTE,
        new Retired(sessionCookieName(servletRequestOf(request)), List.copyOf(refs)));
  }

  static Retired retiredOf(VaadinSession session) {
    return session.getAttribute(RETIRED_ATTRIBUTE) instanceof Retired retired ? retired : null;
  }

  /**
   * Whether {@code request} presents an id retired in {@code session} - as its requested
   * session id or as the value of a session cookie - and not the current id. Call with the
   * session lock held.
   */
  static boolean presentsRetiredId(VaadinSession session, HttpServletRequest request) {
    Retired retired = retiredOf(session);
    if (retired == null || request == null) {
      return false;
    }
    Set<String> presented = presentedRefs(request, retired.cookieName());
    if (presented.isEmpty()) {
      return false;
    }
    WrappedSession wrapped = session.getSession();
    String currentId = wrapped == null ? null : wrapped.getId();
    if (currentId != null && presented.contains(SessionRef.of(currentId))) {
      return false;
    }
    return presented.stream().anyMatch(retired.refs()::contains);
  }

  /**
   * The references of every session id {@code request} presents. A cookie value is taken
   * with and without a container suffix after the last dot (Jetty's {@code .node0},
   * Tomcat's {@code jvmRoute}), because {@code HttpSession.getId()} may omit it.
   */
  private static Set<String> presentedRefs(HttpServletRequest request, String cookieName) {
    Set<String> refs = new HashSet<>();
    addRefs(refs, request.getRequestedSessionId());
    Cookie[] cookies = request.getCookies();
    if (cookies != null) {
      for (Cookie cookie : cookies) {
        if (cookie != null && cookieName.equals(cookie.getName())) {
          addRefs(refs, cookie.getValue());
        }
      }
    }
    return refs;
  }

  private static void addRefs(Set<String> refs, String value) {
    if (value == null || value.isBlank()) {
      return;
    }
    refs.add(SessionRef.of(value));
    int suffix = value.lastIndexOf('.');
    if (suffix > 0) {
      refs.add(SessionRef.of(value.substring(0, suffix)));
    }
  }

  private static HttpServletRequest servletRequestOf(VaadinRequest request) {
    return request instanceof VaadinServletRequest servlet ? servlet.getHttpServletRequest() : null;
  }

  /** The configured name of the session cookie, {@value #DEFAULT_SESSION_COOKIE} otherwise. */
  private static String sessionCookieName(HttpServletRequest request) {
    try {
      SessionCookieConfig config = request == null || request.getServletContext() == null
          ? null
          : request.getServletContext().getSessionCookieConfig();
      String name = config == null ? null : config.getName();
      return name == null || name.isBlank() ? DEFAULT_SESSION_COOKIE : name;
    } catch (RuntimeException unsupported) {
      return DEFAULT_SESSION_COOKIE;
    }
  }
}
