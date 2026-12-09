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

import com.vaadin.browserless.BrowserlessTest;
import eu.jsentinel.jcustos.audit.SessionRef;
import com.vaadin.browserless.mocks.MockRequest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.server.BootstrapHandler;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinResponse;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletRequest;
import com.vaadin.flow.server.VaadinServletService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedHttpSession;
import com.vaadin.flow.shared.ApplicationConstants;
import com.vaadin.flow.shared.communication.PushMode;
import jakarta.servlet.ServletContext;
import jakarta.servlet.SessionCookieConfig;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB65 (CWE-384), the request side of the guard: which requests can create a UI and are
 * therefore checked, how a refused one is answered, that the lock taken for the check is
 * released at the end of the request, how the register of retired ids is bounded, and where the
 * name of the session cookie comes from.
 *
 * <p>Browserless with Vaadin's real service and session. The servlet requests are the
 * browserless {@link MockRequest} stand-in, extended per test with the method, path, header and
 * session id under test; the response and the servlet context are JDK dynamic proxies that
 * record what reaches them. No mocking framework.
 */
@DisplayName("SB65 - retired session ids: the checked requests, the refusal and the register")
class RetiredSessionIdGuardRequestTest extends BrowserlessTest {

  private VaadinSession session;
  private HttpSession httpSession;

  @BeforeEach
  void wire() {
    session = VaadinSession.getCurrent();
    httpSession = ((WrappedHttpSession) session.getSession()).getHttpSession();
    // a service that would render the initial UIDL into every page load
    VaadinService.getCurrent().setBootstrapInitialPredicate(request -> true);
  }

  @AfterEach
  void cleanUp() {
    session.setAttribute(RetiredSessionIdGuard.RETIRED_ATTRIBUTE, null);
  }

  // ── which requests can create a UI ────────────────────────────────

  @Test
  @DisplayName("v-r=init and a plain page load create a UI; every other kind of request does not")
  void createsUi_perKindOfRequest() {
    assertTrue(RetiredSessionIdGuard.createsUi(request(new Browser()
        .param(ApplicationConstants.REQUEST_TYPE_PARAMETER, "init").method("POST"))));
    assertTrue(RetiredSessionIdGuard.createsUi(request(new Browser())),
        "a page load the service renders the initial UIDL into");
    assertTrue(RetiredSessionIdGuard.createsUi(request(new Browser().pathInfo("/admin/users"))));
    assertTrue(RetiredSessionIdGuard.createsUi(request(new Browser().method("get"))),
        "the method is compared without regard to case");

    assertFalse(RetiredSessionIdGuard.createsUi(request(new Browser()
        .param(ApplicationConstants.REQUEST_TYPE_PARAMETER, "uidl"))), "a UIDL request");
    assertFalse(RetiredSessionIdGuard.createsUi(request(new Browser().method("POST"))));
    assertFalse(RetiredSessionIdGuard.createsUi(request(new Browser()
        .pathInfo("/VAADIN/dynamic/resource/0/abc/report.pdf"))), "a stream resource");
    assertFalse(RetiredSessionIdGuard.createsUi(request(new Browser()
        .header(BootstrapHandler.SERVICE_WORKER_HEADER, "script"))), "the service worker");
    assertFalse(RetiredSessionIdGuard.createsUi(request(new Browser()
        .header("Sec-Fetch-Dest", "image"))), "a request no HTML page initiated");
  }

  @Test
  @DisplayName("a page load creates no UI when the service renders no initial UIDL, or there is no service")
  void createsUi_dependsOnTheBootstrapPredicate() {
    VaadinService.getCurrent().setBootstrapInitialPredicate(request -> false);
    assertFalse(RetiredSessionIdGuard.createsUi(request(new Browser())));

    VaadinService.getCurrent().setBootstrapInitialPredicate(request -> true);
    assertFalse(RetiredSessionIdGuard.createsUi(
        new VaadinServletRequest(new Browser().build(httpSession), null)));
  }

  // ── the refusal and the lock ──────────────────────────────────────

  @Test
  @DisplayName("a page load under the retired id is refused with 403, uncached, as plain text; the lock is released at the end")
  void handleRequest_refusesTheRetiredId() throws Exception {
    RetiredSessionIdGuard.retire(session, "planted-id", request(new Browser()));
    RetiredSessionIdGuard guard = new RetiredSessionIdGuard();
    ReentrantLock lock = (ReentrantLock) session.getLockInstance();
    int holdsBefore = lock.getHoldCount();
    VaadinRequest request = request(new Browser().requestedSessionId("planted-id"));
    RecordedResponse response = new RecordedResponse();

    assertTrue(guard.handleRequest(session, request, response.proxy));

    assertEquals(Map.of("Cache-Control", "no-cache"), response.headers);
    assertEquals("text/plain", response.contentType);
    assertEquals(List.of(403, RetiredSessionIdGuard.REFUSED_MESSAGE), response.error);
    assertEquals(holdsBefore + 1, lock.getHoldCount(), "the check holds the lock until the end");

    guard.requestEnd(request, response.proxy, session);
    assertNull(request.getAttribute(RetiredSessionIdGuard.HELD_LOCK_ATTRIBUTE));
    assertEquals(holdsBefore, lock.getHoldCount());
    guard.requestEnd(request, response.proxy, session);
    assertEquals(holdsBefore, lock.getHoldCount(), "a second end must not release it twice");
  }

  @Test
  @DisplayName("a page load under the current id passes untouched")
  void handleRequest_passesTheCurrentId() throws Exception {
    RetiredSessionIdGuard.retire(session, "planted-id", request(new Browser()));
    RetiredSessionIdGuard guard = new RetiredSessionIdGuard();
    VaadinRequest request = request(new Browser());
    RecordedResponse response = new RecordedResponse();

    assertFalse(guard.handleRequest(session, request, response.proxy));
    guard.requestEnd(request, response.proxy, session);

    assertTrue(response.headers.isEmpty());
    assertNull(response.error);
  }

  // ── the register ──────────────────────────────────────────────────

  @Test
  @DisplayName("an id that was never retired, or a session without retired ids, is not refused")
  void presentsRetiredId_onlyForRetiredIds() {
    assertFalse(RetiredSessionIdGuard.presentsRetiredId(session,
        new Browser().requestedSessionId("planted-id").build(httpSession)),
        "nothing is retired yet");

    RetiredSessionIdGuard.retire(session, "planted-id", request(new Browser()));
    assertFalse(RetiredSessionIdGuard.presentsRetiredId(session,
        new Browser().requestedSessionId("some-other-id").build(httpSession)));
    assertTrue(RetiredSessionIdGuard.presentsRetiredId(session,
        new Browser().requestedSessionId("planted-id").build(httpSession)));
  }

  @Test
  @DisplayName("the register keeps the latest " + RetiredSessionIdGuard.MAX_RETIRED_IDS + " retired ids")
  void retire_keepsTheLatestIds() {
    int count = RetiredSessionIdGuard.MAX_RETIRED_IDS + 1;
    IntStream.rangeClosed(1, count).forEach(i ->
        RetiredSessionIdGuard.retire(session, "retired-" + i, request(new Browser())));

    List<String> refs = RetiredSessionIdGuard.retiredOf(session).refs();
    assertEquals(RetiredSessionIdGuard.MAX_RETIRED_IDS, refs.size());
    assertFalse(refs.contains(SessionRef.of("retired-1")),
        "the oldest id makes room");
    assertTrue(refs.contains(SessionRef.of("retired-" + count)));
  }

  @Test
  @DisplayName("the cookie name is the container's configured one; blank or missing gives JSESSIONID")
  void retire_recordsTheConfiguredCookieName() {
    RetiredSessionIdGuard.retire(session, "a", request(new Browser().cookieName("APP_SESSION")));
    assertEquals("APP_SESSION", RetiredSessionIdGuard.retiredOf(session).cookieName());

    RetiredSessionIdGuard.retire(session, "b", request(new Browser().cookieName(" ")));
    assertEquals(RetiredSessionIdGuard.DEFAULT_SESSION_COOKIE,
        RetiredSessionIdGuard.retiredOf(session).cookieName());

    RetiredSessionIdGuard.retire(session, "c", request(new Browser().cookieName(null)));
    assertEquals(RetiredSessionIdGuard.DEFAULT_SESSION_COOKIE,
        RetiredSessionIdGuard.retiredOf(session).cookieName());
  }

  @Test
  @DisplayName("a configured cookie name decides which cookie presents the retired id")
  void presentsRetiredId_readsTheConfiguredCookie() {
    RetiredSessionIdGuard.retire(session, "planted-id",
        request(new Browser().cookieName("APP_SESSION")));

    assertTrue(RetiredSessionIdGuard.presentsRetiredId(session, new Browser()
        .requestedSessionId(null).cookie(new Cookie("APP_SESSION", "planted-id"))
        .build(httpSession)));
    assertFalse(RetiredSessionIdGuard.presentsRetiredId(session, new Browser()
        .requestedSessionId(null).cookie(new Cookie("JSESSIONID", "planted-id"))
        .build(httpSession)));
  }

  // ── push ──────────────────────────────────────────────────────────

  @Test
  @DisplayName("guardPush: a push UI is guarded once and stays guarded; a UI without push is not")
  void guardPush_reportsTheOutcome() {
    UI ui = UI.getCurrent();
    ui.getPushConfiguration().setPushMode(PushMode.DISABLED);
    assertFalse(RetiredSessionIdGuard.guardPush(ui));

    ui.getPushConfiguration().setPushMode(PushMode.AUTOMATIC);
    assertTrue(RetiredSessionIdGuard.guardPush(ui));
    var guarded = ui.getInternals().getPushConnection();
    assertTrue(guarded instanceof RetiredSessionIdGuard.GuardedPushConnection);
    assertTrue(RetiredSessionIdGuard.guardPush(ui), "an already guarded UI counts as guarded");
    assertSame(guarded, ui.getInternals().getPushConnection(), "and is not wrapped again");
  }

  // ── fixtures ───────────────────────────────────────────────────────

  private VaadinRequest request(Browser browser) {
    return new VaadinServletRequest(browser.build(httpSession),
        (VaadinServletService) VaadinService.getCurrent());
  }

  /** What a browser sends: method, path, parameters, headers, cookies and the session id. */
  private static final class Browser {
    private String method = "GET";
    private String pathInfo;
    private final Map<String, String> params = new LinkedHashMap<>();
    private final Map<String, String> headers = new LinkedHashMap<>();
    private Cookie cookie;
    private boolean ownSessionId = true;
    private String requestedSessionId;
    private boolean configuresCookie;
    private String cookieName;

    Browser method(String value) {
      method = value;
      return this;
    }

    Browser pathInfo(String value) {
      pathInfo = value;
      return this;
    }

    Browser param(String name, String value) {
      params.put(name, value);
      return this;
    }

    Browser header(String name, String value) {
      headers.put(name, value);
      return this;
    }

    Browser cookie(Cookie value) {
      cookie = value;
      return this;
    }

    Browser requestedSessionId(String value) {
      ownSessionId = false;
      requestedSessionId = value;
      return this;
    }

    Browser cookieName(String value) {
      configuresCookie = true;
      cookieName = value;
      return this;
    }

    MockRequest build(HttpSession session) {
      ServletContext context = configuresCookie ? contextWithCookieName(session, cookieName) : null;
      MockRequest request = new MockRequest(session) {
        @Override
        public String getMethod() {
          return method;
        }

        @Override
        public String getPathInfo() {
          return pathInfo;
        }

        @Override
        public String getRequestedSessionId() {
          return ownSessionId ? super.getRequestedSessionId() : requestedSessionId;
        }

        @Override
        public ServletContext getServletContext() {
          return context == null ? super.getServletContext() : context;
        }
      };
      params.forEach((name, value) -> request.getParameters().put(name, new String[] {value}));
      headers.forEach((name, value) -> request.getHeaders().put(name, List.of(value)));
      if (cookie != null) {
        request.addCookie(cookie);
      }
      return request;
    }

    /** The session's servlet context, with a session-cookie configuration naming {@code name}. */
    private static ServletContext contextWithCookieName(HttpSession session, String name) {
      ServletContext real = session.getServletContext();
      SessionCookieConfig config = (SessionCookieConfig) Proxy.newProxyInstance(
          SessionCookieConfig.class.getClassLoader(), new Class<?>[] {SessionCookieConfig.class},
          (proxy, m, args) -> "getName".equals(m.getName()) ? name : null);
      return (ServletContext) Proxy.newProxyInstance(
          ServletContext.class.getClassLoader(), new Class<?>[] {ServletContext.class},
          (proxy, m, args) -> "getSessionCookieConfig".equals(m.getName())
              ? config
              : m.invoke(real, args));
    }
  }

  /** A response that records the headers, the content type and the error sent. */
  private static final class RecordedResponse {
    final Map<String, String> headers = new LinkedHashMap<>();
    String contentType;
    List<Object> error;
    final VaadinResponse proxy = (VaadinResponse) Proxy.newProxyInstance(
        VaadinResponse.class.getClassLoader(), new Class<?>[] {VaadinResponse.class},
        (p, m, args) -> {
          switch (m.getName()) {
            case "setHeader" -> headers.put((String) args[0], (String) args[1]);
            case "setContentType" -> contentType = (String) args[0];
            case "sendError" -> error = List.of(args[0], args[1]);
            case "hashCode" -> {
              return System.identityHashCode(p);
            }
            case "equals" -> {
              return p == args[0];
            }
            default -> {
              // nothing else is recorded
            }
          }
          return null;
        });
  }
}
