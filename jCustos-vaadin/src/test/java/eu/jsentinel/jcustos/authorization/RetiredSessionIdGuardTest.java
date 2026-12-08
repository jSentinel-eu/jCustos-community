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

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.communication.AtmospherePushConnection;
import com.vaadin.flow.server.communication.PushConnection;
import com.vaadin.flow.shared.communication.PushMode;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.atmosphere.cpr.AtmosphereRequestImpl;
import org.atmosphere.cpr.AtmosphereResource;
import org.atmosphere.cpr.AtmosphereResponse;
import org.atmosphere.cpr.Broadcaster;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB65 (CWE-384): the login records the retired session id, and the push connection of the
 * login's UI refuses a transport whose handshake was made under that id - the WebSocket an
 * attacker opened with the planted cookie before the login and whose connection attempt
 * waited for the session lock the login held.
 *
 * <p>Browserless with real Vaadin sessions, UIs and Vaadin's own
 * {@link AtmospherePushConnection}. The handshake requests are Atmosphere's real
 * {@link AtmosphereRequestImpl}, built from the handshake cookies as Atmosphere's JSR-356
 * endpoint builds them; the socket ({@link AtmosphereResource}) is a JDK dynamic proxy that
 * records what reaches it.
 */
@DisplayName("SB65 — retired session ids: register and guarded push connection")
class RetiredSessionIdGuardTest extends BrowserlessTest {

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the login records the reference of the retired id, never the id itself")
  void login_recordsTheRetiredId() {
    VaadinSession session = VaadinSession.getCurrent();
    String planted = session.getSession().getId();
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    LoginSessionRotation.Outcome outcome = LoginSessionRotation.afterLogin();

    assertTrue(outcome.rotated(), outcome.toString());
    RetiredSessionIdGuard.Retired retired = RetiredSessionIdGuard.retiredOf(session);
    assertNotNull(retired, "the rotation must record the retired id");
    assertEquals(List.of(SessionRef.of(planted)), retired.refs());
    assertFalse(retired.refs().contains(planted), "only the reference is kept (JS-SEC-117)");
    assertEquals(RetiredSessionIdGuard.DEFAULT_SESSION_COOKIE, retired.cookieName(),
        "a container without a configured cookie name uses the servlet default");
  }

  @Test
  @DisplayName("a request presenting the retired id - also with a container suffix - is recognised; the current id wins")
  void presentsRetiredId_matchesCookiesAndRequestedId() {
    VaadinSession session = VaadinSession.getCurrent();
    String planted = session.getSession().getId();
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginSessionRotation.afterLogin();
    String current = session.getSession().getId();

    assertTrue(RetiredSessionIdGuard.presentsRetiredId(session, handshake(cookie(planted))));
    assertTrue(RetiredSessionIdGuard.presentsRetiredId(session, handshake(cookie(planted + ".node0"))),
        "Jetty's cookie carries a worker suffix that HttpSession.getId() omits");
    assertFalse(RetiredSessionIdGuard.presentsRetiredId(session, handshake(cookie(current))));
    assertFalse(RetiredSessionIdGuard.presentsRetiredId(session,
            handshake(cookie(planted), cookie(current))),
        "a browser that presents the current id as well is the user's own");
    assertFalse(RetiredSessionIdGuard.presentsRetiredId(session,
        handshake(new Cookie("OTHER_SESSION", planted))), "only the session cookie counts");
    assertFalse(RetiredSessionIdGuard.presentsRetiredId(session, handshake()));
  }

  @Test
  @DisplayName("the login's UI refuses a push handshake made under the retired id, and accepts the browser's reconnect with the rotated id")
  void guardedPush_refusesTheRetiredHandshake() {
    VaadinSession session = VaadinSession.getCurrent();
    UI ui = UI.getCurrent();
    ui.getPushConfiguration().setPushMode(PushMode.AUTOMATIC);
    assertInstanceOf(AtmospherePushConnection.class, ui.getInternals().getPushConnection());
    String planted = session.getSession().getId();

    // before the login: the victim's socket, and the attacker's handshake under the same
    // planted id, whose connection attempt now waits for the lock the login holds
    RecordingSocket victimSocket = new RecordingSocket(handshake(cookie(planted)));
    atmosphere(ui).connect(victimSocket.resource);
    RecordingSocket attackerSocket = new RecordingSocket(handshake(cookie(planted)));

    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    LoginSessionRotation.Outcome outcome = LoginSessionRotation.afterLogin();
    assertTrue(outcome.rotated(), outcome.toString());
    assertTrue(victimSocket.closed(), "the socket opened under the planted id is closed at the login");

    // what PushHandler.establishCallback does under the session lock
    AtmospherePushConnection afterLogin = atmosphere(ui);
    afterLogin.connect(attackerSocket.resource);
    assertFalse(afterLogin.isConnected(), "the handshake made under the retired id must not attach");
    assertTrue(attackerSocket.answered().contains("\"sessionExpired\":true"),
        "the refused socket is told the session expired: " + attackerSocket.answered());
    assertTrue(attackerSocket.resumed(), "and the refused socket is let go");

    // a pending change reaches the browser's reconnect, never the refused socket
    ui.getInternals().getPushConnection().push();
    RecordingSocket reconnect = new RecordingSocket(handshake(cookie(session.getSession().getId())));
    afterLogin.connect(reconnect.resource);
    assertTrue(afterLogin.isConnected(), "the reconnect with the rotated cookie attaches");
    assertFalse(reconnect.broadcasts.isEmpty(), "the pending push goes to the reconnect");
    assertTrue(attackerSocket.broadcasts.isEmpty(), "nothing was ever sent to the refused socket");
  }

  @Test
  @DisplayName("a UI with push switched off keeps the connection it has; nothing is installed")
  void uiWithoutPush_isUntouched() {
    UI ui = UI.getCurrent();
    ui.getPushConfiguration().setPushMode(PushMode.DISABLED);
    PushConnection before = ui.getInternals().getPushConnection();
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    LoginSessionRotation.Outcome outcome = LoginSessionRotation.afterLogin();

    assertTrue(outcome.rotated(), outcome.toString());
    assertSame(before, ui.getInternals().getPushConnection(),
        "without push Vaadin attaches nothing, so the guard leaves the UI alone");
  }

  // ── fixtures ───────────────────────────────────────────────────────

  private static AtmospherePushConnection atmosphere(UI ui) {
    return (AtmospherePushConnection) ui.getInternals().getPushConnection();
  }

  private static Cookie cookie(String value) {
    return new Cookie(RetiredSessionIdGuard.DEFAULT_SESSION_COOKIE, value);
  }

  /** The request Atmosphere's JSR-356 endpoint builds from a handshake: its cookies only. */
  private static HttpServletRequest handshake(Cookie... cookies) {
    return new AtmosphereRequestImpl.Builder()
        .cookies(new LinkedHashSet<>(List.of(cookies)))
        .build();
  }

  /** A socket: records what the push connection sends to it and whether it was let go. */
  private static final class RecordingSocket {
    final List<Object> broadcasts = new CopyOnWriteArrayList<>();
    private final List<String> calls = new CopyOnWriteArrayList<>();
    private final StringWriter written = new StringWriter();
    final AtmosphereResource resource;

    RecordingSocket(HttpServletRequest handshake) {
      Broadcaster broadcaster = proxy(Broadcaster.class, (method, args) -> {
        if ("broadcast".equals(method) && args != null && args.length >= 1) {
          broadcasts.add(args[0]);
          return CompletableFuture.completedFuture(args[0]);
        }
        return null;
      });
      PrintWriter writer = new PrintWriter(written, true);
      AtmosphereResponse response = proxy(AtmosphereResponse.class,
          (method, args) -> "getWriter".equals(method) ? writer : null);
      AtmosphereResource[] self = new AtmosphereResource[1];
      self[0] = proxy(AtmosphereResource.class, (method, args) -> {
        calls.add(method);
        return switch (method) {
          case "getRequest" -> handshake;
          case "getResponse" -> response;
          case "getBroadcaster" -> broadcaster;
          case "uuid" -> "socket-" + System.identityHashCode(this);
          case "resume", "suspend" -> self[0];
          default -> null;
        };
      });
      this.resource = self[0];
    }

    boolean closed() {
      return calls.contains("close");
    }

    boolean resumed() {
      return calls.contains("resume");
    }

    String answered() {
      return written.toString();
    }
  }

  private interface Answer {
    Object answer(String method, Object[] args) throws Throwable;
  }

  /** A JDK dynamic proxy; unanswered calls return the default of their return type. */
  @SuppressWarnings("unchecked")
  private static <T> T proxy(Class<T> type, Answer answer) {
    return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
        (proxy, method, args) -> {
          switch (method.getName()) {
            case "equals" -> {
              return proxy == args[0];
            }
            case "hashCode" -> {
              return System.identityHashCode(proxy);
            }
            case "toString" -> {
              return type.getSimpleName() + "@" + System.identityHashCode(proxy);
            }
            default -> {
              // handled below
            }
          }
          Object result = answer.answer(method.getName(), args);
          if (result != null) {
            return result;
          }
          Class<?> returns = method.getReturnType();
          if (returns == boolean.class) {
            return false;
          }
          if (returns == int.class) {
            return 0;
          }
          if (returns == long.class) {
            return 0L;
          }
          return null;
        });
  }
}
