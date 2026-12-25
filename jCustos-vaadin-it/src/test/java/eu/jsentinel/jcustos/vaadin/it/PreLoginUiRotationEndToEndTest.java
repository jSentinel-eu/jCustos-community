/**
 * Copyright © 2026 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.vaadin.it;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.communication.PushConnection;
import com.vaadin.flow.shared.ApplicationConstants;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.vaadin.it.Sb65Application.AccountView;
import eu.jsentinel.jcustos.vaadin.it.Sb65Application.Sb65LoginView;
import eu.jsentinel.jcustos.vaadin.it.WireBrowser.ClientUi;
import eu.jsentinel.jcustos.vaadin.it.WireBrowser.PushSocket;
import eu.jsentinel.jcustos.vaadin.it.WireBrowser.Response;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB65 (CWE-384, CWE-613) end to end: a UI and a push WebSocket opened under a planted
 * pre-login session id do not survive the victim's login, on a real servlet container and a
 * real WebSocket transport.
 *
 * <p>Embedded Jetty 12 (ee11) with JSR-356 on the loopback interface, Vaadin in production
 * mode with Atmosphere's {@code JSR356Endpoint}, jCustos wired through
 * {@code VaadinSecurity.bootstrap()} and its listeners from {@code META-INF/services}. The
 * clients are {@link HttpClient} and {@link java.net.http.WebSocket} of the JDK; they send
 * what the Vaadin client engine sends. Unlike {@code PreLoginUiRotationPipelineTest} in
 * {@code jCustos-vaadin}, whose push channel is a hand-written stand-in, these tests run the
 * path through Atmosphere: the handshake session of the {@code JSR356Endpoint},
 * {@code PushHandler.callWithUi} after the UI was removed, and the attach of a transport in
 * {@code AtmospherePushConnection.connect}.
 *
 * <p>The attacker and the victim share the planted cookie X. The server side - the
 * {@link VaadinSession}, its UIs and their push connections - is inspected in-process under
 * the session lock; everything the clients do goes over the network.
 */
@DisplayName("SB65 end to end — Jetty, JSR-356 WebSocket: pre-login UIs and queued requests do not survive the login")
class PreLoginUiRotationEndToEndTest {

  private static final Duration TIMEOUT = WireBrowser.TIMEOUT;
  /** How long a socket that must stay silent is watched. */
  private static final Duration QUIET = Duration.ofSeconds(2);

  private static EmbeddedVaadinServer server;
  private static HttpClient http;

  private final List<PushSocket> sockets = new ArrayList<>();

  @BeforeAll
  static void startServer() throws Exception {
    server = EmbeddedVaadinServer.start(Sb65Application::bootstrap, Sb65Application.Shell.class,
        Sb65LoginView.class, AccountView.class);
    http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    assertNotNull(Sb65Application.RUNTIME.get(), "the security bootstrap must have run");
  }

  @AfterAll
  static void stopServer() throws Exception {
    if (http != null) {
      http.close();
    }
    if (server != null) {
      server.close();
    }
  }

  @BeforeEach
  void reset() {
    Sb65LoginView.reset();
    AccountView.OPENED_BY_UI.clear();
    Sb65Application.AUDIT.clear();
  }

  @AfterEach
  void release() {
    Sb65LoginView.reset();
    sockets.forEach(PushSocket::abort);
  }

  @Test
  @DisplayName("the attacker's UI is removed, its WebSocket closed, and its navigation never reaches the protected view")
  void preLoginUiAndSocket_areCutOffAtTheVictimsLogin() {
    // 1. the attacker: a UI under the planted id X, parked on the login route, with an open
    //    push WebSocket
    WireBrowser attacker = new WireBrowser(http, server.base(), null);
    ClientUi attackerUi = attacker.open(Sb65Application.LOGIN_ROUTE);
    String plantedId = attacker.sessionId();
    assertNotNull(plantedId, "the attacker's first request must create the session");
    VaadinSession session = sessionOf(plantedId);
    PushSocket attackerSocket = connected(attacker.openPush(attackerUi));
    assertTrue(awaitPushConnected(session, attackerUi.uiId),
        "precondition: the attacker's push connection is attached to its UI");

    // 2. the victim's browser carries the planted cookie X and logs in over UIDL
    WireBrowser victim = new WireBrowser(http, server.base(), plantedId);
    ClientUi victimUi = victim.open(Sb65Application.LOGIN_ROUTE);
    assertNotEquals(attackerUi.uiId, victimUi.uiId, "two UIs in one session");
    Response login = victim.uidl(victimUi, loginRpc(victimUi));

    assertEquals(HttpStatus.OK.code(), login.status(), login.body());
    assertTrue(login.setSessionId().isPresent(), "the login response must set the rotated cookie");
    String rotatedId = victim.sessionId();
    assertNotEquals(plantedId, rotatedId, "the login must rotate the session id");
    assertEquals(List.of(victimUi.uiId), AccountView.OPENED_BY_UI,
        "counter-check: the victim reaches the protected view after the login");

    // 3. the attacker navigates over the WebSocket it opened before the login - the channel
    //    Atmosphere resolves against the handshake session, which changeSessionId() keeps -
    //    and over XHR with the planted cookie; neither is executed
    boolean sentOverSocket = attackerSocket.sendUidl(WireBrowser.uidlMessage(attackerUi,
        WireBrowser.navigate(attackerUi, Sb65Application.ACCOUNT_ROUTE, "link")));
    Response navigation = attacker.uidl(attackerUi,
        WireBrowser.navigate(attackerUi, Sb65Application.ACCOUNT_ROUTE, "link"));
    assertTrue(navigation.sessionExpired(),
        "the navigation under the planted id must be answered with session expired: "
            + navigation.body());
    // a frame the server accepted is handled on a container thread; give it the time
    sleep(QUIET);
    assertEquals(List.of(victimUi.uiId), AccountView.OPENED_BY_UI,
        "the protected view must never be created for the attacker's UI (sent over the socket: "
            + sentOverSocket + ")");

    // 4. what is left of the attacker on the server and on the wire
    assertTrue(attackerSocket.awaitClosed(TIMEOUT),
        "the attacker's push WebSocket must be closed by the server");
    assertNull(inSession(session, () -> session.getUIById(attackerUi.uiId)),
        "the pre-login UI must leave the session - PushHandler.callWithUi looks it up by id");
    assertTrue(inSession(session, () -> session.getUIById(victimUi.uiId) != null),
        "the UI of the login lives on");
    assertTrue(attacker.openPushAsync(attackerUi)
            .thenApply(this::connected)
            .thenApply(socket -> socket.awaitMessage(WireBrowser::sessionExpired, TIMEOUT).isPresent()
                || socket.awaitClosed(TIMEOUT))
            .exceptionally(handshakeRefused -> true)
            .join(),
        "a new push WebSocket under the planted id must not reach the removed UI");

    // 5. the audit shows the rotation and the removed UI under the planted id
    String plantedRef = SessionRef.of(httpSessionIdOf(plantedId));
    List<SessionInvalidated> invalidated = Sb65Application.AUDIT.all(SessionInvalidated.class);
    assertTrue(invalidated.stream().anyMatch(e ->
            !LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED.equals(e.reason())
                && plantedRef.equals(e.sessionId())),
        "the rotation is audited for the planted id: " + invalidated);
    assertEquals(1, invalidated.stream()
            .filter(e -> LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED.equals(e.reason()))
            .filter(e -> plantedRef.equals(e.sessionId()))
            .count(),
        "exactly one PreLoginUisDetached event for the planted id: " + invalidated);

    // 6. counter-check: the victim's browser reconnects push with the rotated cookie Y, and
    //    the server reaches the protected view over it
    PushSocket victimSocket = connected(victim.openPush(victimUi));
    assertTrue(awaitPushConnected(session, victimUi.uiId),
        "the victim's push connection with the rotated cookie is attached");
    String marker = "pushed to the victim " + System.nanoTime();
    pushToUi(session, victimUi.uiId, marker);
    assertTrue(victimSocket.awaitMessage(message -> message.contains(marker), TIMEOUT).isPresent(),
        "the victim's reconnected socket receives the push of the protected view");
  }

  @Test
  @DisplayName("a v-r=init that resolved the session under the planted id and waited for the login's lock is refused")
  void initQueuedBehindTheLogin_isRefused() throws Exception {
    WireBrowser victim = new WireBrowser(http, server.base(), null);
    ClientUi victimUi = victim.open(Sb65Application.LOGIN_ROUTE);
    String plantedId = victim.sessionId();
    VaadinSession session = sessionOf(plantedId);
    WireBrowser attacker = new WireBrowser(http, server.base(), plantedId);

    // 1. the victim's login holds the session lock for its whole run - here in the credential
    //    check, as a slow password hash would
    Sb65LoginView.holdNextLogin();
    CompletableFuture<Response> login = victim.uidlAsync(victimUi, loginRpc(victimUi));
    awaitLatch(Sb65LoginView.entered);

    // 2. meanwhile the attacker sends v-r=init with the planted cookie: Jetty resolves the
    //    session under X, Vaadin queues for the lock the login holds
    CompletableFuture<Response> init = attacker.initRequestAsync(Sb65Application.ACCOUNT_ROUTE);
    awaitQueuedForLock(session);

    // 3. the login completes and rotates the id; the queued init runs afterwards
    Sb65LoginView.release();
    Response loginResponse = await(login);
    Response attack = await(init);

    assertEquals(HttpStatus.OK.code(), loginResponse.status(), loginResponse.body());
    assertNotEquals(plantedId, victim.sessionId(), "the login must rotate the session id");
    assertEquals(List.of(victimUi.uiId), AccountView.OPENED_BY_UI,
        "only the victim reaches the protected view");
    assertEquals(HttpStatus.FORBIDDEN.code(), attack.status(),
        "the init under the retired id must be refused; body: " + attack.body());
    assertFalse(attack.body().contains(ApplicationConstants.UIDL_SECURITY_TOKEN_ID)
            || attack.body().contains(ApplicationConstants.UIDL_PUSH_ID),
        "no CSRF token or push id may reach the attacker: " + attack.body());
    assertEquals(List.of(victimUi.uiId),
        inSession(session, () -> session.getUIs().stream().map(UI::getUIId).toList()),
        "no UI may be created in the authenticated session for the queued init");

    // counter-check: with the rotated cookie, the victim's browser creates a UI
    Response reload = victim.initRequest(Sb65Application.ACCOUNT_ROUTE);
    assertEquals(HttpStatus.OK.code(), reload.status(), reload.body());
    assertTrue(reload.body().contains(ApplicationConstants.UIDL_SECURITY_TOKEN_ID), reload.body());
  }

  @Test
  @DisplayName("a push handshake made under the planted id while the login held the lock does not attach to the logged-in UI")
  void pushHandshakeQueuedBehindTheLogin_isRefused() throws Exception {
    WireBrowser victim = new WireBrowser(http, server.base(), null);
    ClientUi victimUi = victim.open(Sb65Application.LOGIN_ROUTE);
    String plantedId = victim.sessionId();
    VaadinSession session = sessionOf(plantedId);
    // the attacker shares the session: its own UI tells it the session-wide push id, and the
    // UI ids of a session are sequential
    WireBrowser attacker = new WireBrowser(http, server.base(), plantedId);
    ClientUi attackerUi = attacker.open(Sb65Application.LOGIN_ROUTE);
    assertEquals(victimUi.pushId, attackerUi.pushId, "precondition: the push id is session-wide");
    ClientUi target = new ClientUi(victimUi.uiId, attackerUi.csrfToken, attackerUi.pushId);

    // 1. the victim's login holds the session lock in the credential check
    Sb65LoginView.holdNextLogin();
    CompletableFuture<Response> login = victim.uidlAsync(victimUi, loginRpc(victimUi));
    awaitLatch(Sb65LoginView.entered);

    // 2. the attacker opens a push WebSocket for the victim's UI with the planted cookie: the
    //    JSR-356 handshake binds the session under X, PushHandler queues for the lock
    PushSocket attackerSocket = connected(attacker.openPush(target));
    awaitQueuedForLock(session);

    // 3. the login completes; the queued connection is handled afterwards
    Sb65LoginView.release();
    Response loginResponse = await(login);
    assertEquals(HttpStatus.OK.code(), loginResponse.status(), loginResponse.body());
    assertNotEquals(plantedId, victim.sessionId(), "the login must rotate the session id");

    assertTrue(attackerSocket.awaitMessage(WireBrowser::sessionExpired, TIMEOUT).isPresent()
            || attackerSocket.awaitClosed(TIMEOUT),
        "the queued connection under the retired id must be answered with session expired");
    assertFalse(inSession(session, () -> pushConnectionOf(session, victimUi.uiId).isConnected()),
        "the attacker's transport must not be attached to the logged-in UI");
    pushToUi(session, victimUi.uiId, "secret of the victim");
    assertTrue(attackerSocket.awaitMessage(message -> message.contains("secret of the victim"), QUIET)
            .isEmpty(),
        "nothing of the authenticated UI may reach the attacker's socket");

    // counter-check: the victim's browser reconnects with the rotated cookie and is attached
    PushSocket victimSocket = connected(victim.openPush(victimUi));
    assertTrue(awaitPushConnected(session, victimUi.uiId),
        "the victim's push connection with the rotated cookie is attached");
    String marker = "pushed to the victim " + System.nanoTime();
    pushToUi(session, victimUi.uiId, marker);
    assertTrue(victimSocket.awaitMessage(message -> message.contains(marker), TIMEOUT).isPresent(),
        "the victim's reconnected socket receives pushes");
  }

  // ── client steps ──────────────────────────────────────────────────

  /** Fills in the form and clicks the button, in one UIDL request, as the client engine sends it. */
  private static String[] loginRpc(ClientUi ui) {
    return new String[] {
        WireBrowser.setValue(ui, LoginView.TF_USERNAME_ID, Sb65Application.USER),
        WireBrowser.setValue(ui, LoginView.PF_PASSWORD_ID, Sb65Application.PASSWORD),
        WireBrowser.event(ui, LoginView.BTN_LOGIN_ID, "click")
    };
  }

  private PushSocket connected(PushSocket socket) {
    sockets.add(socket);
    return socket;
  }

  // ── server side ───────────────────────────────────────────────────

  /** The Vaadin session behind a session cookie value. */
  private static VaadinSession sessionOf(String cookieValue) {
    String id = httpSessionIdOf(cookieValue);
    return EmbeddedVaadinServer.SESSIONS.stream()
        .filter(each -> each.getSession() != null && id.equals(each.getSession().getId()))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("no Vaadin session for the cookie"));
  }

  /** Jetty's cookie value carries the worker name after a dot; the session id does not. */
  private static String httpSessionIdOf(String cookieValue) {
    int suffix = cookieValue.lastIndexOf('.');
    return suffix > 0 ? cookieValue.substring(0, suffix) : cookieValue;
  }

  private static <T> T inSession(VaadinSession session, Supplier<T> query) {
    session.lock();
    try {
      return query.get();
    } finally {
      session.unlock();
    }
  }

  private static PushConnection pushConnectionOf(VaadinSession session, int uiId) {
    UI ui = session.getUIById(uiId);
    assertNotNull(ui, "UI " + uiId + " is not in the session");
    return ui.getInternals().getPushConnection();
  }

  private static boolean awaitPushConnected(VaadinSession session, int uiId) {
    long deadline = System.nanoTime() + TIMEOUT.toNanos();
    while (System.nanoTime() < deadline) {
      if (inSession(session, () -> {
        PushConnection push = pushConnectionOf(session, uiId);
        return push != null && push.isConnected();
      })) {
        return true;
      }
      pause();
    }
    return false;
  }

  /** Changes the UI on the server; Vaadin pushes the change when the lock is released. */
  private static void pushToUi(VaadinSession session, int uiId, String text) {
    UI ui = inSession(session, () -> session.getUIById(uiId));
    assertNotNull(ui, "UI " + uiId + " is not in the session");
    ui.access(() -> ui.add(new Span(text)));
  }

  private static void awaitQueuedForLock(VaadinSession session) {
    ReentrantLock lock = (ReentrantLock) session.getLockInstance();
    long deadline = System.nanoTime() + TIMEOUT.toNanos();
    while (System.nanoTime() < deadline) {
      if (lock.hasQueuedThreads()) {
        return;
      }
      pause();
    }
    throw new AssertionError("the request never queued for the session lock the login holds");
  }

  private static void awaitLatch(CountDownLatch latch) {
    try {
      assertTrue(latch.await(TIMEOUT.toSeconds(), TimeUnit.SECONDS),
          "the login never reached the credential check");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private static <T> T await(CompletableFuture<T> future) throws Exception {
    try {
      return future.get(TIMEOUT.toSeconds(), TimeUnit.SECONDS);
    } catch (ExecutionException | TimeoutException e) {
      throw new AssertionError("the request did not complete", e);
    }
  }

  private static void pause() {
    sleep(Duration.ofMillis(20));
  }

  private static void sleep(Duration duration) {
    try {
      Thread.sleep(duration);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }
}
