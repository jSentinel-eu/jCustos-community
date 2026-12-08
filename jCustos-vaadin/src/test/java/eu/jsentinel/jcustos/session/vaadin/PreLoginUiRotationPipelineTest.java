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

import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Exchange;
import eu.jsentinel.jcustos.session.vaadin.RequestPipeline.Pending;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.communication.PushConnection;
import com.vaadin.flow.shared.communication.PushMode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB65 (CWE-384, CWE-613): a UI opened under a planted pre-login session id - and the push
 * connection it holds - must not survive the login of the victim in the same session.
 *
 * <p>{@code changeSessionId()} keeps the {@code HttpSession} object, and a WebSocket push
 * connection resolves every later frame against the object of its handshake. The pipeline
 * reproduces exactly that: every request it sends carries the {@code HttpSession} object of
 * the pipeline's browser, whose id the login rotates. Before the fix the attacker's UI, opened
 * before the login, stayed in the session and navigated to the protected view with the
 * victim's identity.
 *
 * <p>Real Vaadin service, router, UIDL and RPC handlers, the real {@link LoginView} and the real
 * {@link LoginSessionRotation}; the push channels are hand-written stand-ins for the browser's
 * WebSocket, as in {@code VaadinJCustosVersionChangeBridgePipelineTest}.
 */
@DisplayName("SB65 — UIs opened before the login do not survive the session id rotation")
class PreLoginUiRotationPipelineTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  private RequestPipeline pipeline;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    LoginListeners.reset();
    SubjectStores.reset();
    VaadinSessionRevocation.reset();
    SubjectStores.setSubjectStore(new VaadinSessionSubjectStore());
    JCustosServiceResolver.setJCustosAuditService(audit);
    AccountView.OPENED_BY_UI.clear();
    Sb65LoginView.entered = null;
    Sb65LoginView.proceed = null;
    pipeline = RequestPipeline.start(Clock.systemUTC(), Sb65LoginView.class, AccountView.class);
    session = pipeline.session();
  }

  @AfterEach
  void stop() {
    Sb65LoginView.release();
    try {
      pipeline.close();
    } finally {
      JCustosServiceResolver.resetAll();
      LoginListeners.reset();
      SubjectStores.reset();
      VaadinSessionRevocation.reset();
    }
  }

  @Test
  @DisplayName("the attacker's pre-login UI is removed, its push disconnected, and its navigation never reaches the protected view")
  void preLoginUi_isCutOffAtTheVictimsLogin() {
    // 1. the attacker: a UI under the planted session id, parked on the login route, with an
    //    open WebSocket
    UI attacker = pipeline.ui();
    pipeline.navigate(Sb65LoginView.class);
    // the client's page-load navigation: installs the UI's history handler, as in a browser
    Exchange pageLoad = navigateOverUidl(attacker, "sb65/login", "");
    assertFalse(pageLoad.internalError(), pageLoad.body());
    TrackingPushChannel attackerSocket = connectPush(attacker);
    String plantedId = pipeline.httpSessionId();

    // 2. the victim opens the application in the same (planted) session and logs in over UIDL
    UI victim = pipeline.openUi();
    pipeline.navigate(victim, Sb65LoginView.class);
    TrackingPushChannel victimSocket = connectPush(victim);
    Sb65LoginView login = (Sb65LoginView) victim.getInternals().getActiveRouterTargetsChain().get(0);
    login.fillIn("alice", "correct horse");
    Exchange loginExchange = pipeline.fire(victim, login.loginButton(), "click");

    assertNull(loginExchange.failure(), "the login request must not fail");
    assertFalse(loginExchange.internalError(), loginExchange.body());
    assertNotEquals(plantedId, pipeline.httpSessionId(), "the login must rotate the session id");
    assertEquals(List.of(victim.getUIId()), AccountView.OPENED_BY_UI,
        "counter-check: the victim reaches the protected view after the login");

    // 3. what is left of the attacker
    assertFalse(session.getUIs().contains(attacker), "the pre-login UI must leave the session");
    assertNull(session.getUIById(attacker.getUIId()),
        "PushHandler.callWithUi and the UIDL handler look the UI up by id - it must be gone");
    assertTrue(attacker.isClosing(), "the pre-login UI must be closed");
    assertTrue(attackerSocket.disconnects.get() >= 1, "the attacker's push connection must be disconnected");
    assertTrue(victimSocket.disconnects.get() >= 1,
        "the victim's socket, opened under the planted id, is disconnected too; the browser reconnects");
    assertTrue(session.getUIs().contains(victim), "the UI of the login lives on");

    // 4. the attacker's navigation over the channel it still holds is not executed
    Exchange attack = navigateOverUidl(attacker, "sb65/account", "link");
    assertEquals(List.of(victim.getUIId()), AccountView.OPENED_BY_UI,
        "the protected view must not be created for the pre-login UI; response: " + attack.body());

    // 5. the audit shows the rotation and the removed UI
    List<SessionInvalidated> invalidated = audit.events().stream()
        .filter(SessionInvalidated.class::isInstance)
        .map(SessionInvalidated.class::cast)
        .toList();
    assertTrue(invalidated.stream().anyMatch(e ->
            !LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED.equals(e.reason())
                && SessionRef.of(plantedId).equals(e.sessionId())),
        "the rotation is audited for the planted id: " + invalidated);
    assertEquals(1, invalidated.stream()
            .filter(e -> LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED.equals(e.reason()))
            .filter(e -> SessionRef.of(plantedId).equals(e.sessionId()))
            .count(),
        "exactly one PreLoginUisDetached event for the planted id: " + invalidated);
  }

  @Test
  @DisplayName("a login without other UIs keeps its UI and emits no PreLoginUisDetached event")
  void singleUi_loginIsUnchanged() {
    UI only = pipeline.ui();
    Sb65LoginView login = pipeline.navigate(Sb65LoginView.class);
    login.fillIn("alice", "correct horse");

    Exchange exchange = pipeline.fire(login.loginButton(), "click");

    assertNull(exchange.failure());
    assertSame(only, session.getUIById(only.getUIId()), "the UI of the login is never removed");
    assertEquals(List.of(only.getUIId()), AccountView.OPENED_BY_UI);
    assertTrue(audit.events().stream()
            .filter(SessionInvalidated.class::isInstance)
            .map(SessionInvalidated.class::cast)
            .noneMatch(e -> LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED.equals(e.reason())),
        "no other UI, no PreLoginUisDetached event: " + audit.events());
  }

  @Test
  @DisplayName("a UI init that resolved the session under the planted id and waited for the login's lock is refused")
  void initQueuedBehindTheLogin_isRefused() {
    UI victim = pipeline.ui();
    Sb65LoginView login = pipeline.navigate(Sb65LoginView.class);
    login.fillIn("alice", "correct horse");
    String plantedId = pipeline.httpSessionId();

    // 1. the victim's login holds the session lock for its whole run - here in the credential
    //    check, as a slow password hash would
    Sb65LoginView.holdNextLogin();
    Pending loginRequest = pipeline.fireAsync(victim, login.loginButton(), "click");
    awaitLatch(Sb65LoginView.entered);

    // 2. meanwhile the attacker sends v-r=init for the protected route with the planted cookie:
    //    Vaadin resolves the HttpSession object under the planted id and queues for the lock
    Pending attackerInit = pipeline.initAsync("sb65/account");
    attackerInit.awaitQueuedForSessionLock();

    // 3. the login completes and rotates the id; the queued init runs afterwards
    Sb65LoginView.release();
    Exchange loginExchange = loginRequest.await();
    Exchange attack = attackerInit.await();
    pipeline.reacquireLock();

    assertNull(loginExchange.failure(), "the login request must not fail");
    assertFalse(loginExchange.internalError(), loginExchange.body());
    assertNotEquals(plantedId, pipeline.httpSessionId(), "the login must rotate the session id");
    assertEquals(List.of(victim.getUIId()), AccountView.OPENED_BY_UI,
        "only the victim reaches the protected view");

    assertNull(attack.failure(), "the refusal is an answer, not a failure: " + attack.failure());
    assertEquals(HttpStatus.FORBIDDEN.code(), attack.status(),
        "the init under the retired id must be refused; body: " + attack.body());
    assertFalse(attack.body().contains("Vaadin-Security-Key") || attack.body().contains("csrfToken"),
        "no CSRF token of any UI may reach the attacker: " + attack.body());
    assertEquals(List.of(victim), List.copyOf(session.getUIs()),
        "no UI may be created in the authenticated session for the queued init");
    assertFalse(((ReentrantLock) session.getLockInstance()).isHeldByCurrentThread()
            && ((ReentrantLock) session.getLockInstance()).getHoldCount() > 1,
        "the lock the guard held for the init is released at the end of the request");
  }

  @Test
  @DisplayName("counter-check: after the login a UI init with the rotated cookie creates its UI")
  void initWithTheRotatedCookie_isServed() {
    UI victim = pipeline.ui();
    Sb65LoginView login = pipeline.navigate(Sb65LoginView.class);
    login.fillIn("alice", "correct horse");
    Exchange loginExchange = pipeline.fire(victim, login.loginButton(), "click");
    assertNull(loginExchange.failure());
    int uisBefore = session.getUIs().size();

    Exchange init = pipeline.init("sb65/login");

    assertNotEquals(HttpStatus.FORBIDDEN.code(), init.status(), "status; body: " + init.body());
    assertNull(init.failure(), "the init must be served: " + init.failure());
    assertEquals(uisBefore + 1, session.getUIs().size(), "the init creates its UI");
    assertFalse(((ReentrantLock) session.getLockInstance()).getHoldCount() > 1,
        "the lock the guard held for the init is released at the end of the request");
  }

  private static void awaitLatch(CountDownLatch latch) {
    try {
      assertTrue(latch.await(20, TimeUnit.SECONDS), "the login never reached the credential check");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  /** The {@code ui-navigate} message the Vaadin client sends for a navigation. */
  private Exchange navigateOverUidl(UI ui, String route, String trigger) {
    return pipeline.uidl(ui, "{\"type\":\"event\",\"node\":"
        + ui.getElement().getNode().getId() + ",\"event\":\"ui-navigate\",\"data\":"
        + "{\"route\":\"" + route + "\",\"query\":\"\",\"appShellTitle\":\"\","
        + "\"historyState\":{\"idx\":1},\"trigger\":\"" + trigger + "\"}}");
  }

  private static TrackingPushChannel connectPush(UI ui) {
    ui.getPushConfiguration().setPushMode(PushMode.AUTOMATIC);
    TrackingPushChannel channel = new TrackingPushChannel();
    ui.getInternals().setPushConnection(channel);
    return channel;
  }

  // ── fixtures ───────────────────────────────────────────────────────

  /** A connected push channel that records its disconnection - the browser's WebSocket. */
  private static final class TrackingPushChannel implements PushConnection {
    private static final long serialVersionUID = 1L;
    final AtomicInteger disconnects = new AtomicInteger();
    private volatile boolean connected = true;

    @Override public void push() {
      // nothing travels in this test
    }

    @Override public void disconnect() {
      disconnects.incrementAndGet();
      connected = false;
    }

    @Override public boolean isConnected() {
      return connected;
    }
  }

  /** Grants when a subject is bound to the session. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(AuthenticatedEvaluator.class)
  public @interface Sb65Authenticated { }

  /** Evaluator of {@link Sb65Authenticated}: the shared {@link CurrentSubject} facade. */
  public static class AuthenticatedEvaluator implements AccessEvaluator<Sb65Authenticated> {
    @Override
    public AccessDecision evaluate(AccessContext context, Sb65Authenticated annotation) {
      return CurrentSubject.current().isPresent()
          ? AccessDecision.granted()
          : AccessDecision.denied("sb65/login", false);
    }
  }

  /** The protected view; records the id of every UI it is created for. */
  @Route("sb65/account")
  @Sb65Authenticated
  public static class AccountView extends Div {
    static final List<Integer> OPENED_BY_UI = new CopyOnWriteArrayList<>();

    public AccountView() {
      OPENED_BY_UI.add(UI.getCurrent().getUIId());
      setText("account data of " + CurrentSubject.current().orElse("?"));
    }
  }

  /** A real {@link LoginView} with an in-memory credential check. */
  @Route("sb65/login")
  public static class Sb65LoginView extends LoginView {

    void fillIn(String user, String password) {
      find(this, TextField.class, TF_USERNAME_ID).setValue(user);
      find(this, PasswordField.class, PF_PASSWORD_ID).setValue(password);
    }

    Button loginButton() {
      return find(this, Button.class, BTN_LOGIN_ID);
    }

    /** Counted down when a login reaches the credential check while it is held. */
    static volatile CountDownLatch entered;
    /** The held login waits for this before it checks the credentials. */
    static volatile CountDownLatch proceed;

    /** Makes the next login wait in the credential check - a slow password hash. */
    static void holdNextLogin() {
      entered = new CountDownLatch(1);
      proceed = new CountDownLatch(1);
    }

    static void release() {
      CountDownLatch gate = proceed;
      if (gate != null) {
        gate.countDown();
      }
    }

    @Override public boolean checkCredentials() {
      CountDownLatch gate = proceed;
      if (gate != null) {
        entered.countDown();
        try {
          if (!gate.await(20, TimeUnit.SECONDS)) {
            throw new IllegalStateException("the held login was never released");
          }
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          throw new IllegalStateException(e);
        }
      }
      if (!"alice".equals(username()) || !"correct horse".equals(password())) {
        return false;
      }
      SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      return true;
    }

    @Override public void navigateToApp() {
      UI.getCurrent().navigate(AccountView.class);
    }

    @Override public void reactOnFailedLogin() {
      // not reached in these tests
    }

    private static <T extends Component> T find(Component root, Class<T> type, String id) {
      if (type.isInstance(root) && id.equals(root.getId().orElse(null))) {
        return type.cast(root);
      }
      return root.getChildren().map(child -> find(child, type, id))
          .filter(Objects::nonNull).findFirst().orElse(null);
    }
  }
}
