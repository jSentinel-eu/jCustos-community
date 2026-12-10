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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.component.internal.UIInternals;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.data.renderer.ComponentRenderer;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.skill.vaadin.LoginBackendServer.Answer;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.BackendRevokingLogoutService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.RestBackendClient;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.PublicHomeView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.admin.SessionsView;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

import static eu.jsentinel.jcustos.demo.skill.vaadin.SkillDemoTestSupport.inSession;
import static eu.jsentinel.jcustos.demo.skill.vaadin.SkillDemoTestSupport.openSecondSession;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB79 (CWE-613): ending a session of the demo frontend revokes its bearer token at the REST
 * backend. Until this fix the demo registered a plain {@code VaadinLogoutService}, which only
 * cleared what the Vaadin server holds; {@code RestBackendClient.logout()} had no caller, and a
 * copied token stayed usable at the backend for up to twelve hours after the sign-out, the
 * timeout or the revocation of the session, with no {@code LogoutPerformed} in the backend
 * audit.
 *
 * <p>No mocks: the demo's real bootstrap (with {@link BackendRevokingLogoutService} and the
 * session-destroy hook of {@code BackendRevocationInitListener}), the real login view, layout
 * and session administration, and a JDK {@code HttpServer} on {@code 127.0.0.1:0} as backend
 * that hands out, accepts and revokes tokens as the {@code jcustos-rest} backend does. Every
 * check of the token is a real {@code GET /api/whoami} with the copied token.
 */
@DisplayName("SB79 — ending a demo session revokes the token at the REST backend")
class BackendLogoutRevocationBrowserlessTest extends BrowserlessTest {

  private static final String SIGN_OUT = "Sign out";
  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private LoginBackendServer backend;

  /** Strong references: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession userSession;
  private VaadinSession adminSession;

  @BeforeEach
  void setUp() throws IOException {
    backend = LoginBackendServer.start();
    System.setProperty(RestBackendClient.BACKEND_URL_PROPERTY, backend.baseUri().toString());
    SkillDemoTestSupport.runDemoBootstrap();
    JCustosServiceResolver.setJCustosAuditService(audit);
    clearInventory();
  }

  @AfterEach
  void tearDown() {
    backend.close();
    System.clearProperty(RestBackendClient.BACKEND_URL_PROPERTY);
    clearInventory();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the bootstrap registers the revoking decorator as logout service")
  void bootstrapRegistersTheRevokingLogoutService() {
    assertInstanceOf(BackendRevokingLogoutService.class, JCustosServiceResolver.logoutService(),
        "a plain VaadinLogoutService never reaches the backend");
  }

  @Test
  @DisplayName("Sign out: the copied token is refused with 401 and the backend audits one LogoutPerformed")
  void signOutRevokesTheTokenAtTheBackend() throws Exception {
    String token = logIn();
    assertEquals(HttpStatus.OK.code(), backend.whoamiStatusFor(token), "precondition: token live");
    PendingAnswer answer = watchAnswer();

    clickSignOut();

    assertEquals(HttpStatus.UNAUTHORIZED.code(), backend.whoamiStatusFor(token),
        "a copy of the token must not outlive the sign-out");
    LogoutPerformed logout = backend.audit().single(LogoutPerformed.class);
    assertEquals(LoginBackendServer.ALICE_ID, logout.subjectId());
    assertEquals(SessionRef.of(token), logout.sessionId());
    assertEquals(LogoutScope.CurrentSession, logout.scope());
    assertSignedOutLocally(answer);
  }

  @Test
  @DisplayName("Revoke in the session administration: the token of the revoked session is refused with 401")
  void revokeInSessionAdministrationRevokesTheToken() throws Exception {
    String token = logIn();
    recordUserSession();

    actAsAdmin(() -> {
      SessionsView view = new SessionsView();
      SessionRecord row = view.grid().getGenericDataView().getItems()
          .filter(r -> r.subjectId().value().equals(LoginBackendServer.ALICE_ID))
          .findFirst().orElseThrow();
      revokeButton(view, row).click();
      return view;
    });

    assertNotEquals(VaadinSessionState.OPEN, inSession(userSession, userSession::getState),
        "precondition: the revocation ended the user's session");
    assertEquals(HttpStatus.UNAUTHORIZED.code(), backend.whoamiStatusFor(token),
        "the revocation must reach the backend");
    assertEquals(LoginBackendServer.ALICE_ID,
        backend.audit().single(LogoutPerformed.class).subjectId());
  }

  @Test
  @DisplayName("Session timeout: destroying the session revokes its token")
  void sessionDestroyRevokesTheToken() throws Exception {
    String token = logIn();

    // what the container's session listener does when the HTTP session times out
    destroyFromContainerThread(userSession);

    assertEquals(VaadinSessionState.CLOSED, inSession(userSession, userSession::getState));
    assertEquals(HttpStatus.UNAUTHORIZED.code(), backend.whoamiStatusFor(token),
        "a timed-out session must not leave a live token at the backend");
    assertEquals(1, backend.audit().all(LogoutPerformed.class).size());
  }

  @Test
  @DisplayName("Backend down at sign-out: the local logout completes and a warning is logged")
  void signOutWithBackendDownStillLogsOutLocally() {
    String token = logIn();
    backend.close();
    PendingAnswer answer = watchAnswer();

    String log = capturingStandardError(this::clickSignOut);

    assertSignedOutLocally(answer);
    assertTrue(log.contains("WARN") && log.contains("Backend logout could not be carried out"),
        "the failed revocation is logged as a warning: " + log);
    assertFalse(log.contains(token), "the token must never appear in the log");
  }

  @Test
  @DisplayName("counter-check: a regular sign-out leaves nothing for the session-destroy hook")
  void signOutDoesNotRevokeTwice() throws Exception {
    String token = logIn();
    VaadinSession signedOut = userSession;

    clickSignOut();
    // the container destroys the closed session later; nothing is left to revoke
    destroyFromContainerThread(signedOut);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), backend.whoamiStatusFor(token));
    assertEquals(1, backend.logoutCalls(), "one revocation per session");
  }

  // ── helpers ────────────────────────────────────────────────────

  /** Signs in through the real login view against the backend; returns the issued token. */
  private String logIn() {
    String token = "tok-" + UUID.randomUUID();
    backend.answerLoginWith(Answer.token(token));
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("alice");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue("correct-password");
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();

    userSession = VaadinSession.getCurrent();
    assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isPresent(),
        "precondition: signed in");
    assertEquals(token, RestBackendClient.tokenOf(userSession),
        "precondition: the session holds the backend token");
    return token;
  }

  /**
   * Clicks the "Sign out" button of the demo's {@code MainLayout}. After the click listener
   * has run, browserless flushes the focus of the UI - which belongs to the session the
   * logout has just closed and fails there. Only that harness step is tolerated; what the
   * product did is asserted by the caller.
   */
  private void clickSignOut() {
    navigate(PublicHomeView.class);
    try {
      test($(Button.class).withText(SIGN_OUT).single()).click();
    } catch (RuntimeException afterTheListener) {
      boolean focusFlushOfTheClosedUi = Arrays.stream(afterTheListener.getStackTrace())
          .anyMatch(frame -> frame.getClassName().equals("com.vaadin.browserless.FocusTracker"));
      if (!focusFlushOfTheClosedUi) {
        throw afterTheListener;
      }
    }
  }

  /**
   * The local half of the logout: the subject is dropped, the session closed, and the page
   * sent to the login route.
   */
  private void assertSignedOutLocally(PendingAnswer answer) {
    assertNull(inSession(answer.session(), () -> answer.session().getAttribute(User.class)),
        "the subject is dropped");
    assertNotEquals(VaadinSessionState.OPEN,
        inSession(answer.session(), answer.session()::getState), "the Vaadin session is closed");
    List<PendingJavaScriptInvocation> sent = answer.lastAnswer().isEmpty()
        ? pendingJavaScript(answer.ui()) : answer.lastAnswer();
    assertTrue(sent.stream()
            .map(PendingJavaScriptInvocation::getInvocation)
            .anyMatch(js -> js.getExpression().contains("window.open")
                && List.of("/" + MyLoginView.NAV, "_self").equals(js.getParameters())),
        "the page must be sent to /" + MyLoginView.NAV + ": " + sent);
  }

  /**
   * Watches the current UI for the redirect the logout queues. The browserless mock discards
   * the UI's queued JavaScript when it detaches the UI from the closed session, so the queue
   * is copied at that moment.
   */
  private static PendingAnswer watchAnswer() {
    UI ui = UI.getCurrent();
    List<PendingJavaScriptInvocation> lastAnswer = new ArrayList<>();
    ui.addDetachListener(detach -> {
      if (lastAnswer.isEmpty()) {
        lastAnswer.addAll(pendingJavaScript(ui));
      }
    });
    return new PendingAnswer(VaadinSession.getCurrent(), ui, lastAnswer);
  }

  /** The session and UI before the sign-out, and the JavaScript queued when it ended. */
  private record PendingAnswer(VaadinSession session, UI ui,
                               List<PendingJavaScriptInvocation> lastAnswer) {
  }

  /** The queued JavaScript of {@code ui}, read from its field (the accessors check the lock). */
  @SuppressWarnings("unchecked")
  private static List<PendingJavaScriptInvocation> pendingJavaScript(UI ui) {
    try {
      Field queue = UIInternals.class.getDeclaredField("pendingJsInvocations");
      queue.setAccessible(true);
      return List.copyOf((Collection<PendingJavaScriptInvocation>) queue.get(ui.getInternals()));
    } catch (ReflectiveOperationException unexpected) {
      throw new AssertionError("cannot read the pending JavaScript of " + ui, unexpected);
    }
  }

  /** Records the user's session under the reference of its live id, as the login hook does. */
  private void recordUserSession() {
    Instant now = Instant.now();
    String reference = SessionRef.of(userSession.getSession().getId());
    SessionStoreProvider.sessionStore().save(new SessionRecord(SessionId.of(reference),
        SubjectId.of(LoginBackendServer.ALICE_ID), TenantId.DEFAULT, now, now,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));
  }

  /**
   * Runs {@code action} on a second session of the same service, as the administrator's
   * request thread would: the user's request is over, so the user's session lock is released
   * for the duration and restored afterwards (see {@code SessionRevocationBrowserlessTest}).
   */
  private <T> T actAsAdmin(Supplier<T> action) {
    Map<Class<?>, CurrentInstance> usersInstances = CurrentInstance.getInstances();
    if (adminSession == null) {
      adminSession = openSecondSession();
    }
    ReentrantLock usersLock = (ReentrantLock) VaadinSession.getCurrent().getLockInstance();
    int holds = usersLock.getHoldCount();
    for (int i = 0; i < holds; i++) {
      usersLock.unlock();
    }
    CurrentInstance.clearAll();
    VaadinSession.setCurrent(adminSession);
    adminSession.getLockInstance().lock();
    try {
      SubjectStores.subjectStore().setCurrentSubject(ADMIN, User.class);
      return action.get();
    } finally {
      adminSession.getLockInstance().unlock();
      for (int i = 0; i < holds; i++) {
        usersLock.lock();
      }
      CurrentInstance.clearAll();
      CurrentInstance.restoreInstances(usersInstances);
    }
  }

  /**
   * Destroys {@code session} from another thread, as the servlet container's session
   * listener does when a session times out: the test thread's request is over, so its
   * session lock is released for the duration and restored afterwards.
   */
  private static void destroyFromContainerThread(VaadinSession session) throws InterruptedException {
    VaadinSession current = VaadinSession.getCurrent();
    ReentrantLock lock = current == null ? null : (ReentrantLock) current.getLockInstance();
    int holds = lock == null ? 0 : lock.getHoldCount();
    for (int i = 0; i < holds; i++) {
      lock.unlock();
    }
    try {
      Thread container = Thread.ofPlatform().name("container-session-timeout")
          .start(() -> session.getService().fireSessionDestroy(session));
      container.join(Duration.ofSeconds(30));
      assertFalse(container.isAlive(), "the session destroy did not finish");
    } finally {
      for (int i = 0; i < holds; i++) {
        lock.lock();
      }
    }
  }

  @SuppressWarnings("unchecked")
  private static Button revokeButton(SessionsView view, SessionRecord row) {
    var renderer = (ComponentRenderer<Button, SessionRecord>)
        view.grid().getColumnByKey("action").getRenderer();
    return renderer.createComponent(row);
  }

  /** Runs {@code action} and returns what it wrote to standard error (slf4j-simple's target). */
  private static String capturingStandardError(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static void clearInventory() {
    SessionStoreProvider.sessionStore().findAll()
        .forEach(r -> SessionStoreProvider.sessionStore().delete(r.sessionId()));
  }
}
