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
package eu.jsentinel.jcustos.demo.app.browserless;

import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.security.services.DemoSessionStoreProvider;
import eu.jsentinel.jcustos.demo.app.security.services.DemoSessionStoreTestAccess;
import eu.jsentinel.jcustos.demo.app.views.MainView;
import eu.jsentinel.jcustos.demo.app.views.MyLoginView;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL106 (CWE-613, CWE-390, CWE-770): the demo's session inventory shows the sessions that
 * live. Sign-out and the end of a session through the service's destroy path remove the
 * record, repeated logins do not grow the store, and a login whose session cannot be recorded
 * is undone instead of staying signed in where no administrator can revoke it.
 * <p>
 * No mocks: the demo's real {@link MyLoginView}, {@link MainView} with its real
 * {@code VaadinLogoutService}, the demo's sweeping in-memory store and the session-destroy
 * listener the demo's {@code BootstrapServiceInitListener} registers. The failing store is a
 * real {@link SessionStore} implementation of the test sources; the WARN line is read from the
 * test logging binding slf4j-simple, which writes to the current {@code System.err}.
 */
@DisplayName("SL106 — the demo's session inventory follows sign-out and session end")
class SessionInventoryLifecycleBrowserlessTest extends BrowserlessTest {

  private static final MyUser PLAIN = new MyUser(7L, "Plain", EnumSet.of(AuthorizationRole.USER));
  private static final MyUser ADMIN = new MyUser(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final String PASSWORD = "plain-pass-12";

  /** The accounts exist before the Vaadin service starts, so the bootstrap finds an administrator. */
  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    try {
      System.setProperty("security.bootstrap.mode", "DISABLED");
      var field = BootstrapWiring.class.getDeclaredField("current");
      field.setAccessible(true);
      field.set(null, null);
      JCustosServiceResolver.resetAll();
      DemoUserDirectoryProvider.reset();
      DemoUserDirectoryProvider.directory().addUser("plain", PASSWORD, PLAIN);
      // the DISABLED bootstrap refuses to start without an administrator
      DemoUserDirectoryProvider.directory().addUser("admin", "admin-pass-1", ADMIN);
      clearInventory();
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
    super.initVaadinEnvironment();
  }

  @AfterEach
  void tearDown() {
    clearInventory();
    JCustosServiceResolver.resetAll();
    DemoUserDirectoryProvider.reset();
    System.clearProperty("security.bootstrap.mode");
  }

  @Test
  @DisplayName("a login records exactly one ACTIVE record under the reference of the session id")
  void loginRecordsOneActiveRecord() {
    String sessionId = logIn();

    List<SessionRecord> records = DemoSessionStoreProvider.sessionStore().findAll();
    assertEquals(1, records.size(), records.toString());
    assertEquals(DemoSessionStoreProvider.recordIdOf(sessionId), records.getFirst().sessionId());
    assertEquals(SessionStatus.ACTIVE, records.getFirst().status());
  }

  @Test
  @DisplayName("sign-out removes the session's record: no ACTIVE record is left behind")
  void signOutRemovesTheRecord() {
    SessionId record = DemoSessionStoreProvider.recordIdOf(logIn());

    signOut();

    assertEquals(Optional.empty(),
        DemoSessionStoreProvider.sessionStore().findById(record).filter(r -> r.status() == SessionStatus.ACTIVE),
        "the ended session must not stay ACTIVE in the inventory");
    assertTrue(DemoSessionStoreProvider.sessionStore().findAll().isEmpty(),
        DemoSessionStoreProvider.sessionStore().findAll().toString());
  }

  @Test
  @DisplayName("ten logins with sign-out leave no record: the store does not grow")
  void repeatedLoginsDoNotGrowTheStore() {
    for (int i = 0; i < 10; i++) {
      logIn();
      assertEquals(1, DemoSessionStoreProvider.sessionStore().findAll().size(),
          "one record while signed in, round " + i);
      signOut();
      assertEquals(0, DemoSessionStoreProvider.sessionStore().findAll().size(),
          "no record after the sign-out, round " + i);
      // a fresh browser for the next round: the sign-out has invalidated the session
      cleanVaadinEnvironment();
      initVaadinEnvironment();
    }
  }

  @Test
  @DisplayName("a session ended through the service's destroy path takes its record with it")
  void sessionDestroyRemovesTheRecord() {
    SessionId record = DemoSessionStoreProvider.recordIdOf(logIn());
    assertTrue(DemoSessionStoreProvider.sessionStore().findById(record).isPresent(),
        "precondition: the login is recorded");

    VaadinSession session = VaadinSession.getCurrent();
    VaadinService.getCurrent().fireSessionDestroy(session);
    // the service runs the destroy listeners through session.access(...): they run once the
    // request thread - here the test thread - releases the session lock
    session.unlock();
    session.lock();

    assertEquals(Optional.empty(), DemoSessionStoreProvider.sessionStore().findById(record),
        "the destroy listener of the demo must remove the record");
  }

  @Test
  @DisplayName("a store whose save fails: the login is undone and a WARN names the exception class, not the session id")
  void failingStoreUndoesTheLogin() {
    RecordingAuditSink audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    SessionStore previous = DemoSessionStoreTestAccess.replaceSessionStore(new SaveFailingSessionStore());
    VaadinSession session = VaadinSession.getCurrent();
    String output;
    String sessionId;
    try {
      navigate(MyLoginView.class);
      output = captureStdErr(() -> submitIntoASessionThatMayEnd("plain", PASSWORD));
      sessionId = session.getSession() == null ? null : session.getSession().getId();
    } finally {
      DemoSessionStoreTestAccess.replaceSessionStore(previous);
    }

    assertNotEquals(VaadinSessionState.OPEN, session.getState(),
        "an unrecorded session cannot be revoked, so it must not stay open");
    assertNull(session.getAttribute(MyUser.class), "no subject stays bound");
    assertTrue(audit.all(SessionInvalidated.class).stream()
            .anyMatch(ended -> ended.reason().equals(MyLoginView.REASON_SESSION_NOT_RECORDED)),
        "the session ends with its own reason: " + audit.all(SessionInvalidated.class));
    String warning = output.lines()
        .filter(line -> line.contains("could not be recorded in the session inventory"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no WARN line about the failed recording:\n" + output));
    assertTrue(warning.contains("WARN"), warning);
    assertTrue(warning.contains(IllegalStateException.class.getName()), warning);
    assertFalse(warning.contains(SaveFailingSessionStore.MESSAGE), "the message stays out: " + warning);
    assertTrue(warning.endsWith("The session could not be recorded in the session inventory ("
            + IllegalStateException.class.getName() + "); the login is undone, because an "
            + "unrecorded session cannot be revoked"),
        "the line carries the exception class and nothing else of the failure: " + warning);
    assertFalse(sessionId != null && output.contains(sessionId),
        "the session id is the session cookie and must not reach the log:\n" + output);
  }

  // ── helpers ────────────────────────────────────────────────────

  /** Signs in through the real login view and returns the (rotated) HTTP session id. */
  private String logIn() {
    navigate(MyLoginView.class);
    submit("plain", PASSWORD);
    assertEquals(Optional.of(PLAIN), SubjectStores.subjectStore().currentSubject(MyUser.class),
        "the login must succeed");
    return VaadinSession.getCurrent().getSession().getId();
  }

  private void submit(String username, String password) {
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
  }

  /**
   * The browserless UI may belong to a session the login has just ended; the harness can report
   * that as an error of its own, while what the product did is asserted by the caller (as in
   * {@code LoginRaceBrowserlessTest}).
   */
  private void submitIntoASessionThatMayEnd(String username, String password) {
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    try {
      test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    } catch (AssertionError | RuntimeException uiOfAClosedSession) {
      // see above
    }
  }

  /** Clicks "Sign out" in the real MainView the login navigated to. */
  private void signOut() {
    Button signOut = $view(Button.class).all().stream()
        .filter(b -> "Sign out".equals(b.getText()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no Sign out button"));
    // as in MainViewBrowserlessTest: the sign-out invalidates the HTTP session, so the click
    // is fired server-side after the usability check
    test(signOut).ensureComponentIsUsable();
    signOut.click();
  }

  private static void clearInventory() {
    DemoSessionStoreProvider.sessionStore().findAll()
        .forEach(r -> DemoSessionStoreProvider.sessionStore().delete(r.sessionId()));
  }

  private static synchronized String captureStdErr(Runnable action) {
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

  /** A real store whose {@code save} fails, as a full or unreachable store does. */
  private static final class SaveFailingSessionStore implements SessionStore {

    static final String MESSAGE = "synthetic store failure";

    @Override public void save(SessionRecord session) {
      throw new IllegalStateException(MESSAGE);
    }

    @Override public Optional<SessionRecord> findById(SessionId sessionId) {
      return Optional.empty();
    }

    @Override public List<SessionRecord> findBySubject(TenantId tenant, SubjectId subjectId) {
      return List.of();
    }

    @Override public boolean delete(SessionId sessionId) {
      return false;
    }

    @Override public List<SessionRecord> findAll() {
      return List.of();
    }

    @Override public List<SessionRecord> findByTenant(TenantId tenant) {
      return List.of();
    }
  }
}
