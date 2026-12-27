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

import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionInventory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL107 (CWE-613, CWE-770): the session inventory behind {@code /admin/sessions} shows the
 * sessions that live. Until 00.86.00 every login wrote an {@code ACTIVE} record that neither the
 * sign-out nor the end of the session touched: ended sessions stayed {@code ACTIVE} for good, and
 * the in-memory store grew with every login. The Eclipse-Store demos also ran their store
 * without the {@link SweepingSessionStore}, so not even the absolute lifetime retired a record.
 *
 * <p>No mocks: the demo's real {@link MyLoginView}, the layout's "Sign out" with the real
 * {@code VaadinLogoutService}, the demo's store and the session-destroy listener the demo's
 * bootstrap listener registers on the browserless service.
 */
@DisplayName("SL107 — the session inventory follows sign-out and session end")
class SessionInventoryBrowserlessTest extends BrowserlessTest {

  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User BOB = new User(7L, "Bob", EnumSet.of(AuthorizationRole.USER));
  private static final String BOB_PASSWORD = "bob-pass-1234";

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    SkillDemoTestSupport.runDemoBootstrap();
    seedAccounts();
    clearInventory();
  }

  @AfterEach
  void tearDown() {
    clearInventory();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.resetBootstrapWiring();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a login records one ACTIVE record under the reference of the session id and notes its id in the session")
  void loginRecordsAndNotesTheRecord() {
    String sessionId = logIn();

    List<SessionRecord> records = SessionStoreProvider.sessionStore().findAll();
    assertEquals(1, records.size(), records.toString());
    assertEquals(SessionInventory.recordIdOf(sessionId), records.getFirst().sessionId());
    assertEquals(SessionStatus.ACTIVE, records.getFirst().status());
    assertEquals(SessionInventory.recordIdOf(sessionId),
        VaadinSession.getCurrent().getAttribute(SessionInventory.RECORD_ATTRIBUTE));
  }

  @Test
  @DisplayName("sign-out removes the session's record: no ACTIVE record is left behind")
  void signOutRemovesTheRecord() {
    SessionId record = SessionInventory.recordIdOf(logIn());

    signOut();

    assertEquals(Optional.empty(), SessionStoreProvider.sessionStore().findById(record)
            .filter(r -> r.status() == SessionStatus.ACTIVE),
        "the ended session must not stay ACTIVE in the inventory");
    assertEquals(List.of(), SessionStoreProvider.sessionStore().findAll());
  }

  @Test
  @DisplayName("ten logins with sign-out leave no record: the store does not grow")
  void repeatedLoginsDoNotGrowTheStore() {
    for (int i = 0; i < 10; i++) {
      logIn();
      assertEquals(1, SessionStoreProvider.sessionStore().findAll().size(),
          "one record while signed in, round " + i);
      signOut();
      assertEquals(0, SessionStoreProvider.sessionStore().findAll().size(),
          "no record after the sign-out, round " + i);
      // a fresh browser for the next round: the sign-out has invalidated the session
      cleanVaadinEnvironment();
      initVaadinEnvironment();
    }
  }

  @Test
  @DisplayName("a session the container ends takes its record with it (session-destroy listener)")
  void sessionDestroyRemovesTheRecord() {
    SessionId record = SessionInventory.recordIdOf(logIn());
    assertTrue(SessionStoreProvider.sessionStore().findById(record).isPresent(),
        "precondition: the login is recorded");

    endThroughTheDestroyPath();

    assertEquals(Optional.empty(), SessionStoreProvider.sessionStore().findById(record),
        "the destroy listener of the demo must remove the record");
  }

  @Test
  @DisplayName("a REVOKED record stays when the session ends: it is what tells other nodes to refuse it")
  void revokedRecordStays() {
    SessionId record = SessionInventory.recordIdOf(logIn());
    SessionRecord active = SessionStoreProvider.sessionStore().findById(record).orElseThrow();
    SessionStoreProvider.sessionStore().save(active.revokedAt(Instant.now()));

    endThroughTheDestroyPath();

    assertEquals(Optional.of(SessionStatus.REVOKED),
        SessionStoreProvider.sessionStore().findById(record).map(SessionRecord::status));
  }

  @Test
  @DisplayName("the store is swept: a record past the absolute lifetime reads as EXPIRED")
  void recordPastTheAbsoluteLifetimeReadsExpired() {
    Instant login = Instant.now().minus(Duration.ofHours(13));
    SessionId stale = SessionId.of("stale-record-of-a-session-a-restart-left-behind");
    SessionStoreProvider.sessionStore().save(new SessionRecord(stale, SubjectId.of("7"),
        TenantId.DEFAULT, login, login, JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    assertEquals(Optional.of(SessionStatus.EXPIRED),
        SessionStoreProvider.sessionStore().findById(stale).map(SessionRecord::status),
        "twelve hours is the absolute lifetime of TimeoutSessionPolicy.secureDefault");
  }

  @Test
  @DisplayName("wiring: one sweeping store for the bootstrap, the revocation check and /admin/sessions")
  void oneSweepingStore() {
    assertInstanceOf(SweepingSessionStore.class, SessionStoreProvider.sessionStore());
    assertSame(SessionStoreProvider.sessionStore(), SessionStoreProvider.sessionStore(),
        "every caller sees the same store");
    assertEquals(Optional.of(SessionStoreProvider.sessionStore()),
        VaadinSessionRevocation.findSessionStore(),
        "the per-request revocation check reads the store the inventory writes");
  }

  // ── helpers ────────────────────────────────────────────────────

  private static void seedAccounts() {
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    UserDirectoryProvider.directory().addUser("admin", "admin-pass-1234", ADMIN);
    UserDirectoryProvider.directory().addUser("bob", BOB_PASSWORD, BOB);
    TestDirectories.resetBootstrapWiring();
  }

  /** Signs Bob in through the real login view and returns the (rotated) HTTP session id. */
  private String logIn() {
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("bob");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(BOB_PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertEquals(Optional.of(BOB.id()),
        SubjectStores.subjectStore().currentSubject(User.class).map(User::id),
        "the login must succeed");
    return VaadinSession.getCurrent().getSession().getId();
  }

  /** Clicks "Sign out" in the real layout the login navigated to. */
  private void signOut() {
    // the button sits in the navbar of MainLayout, outside the route view
    Button signOut = $(Button.class).all().stream()
        .filter(b -> "Sign out".equals(b.getText()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no Sign out button"));
    // the sign-out invalidates the HTTP session, so the click is fired server-side after the
    // usability check (as in demo-vaadin's MainViewBrowserlessTest)
    test(signOut).ensureComponentIsUsable();
    signOut.click();
  }

  /**
   * Ends the current session through the service's destroy path, as the container does at an
   * idle timeout. The service runs the destroy listeners through {@code session.access(...)}:
   * they run once the request thread - here the test thread - releases the session lock.
   */
  private static void endThroughTheDestroyPath() {
    VaadinSession session = VaadinSession.getCurrent();
    VaadinService.getCurrent().fireSessionDestroy(session);
    session.unlock();
    session.lock();
  }

  private static void clearInventory() {
    SessionStoreProvider.sessionStore().findAll()
        .forEach(r -> SessionStoreProvider.sessionStore().delete(r.sessionId()));
  }
}
