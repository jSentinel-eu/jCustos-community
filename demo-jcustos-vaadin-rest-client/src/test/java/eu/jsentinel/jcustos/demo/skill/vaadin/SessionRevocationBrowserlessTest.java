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

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.data.renderer.ComponentRenderer;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.demo.skill.vaadin.LoginBackendServer.Answer;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.RestBackendClient;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.PublicHomeView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.admin.SessionsView;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JS-SEC-131 (CWE-613) and JS-SEC-117 (CWE-522) in the demo's own wiring: the login records
 * the session, the session inventory holds references, never session ids, and Revoke in
 * {@link SessionsView} ends the revoked session at the click; a record revoked elsewhere ends
 * it on its next request.
 *
 * <p>SB72 (CWE-613, CWE-684): until V00.85.00 the demo's {@link MyLoginView} did not override
 * {@code onSessionRotated}, so no login ever wrote a record - the grid stayed empty and nothing
 * could be revoked - while this test saved the record itself and stayed green. Now every
 * session comes from a real login: the real {@link MyLoginView} against a JDK
 * {@code HttpServer} on {@code 127.0.0.1:0} that answers {@code /api/auth/login} and
 * {@code /api/whoami} as the {@code jcustos-rest} backend does ({@link LoginBackendServer}).
 * The test never saves the login record; without the hook every test below fails.
 *
 * <p>Two real sessions of one Vaadin service: the user's is the browserless session; the
 * administrator's is a second {@link VaadinSession} of the same service, in which the real
 * {@link SessionsView} is built and its Revoke button clicked. The demo's bootstrap chain
 * runs as shipped. No mocks.
 */
@DisplayName("SB72 / JS-SEC-131 / JS-SEC-117 — the login records the session, Revoke ends it")
class SessionRevocationBrowserlessTest extends BrowserlessTest {

  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private LoginBackendServer backend;

  /** Strong references: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession aliceSession;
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
  @DisplayName("the bootstrap registers the demo's inventory for the per-request revocation check")
  void bootstrapRegistersTheInventory() {
    SessionStore registered = VaadinSessionRevocation.findSessionStore().orElseThrow(
        () -> new AssertionError("no store registered - a revoked record would end nothing"));
    SessionRecord probe = probeRecord();
    SessionStoreProvider.sessionStore().save(probe);
    assertTrue(registered.findById(probe.sessionId()).isPresent(),
        "the registered store must be the inventory the view shows");
  }

  @Test
  @DisplayName("SB72: the login through MyLoginView records one ACTIVE session under the reference of the rotated id")
  void loginRecordsTheSession() {
    Login login = logInAsAlice();

    assertNotEquals(login.preLoginSessionId(), login.sessionId(),
        "precondition: the login rotated the session id");
    List<SessionRecord> records = SessionStoreProvider.sessionStore().findAll();
    assertEquals(1, records.size(), "one record for alice's login: " + records);
    SessionRecord record = records.getFirst();
    assertEquals(SessionId.of(SessionRef.of(login.sessionId())), record.sessionId(),
        "the record is keyed by the reference of the live, rotated session id");
    assertEquals(SessionStatus.ACTIVE, record.status());
    assertEquals(LoginBackendServer.ALICE_ID, record.subjectId().value(),
        "the subject is the id of the backend user");
    assertEquals(TenantId.DEFAULT, record.tenant());
    assertTrue(SessionStoreProvider.sessionStore()
            .findById(SessionId.of(login.sessionId())).isEmpty(),
        "no record under the raw session id - it is the session cookie (JS-SEC-117)");
    assertTrue(SessionStoreProvider.sessionStore()
            .findById(SessionId.of(SessionRef.of(login.preLoginSessionId()))).isEmpty(),
        "no record under the retired pre-login id (JS-SEC-060)");
  }

  @Test
  @DisplayName("the inventory keeps the session under its reference - no record and no grid row carries the session id")
  void inventoryHoldsReferencesOnly() {
    String aliceSessionId = logInAsAlice().sessionId();

    List<SessionRecord> records = SessionStoreProvider.sessionStore().findAll();
    assertEquals(1, records.size(), "one row for alice's login: " + records);
    assertEquals(SessionRef.of(aliceSessionId), records.getFirst().sessionId().value(),
        "the row carries the reference of the live session id");
    assertTrue(records.stream().noneMatch(r -> r.sessionId().value().equals(aliceSessionId)),
        "the session cookie must not be stored (JS-SEC-117)");

    SessionsView view = actAsAdmin(SessionsView::new);
    List<SessionRecord> rows = view.grid().getGenericDataView().getItems().toList();
    assertEquals(1, rows.size(), "the administrator sees alice's session");
    assertTrue(rows.stream().noneMatch(r -> r.sessionId().value().equals(aliceSessionId)),
        "no row carries the cookie; the session-id column renders SessionRef.of(...)");
  }

  @Test
  @DisplayName("Revoke by the administrator ends the user's session at the click; the administrator stays logged in")
  void revokeEndsTheUsersSessionAtTheClick() {
    String aliceSessionId = logInAsAlice().sessionId();
    audit.clear();

    actAsAdmin(() -> {
      SessionsView view = new SessionsView();
      SessionRecord aliceRow = view.grid().getGenericDataView().getItems()
          .filter(r -> r.subjectId().value().equals(LoginBackendServer.ALICE_ID))
          .findFirst().orElseThrow(() -> new AssertionError(
              "no row for alice - the login did not record the session"));
      revokeButton(view, aliceRow).click();
      return view;
    });

    // no request of alice's in between: the session ended at the click
    assertNotEquals(VaadinSessionState.OPEN, inSession(aliceSession, aliceSession::getState),
        "Revoke must end the live session at once, not on its next request");
    assertNull(inSession(aliceSession, () -> aliceSession.getAttribute(User.class)),
        "alice's subject is dropped");
    assertEquals(List.of(SessionStatus.REVOKED),
        SessionStoreProvider.sessionStore().findAll().stream().map(r -> r.status()).toList(),
        "the record is kept as REVOKED, so every other node refuses the session on its next request");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(VaadinSessionRevocation.REASON_REVOKED, invalidated.reason());
    assertEquals(LoginBackendServer.ALICE_ID, invalidated.subjectId(),
        "the audit names the revoked subject");
    assertEquals(SessionRef.of(aliceSessionId), invalidated.sessionId(),
        "the audit carries the reference, never the session cookie (JS-SEC-117)");

    assertEquals(VaadinSessionState.OPEN, inSession(adminSession, adminSession::getState),
        "revoking somebody else must not end the administrator's session");
    assertEquals(ADMIN, inSession(adminSession, () -> adminSession.getAttribute(User.class)));
  }

  @Test
  @DisplayName("a record revoked elsewhere ends the user's session on its next request")
  void revokedRecordEndsTheSessionOnItsNextRequest() {
    String aliceSessionId = logInAsAlice().sessionId();
    audit.clear();
    // another node or an operator tool marks the record revoked; the store holds the reference
    SessionRecord aliceRecord = SessionStoreProvider.sessionStore()
        .findById(SessionId.of(SessionRef.of(aliceSessionId)))
        .orElseThrow(() -> new AssertionError("the login did not record the session"));
    SessionStoreProvider.sessionStore().save(aliceRecord.withStatus(SessionStatus.REVOKED));

    // alice's next request
    navigateIntoTheEndedSession();

    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(VaadinSessionRevocation.REASON_REVOKED, invalidated.reason());
    assertEquals(SessionRef.of(aliceSessionId), invalidated.sessionId());
    assertNotEquals(VaadinSessionState.OPEN, inSession(aliceSession, aliceSession::getState),
        "alice's session is closed");
    assertNull(inSession(aliceSession, () -> aliceSession.getAttribute(User.class)),
        "alice's subject is dropped");
  }

  @Test
  @DisplayName("without a revoke the user's next request goes through")
  void withoutRevokeTheSessionLivesOn() {
    logInAsAlice();
    audit.clear();

    navigate(PublicHomeView.class);

    assertEquals(VaadinSessionState.OPEN, inSession(aliceSession, aliceSession::getState));
    assertEquals(Long.valueOf(LoginBackendServer.ALICE_ID),
        SubjectStores.subjectStore().currentSubject(User.class).orElseThrow().id());
    assertFalse(audit.events().stream().anyMatch(SessionInvalidated.class::isInstance));
  }

  // ── helpers ────────────────────────────────────────────────────

  /** The session ids of one login: before and after the rotation. */
  private record Login(String preLoginSessionId, String sessionId) {
  }

  /**
   * Alice's login through the real {@link MyLoginView} against the loopback backend. The
   * session record, if any, is written by the view's rotation hook - never by this test.
   */
  private Login logInAsAlice() {
    backend.answerLoginWith(Answer.token("tok-" + UUID.randomUUID()));
    navigate(MyLoginView.class);
    aliceSession = VaadinSession.getCurrent();
    String preLogin = aliceSession.getSession().getId();
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("alice");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue("correct-password");
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();

    assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isPresent(),
        "precondition: alice is signed in");
    return new Login(preLogin, aliceSession.getSession().getId());
  }

  /** A record that is not the product of a login: only probes the store registration. */
  private static SessionRecord probeRecord() {
    Instant now = Instant.now();
    return new SessionRecord(SessionId.of("probe-session"), SubjectId.of("99"), TenantId.DEFAULT,
        now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE);
  }

  /**
   * Runs {@code action} on the administrator's session: a second session of the same
   * service, bound to the test thread under its own lock as its request thread would have
   * it. Alice's request is over meanwhile - the container leaves an idle session unlocked -
   * so her session lock is released for the duration; a command for her session then runs
   * at once, as it would on a live node. Alice's lock and thread state are restored
   * afterwards.
   */
  private <T> T actAsAdmin(Supplier<T> action) {
    Map<Class<?>, CurrentInstance> alicesInstances = CurrentInstance.getInstances();
    if (adminSession == null) {
      adminSession = openSecondSession();
    }
    ReentrantLock alicesLock = (ReentrantLock) VaadinSession.getCurrent().getLockInstance();
    int alicesHolds = alicesLock.getHoldCount();
    for (int i = 0; i < alicesHolds; i++) {
      alicesLock.unlock();
    }
    CurrentInstance.clearAll();
    VaadinSession.setCurrent(adminSession);
    adminSession.getLockInstance().lock();
    try {
      if (adminSession.getAttribute(RestBackendClient.TOKEN_SESSION_KEY) == null) {
        // SC092: the administrator's permissions come from the backend's whoami of this token
        String adminToken = backend.issueAdminToken();
        adminSession.setAttribute(RestBackendClient.TOKEN_SESSION_KEY, adminToken);
        JCustosServiceResolver.tokenCredentialStore().bind(
            new eu.jsentinel.jcustos.credential.propagation.BearerToken(adminToken));
      }
      SubjectStores.subjectStore().setCurrentSubject(ADMIN, User.class);
      return action.get();
    } finally {
      adminSession.getLockInstance().unlock();
      for (int i = 0; i < alicesHolds; i++) {
        alicesLock.lock();
      }
      CurrentInstance.clearAll();
      CurrentInstance.restoreInstances(alicesInstances);
    }
  }

  @SuppressWarnings("unchecked")
  private static Button revokeButton(SessionsView view, SessionRecord row) {
    var renderer = (ComponentRenderer<Button, SessionRecord>)
        view.grid().getColumnByKey("action").getRenderer();
    return renderer.createComponent(row);
  }

  /**
   * The lifetime listener ends the session in the middle of this navigation. The
   * browserless UI then belongs to a closed session and cannot finish rendering, which
   * the harness may report as an error of its own; what the product did is asserted by
   * the caller.
   */
  private void navigateIntoTheEndedSession() {
    try {
      navigate(PublicHomeView.class);
    } catch (AssertionError | RuntimeException uiOfAClosedSession) {
      // expected with the browserless UI, see above
    }
  }

  private static void clearInventory() {
    SessionStoreProvider.sessionStore().findAll()
        .forEach(r -> SessionStoreProvider.sessionStore().delete(r.sessionId()));
  }
}
