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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.SessionCreated;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.app.InterleavingHashingService;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.app.security.model.ConfiguredHashingService;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.InMemoryDemoUserDirectory;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.views.AdminRolesView;
import eu.jsentinel.jcustos.demo.app.views.MyLoginView;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB40 (CWE-367, CWE-362) through the real {@link MyLoginView} of the demo: its directory over
 * the configured hashing pipeline, its authentication service. An administrator revokes ADMIN
 * or deletes the account while the login runs. The demo's authorisation service builds the
 * rights from the roles of the bound record, so a stale record means stale rights.
 *
 * <ul>
 *   <li>During the key derivation ({@link InterleavingHashingService}): the login sees the
 *       change, because the directory reads the account again after the derivation and the
 *       view binds the user of that one read.</li>
 *   <li>After the user was bound, before the session was recorded (at the
 *       {@code SessionCreated} audit of the session-id rotation): the view reads the user again
 *       in {@code navigateToApp}.</li>
 * </ul>
 * Before the fix every login ran the key derivation twice, a change during the second one was
 * not seen, and a change after the binding left the session with the record that still
 * carried ADMIN, or with a deleted account.
 */
@DisplayName("SB40 — MyLoginView: a revocation or deletion during the login reaches the new session")
class LoginRaceBrowserlessTest extends BrowserlessTest {

  private static final MyUser ADMIN = new MyUser(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final MyUser MALLORY = new MyUser(7L, "Mallory",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final String MALLORY_PASSWORD = "mallory-pass-1234";

  private final HookedAuditSink audit = new HookedAuditSink();
  private InterleavingHashingService hashing;

  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeEach
  void setUp() throws Exception {
    System.setProperty("security.bootstrap.mode", "DISABLED");
    resetBootstrapWiring();
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setLoginAttemptPolicy(new NeverLocksPolicy());
    hashing = new InterleavingHashingService(ConfiguredHashingService.INSTANCE);
    DemoUserDirectoryProvider.setDirectory(new InMemoryDemoUserDirectory(hashing, false));
    DemoUserDirectoryProvider.directory().addUser("admin", "admin-pass-1234", ADMIN);
    DemoUserDirectoryProvider.directory().addUser("mallory", MALLORY_PASSWORD, MALLORY);
    session = VaadinSession.getCurrent();
  }

  @AfterEach
  void tearDown() throws Exception {
    JCustosServiceResolver.resetAll();
    DemoUserDirectoryProvider.reset();
    resetBootstrapWiring();
    System.clearProperty("security.bootstrap.mode");
  }

  @Test
  @DisplayName("a login runs the key derivation once and binds the user of that check")
  void oneDerivationPerLogin() {
    int before = hashing.verifications();

    logInAsMallory();

    assertEquals(1, hashing.verifications() - before,
        "checking the password and loading the user must share one derivation");
    assertEquals(Optional.of(MALLORY), boundUser());
  }

  @Test
  @DisplayName("ADMIN revoked during the key derivation: the session gets USER only, /admin-roles is refused")
  void revokeDuringTheDerivation() {
    hashing.duringNextVerification(this::revokeAdminFromMallory);

    logInAsMallory();

    assertEquals(Optional.of(Set.of(AuthorizationRole.USER)), boundRoles(),
        "the session must not carry the role revoked during the login");
    assertAdminRolesRefused();
  }

  @Test
  @DisplayName("account deleted during the key derivation: the login fails, nothing is bound")
  void deleteDuringTheDerivation() {
    hashing.duringNextVerification(this::deleteMallory);

    logInAsMallory();

    assertEquals(Optional.empty(), boundUser(), "a deleted account must not be bound");
    assertTrue(audit.recorded.all(LoginSucceeded.class).isEmpty(), "no LoginSucceeded");
    assertTrue(getCurrentView() instanceof MyLoginView, "the login view stays");
  }

  @Test
  @DisplayName("ADMIN revoked after the user was bound, before the session was recorded: navigateToApp binds the current record")
  void revokeAfterTheBinding() {
    audit.onSessionCreated(this::revokeAdminFromMallory);

    logInAsMallory();

    assertEquals(Optional.of(Set.of(AuthorizationRole.USER)), boundRoles(),
        "the record bound before the revocation must be replaced");
    assertEquals(VaadinSessionState.OPEN, session.getState(),
        "the session lives on with the current record");
    assertAdminRolesRefused();
  }

  @Test
  @DisplayName("account deleted after the user was bound, before the session was recorded: the session ends")
  void deleteAfterTheBinding() {
    audit.onSessionCreated(this::deleteMallory);

    logInAsMallory();

    assertNotEquals(VaadinSessionState.OPEN, session.getState(),
        "the session of a deleted account must end");
    assertNull(session.getAttribute(MyUser.class), "no subject stays bound");
    assertTrue(audit.recorded.all(SessionInvalidated.class).stream()
            .anyMatch(ended -> ended.reason().equals(MyLoginView.REASON_SUBJECT_REMOVED)),
        "the session ends with its own reason: " + audit.recorded.all(SessionInvalidated.class));
  }

  // ── helpers ────────────────────────────────────────────────────

  /** The directory change of Revoke ADMIN in AdminRolesView. */
  private void revokeAdminFromMallory() {
    DemoUserDirectoryProvider.directory().revokeRole(MALLORY.id(), AuthorizationRole.ADMIN);
  }

  /** The directory change of Delete in AdminRolesView. */
  private void deleteMallory() {
    DemoUserDirectoryProvider.directory().deleteUser(MALLORY.id());
  }

  /**
   * The browserless UI may belong to a session the login has just ended; the harness can
   * report that as an error of its own, while what the product did is asserted by the caller.
   */
  private void logInAsMallory() {
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("mallory");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(MALLORY_PASSWORD);
    try {
      test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    } catch (AssertionError | RuntimeException uiOfAClosedSession) {
      // see above
    }
  }

  private void assertAdminRolesRefused() {
    try {
      navigate(AdminRolesView.class);
    } catch (AssertionError | RuntimeException refused) {
      // a refusal may surface as an error of the harness
    }
    assertFalse(getCurrentView() instanceof AdminRolesView, "/admin-roles must be refused");
  }

  private Optional<MyUser> boundUser() {
    return Optional.ofNullable(session.getAttribute(MyUser.class));
  }

  private Optional<Set<AuthorizationRole>> boundRoles() {
    return boundUser().map(u -> Set.copyOf(u.roles()));
  }

  private static void resetBootstrapWiring() throws Exception {
    var field = BootstrapWiring.class.getDeclaredField("current");
    field.setAccessible(true);
    field.set(null, null);
  }

  /** A real recording sink that also runs an administrator's action at {@code SessionCreated}. */
  private static final class HookedAuditSink implements JCustosAuditService {

    private final RecordingAuditSink recorded = new RecordingAuditSink();
    private final AtomicReference<Runnable> onSessionCreated = new AtomicReference<>();

    void onSessionCreated(Runnable action) {
      onSessionCreated.set(action);
    }

    @Override
    public void publish(AuditEvent event) {
      recorded.publish(event);
      if (event instanceof SessionCreated) {
        Runnable action = onSessionCreated.getAndSet(null);
        if (action != null) {
          action.run();
        }
      }
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return recorded.query(query);
    }
  }

  /** Never locks: the throttle is not the subject here. */
  private static final class NeverLocksPolicy implements LoginAttemptPolicy {
    @Override public LoginAttemptDecision beforeAttempt(LoginAttemptContext ctx) {
      return LoginAttemptDecision.allowed();
    }
    @Override public void recordSuccess(LoginAttemptContext ctx) { }
    @Override public void recordFailure(LoginAttemptContext ctx) { }
  }
}
