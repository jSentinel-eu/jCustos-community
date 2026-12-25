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

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.SessionCreated;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.ConfiguredHashingService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.VersionBumper;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.admin.AdminRolesView;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static eu.jsentinel.jcustos.demo.skill.vaadin.SkillDemoTestSupport.inSession;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB40 (CWE-367, CWE-362) through the real {@link MyLoginView}: the demo's bootstrap chain, its
 * directory over the configured hashing pipeline and its version store. An administrator
 * revokes ADMIN or deletes the account while the login runs, and bumps the security version as
 * {@code AdminRolesView} does.
 *
 * <ul>
 *   <li>During the key derivation ({@link InterleavingHashingService}): the login sees the
 *       change, because the directory reads the account again after the derivation and the
 *       view binds the user of that one read.</li>
 *   <li>After the user was bound, before the session-id rotation (at its
 *       {@code SessionCreated} audit): since 00.87.00 (SC020) the snapshot is the version read
 *       when the credential was checked, so the revocation is drift and the session ends
 *       ({@code SessionStale}); the person signs in again with the current record. A deleted
 *       account ends the session as before. Until 00.86.00 the snapshot was taken after the
 *       change, the drift check never fired, and only the re-read in {@code navigateToApp}
 *       kept the revoked role out.</li>
 * </ul>
 * Before the fix every login ran the key derivation twice, a change during the second one was
 * not seen, and a change between binding and snapshot left the session with the record that
 * still carried ADMIN, or with a deleted account.
 */
@DisplayName("SB40 — login view: a revocation or deletion during the login reaches the new session")
class LoginRaceBrowserlessTest extends BrowserlessTest {

  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User MALLORY = new User(7L, "Mallory",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final String MALLORY_PASSWORD = "mallory-pass-1234";

  private final HookedAuditSink audit = new HookedAuditSink();
  private InterleavingHashingService hashing;

  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
    // the service of the first test runs the demo's bootstrap, see armDemoBootstrap
    SkillDemoTestSupport.armDemoBootstrap();
  }

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.setJCustosAuditService(audit);
    hashing = new InterleavingHashingService(ConfiguredHashingService.INSTANCE);
    UserDirectoryProvider.setDirectory(
        new PersistentUserDirectory(new InMemoryUserDirectoryPersistence(), hashing));
    UserDirectoryProvider.directory().addUser("admin", "admin-pass-1234", ADMIN);
    UserDirectoryProvider.directory().addUser("mallory", MALLORY_PASSWORD, MALLORY);
    TestDirectories.resetBootstrapWiring();
    clearInventory();
    session = VaadinSession.getCurrent();
  }

  @AfterEach
  void tearDown() {
    clearInventory();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.resetBootstrapWiring();
    SkillDemoTestSupport.armDemoBootstrap();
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
  @DisplayName("ADMIN revoked during the key derivation: the session gets USER only, /admin/roles is refused")
  void revokeDuringTheDerivation() {
    hashing.duringNextVerification(this::revokeAdminFromMallory);

    logInAsMallory();

    assertEquals(Optional.of(Set.of(AuthorizationRole.USER)), boundRoles(),
        "the session must not carry the role revoked during the login");
    assertEquals(VaadinSessionState.OPEN, inSession(session, session::getState),
        "the session was recorded with the raised version and is not stale");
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
  @DisplayName("SC020 ADMIN revoked after the user was bound, before the rotation: the change is drift, the session ends")
  void revokeBeforeTheSnapshot() {
    audit.onSessionCreated(this::revokeAdminFromMallory);

    logInAsMallory();

    assertFalse(boundRoles().map(roles -> roles.contains(AuthorizationRole.ADMIN)).orElse(false),
        "the session must not carry the role revoked during the login");
    assertNotEquals(VaadinSessionState.OPEN, inSession(session, session::getState),
        "the snapshot is the version of the credential check, so the revocation is drift");
    assertFalse(audit.recorded.all(SessionStale.class).isEmpty(),
        "the drift check ends the session: " + audit.recorded.all(AuditEvent.class));
    assertAdminRolesRefused();
  }

  @Test
  @DisplayName("account deleted after the user was bound, before the version snapshot: the session ends")
  void deleteBeforeTheSnapshot() {
    audit.onSessionCreated(this::deleteMallory);

    logInAsMallory();

    assertNotEquals(VaadinSessionState.OPEN, inSession(session, session::getState),
        "the session of a deleted account must end");
    assertNull(inSession(session, () -> session.getAttribute(User.class)),
        "no subject stays bound");
    assertTrue(audit.recorded.all(SessionInvalidated.class).stream()
            .anyMatch(ended -> ended.reason().equals(MyLoginView.REASON_SUBJECT_REMOVED)),
        "the session ends with its own reason: " + audit.recorded.all(SessionInvalidated.class));
  }

  // ── helpers ────────────────────────────────────────────────────

  /** What AdminRolesView does on Revoke ADMIN. */
  private void revokeAdminFromMallory() {
    UserDirectoryProvider.directory().revokeRole(MALLORY.id(), AuthorizationRole.ADMIN);
    VersionBumper.bump(MALLORY);
  }

  /** What AdminRolesView does on Delete. */
  private void deleteMallory() {
    UserDirectoryProvider.directory().deleteUser(MALLORY.id());
    VersionBumper.bump(MALLORY);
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
    assertFalse(getCurrentView() instanceof AdminRolesView, "/admin/roles must be refused");
  }

  private Optional<User> boundUser() {
    return Optional.ofNullable(inSession(session, () -> session.getAttribute(User.class)));
  }

  private Optional<Set<AuthorizationRole>> boundRoles() {
    return boundUser().map(u -> Set.copyOf(u.roles()));
  }

  private static void clearInventory() {
    SessionStoreProvider.sessionStore().findAll()
        .forEach(r -> SessionStoreProvider.sessionStore().delete(r.sessionId()));
  }

  /**
   * A real recording sink that also runs an administrator's action at the first
   * {@code SessionCreated}: the session-id rotation publishes it after the login view bound the
   * user and before the security version is captured.
   */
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
}
