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

import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.permissions.AppPermission;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.MyAuthorizationService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.admin.AdminRolesView;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.ComponentUtil;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.combobox.ComboBox;
import com.vaadin.flow.component.confirmdialog.ConfirmDialog;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.data.renderer.ComponentRenderer;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.demo.skill.vaadin.SkillDemoTestSupport.inSession;
import static eu.jsentinel.jcustos.demo.skill.vaadin.SkillDemoTestSupport.openSecondSession;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB31 (CWE-613, CWE-863): a role change or an account deletion in {@link AdminRolesView}
 * reaches the sessions the user has open. Until 00.84.30 the view changed the directory only,
 * and {@link MyAuthorizationService} derived the rights from the record the session was given
 * at login - a demoted or deleted administrator kept every right until the session ended and
 * could grant himself the role again.
 *
 * <p>Two real sessions of one Vaadin service, as in {@link SessionRevocationBrowserlessTest}:
 * Bob, an administrator, logs in through the real {@link MyLoginView} in the browserless
 * session; the acting administrator works in a second {@link VaadinSession}, where the real
 * {@link AdminRolesView} is built and its buttons are clicked. The demo's bootstrap chain,
 * user directory and session store run as shipped; no mocks.
 */
@DisplayName("SB31 — a role change or deletion in the role administration ends the user's sessions")
class RoleChangeEndsSessionsBrowserlessTest extends BrowserlessTest {

  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User BOB = new User(7L, "Bob",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final String BOB_PASSWORD = "bob-pass-1234";
  private static final PermissionName ADMIN_ROLES = AppPermission.ADMIN_ROLES.permissionName();

  private final RecordingAuditSink audit = new RecordingAuditSink();

  /** Strong references: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession bobSession;
  private VaadinSession adminSession;
  private UI adminUi;

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    SkillDemoTestSupport.runDemoBootstrap();
    JCustosServiceResolver.setJCustosAuditService(audit);
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    UserDirectoryProvider.directory().addUser("admin", "admin-pass-1234", ADMIN);
    UserDirectoryProvider.directory().addUser("bob", BOB_PASSWORD, BOB);
    TestDirectories.resetBootstrapWiring();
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
  @DisplayName("Revoke ADMIN ends Bob's session at the click; his next navigation to /admin/roles is refused; the acting administrator stays")
  void revokeEndsTheUsersSessions() {
    String bobSessionId = logInAsBob();
    audit.clear();

    actAsAdmin(view -> {
      HorizontalLayout editor = roleEditor(view, BOB.id());
      @SuppressWarnings("unchecked")
      ComboBox<AuthorizationRole> select = (ComboBox<AuthorizationRole>) editor.getComponentAt(0);
      select.setValue(AuthorizationRole.ADMIN);
      button(editor, "Revoke").click();
    });

    assertEquals(Optional.of(EnumSet.of(AuthorizationRole.USER)),
        UserDirectoryProvider.directory().findById(BOB.id()).map(u -> EnumSet.copyOf(u.roles())),
        "the directory change itself");
    assertBobsSessionEnded(bobSessionId);
    assertBobIsRefusedAdminRoles();
    assertAdminStays();
  }

  @Test
  @DisplayName("Delete, confirmed in the dialog, ends Bob's session; the inventory keeps only REVOKED records for him")
  void deleteEndsTheUsersSessions() {
    String bobSessionId = logInAsBob();
    audit.clear();

    actAsAdmin(view -> {
      deleteButton(view, BOB.id()).click();
      ConfirmDialog dialog = openDialog();
      ComponentUtil.fireEvent(dialog, new ConfirmDialog.ConfirmEvent(dialog, false));
    });

    assertTrue(UserDirectoryProvider.directory().findById(BOB.id()).isEmpty(), "Bob is deleted");
    assertBobsSessionEnded(bobSessionId);
    assertEquals(List.of(SessionStatus.REVOKED), SessionStoreProvider.sessionStore().findAll().stream()
            .filter(r -> r.subjectId().value().equals("7")).map(r -> r.status()).toList(),
        "every record of the deleted user is REVOKED");
    assertBobIsRefusedAdminRoles();
    assertAdminStays();
  }

  @Test
  @DisplayName("Assign ends the user's session as well, so the new roles apply from the next sign-in on")
  void assignEndsTheUsersSessions() {
    UserDirectoryProvider.directory().revokeRole(BOB.id(), AuthorizationRole.ADMIN);
    String bobSessionId = logInAsBob(new User(BOB.id(), BOB.name(), EnumSet.of(AuthorizationRole.USER)));
    audit.clear();

    actAsAdmin(view -> {
      HorizontalLayout editor = roleEditor(view, BOB.id());
      @SuppressWarnings("unchecked")
      ComboBox<AuthorizationRole> select = (ComboBox<AuthorizationRole>) editor.getComponentAt(0);
      select.setValue(AuthorizationRole.ADMIN);
      button(editor, "Assign").click();
    });

    assertBobsSessionEnded(bobSessionId);
    assertAdminStays();
  }

  @Test
  @DisplayName("the authorisation service reads the directory: a deleted user has no permission, a revoked role is gone")
  void authorizationServiceFailsClosed() {
    MyAuthorizationService service = new MyAuthorizationService();
    User stale = BOB; // the record a session was given at login

    assertTrue(permissions(service, stale).contains(ADMIN_ROLES), "baseline: Bob is an administrator");

    UserDirectoryProvider.directory().revokeRole(BOB.id(), AuthorizationRole.ADMIN);
    assertFalse(permissions(service, stale).contains(ADMIN_ROLES),
        "a revoked role must be gone although the session's record still names it");
    assertFalse(service.rolesFor(stale).roleNames().stream()
        .anyMatch(r -> r.roleName().equals(AuthorizationRole.ADMIN.name())));

    UserDirectoryProvider.directory().deleteUser(BOB.id());
    assertEquals(List.of(), permissions(service, stale), "a deleted user keeps no permission");
    assertEquals(List.of(), List.copyOf(service.rolesFor(stale).roleNames()), "a deleted user keeps no role");

    assertEquals(List.of(), permissions(service, new User(null, "nobody",
        EnumSet.of(AuthorizationRole.ADMIN))), "a record without id has no permission");
  }

  // ── assertions ─────────────────────────────────────────────────

  private void assertBobsSessionEnded(String bobSessionId) {
    assertNotEquals(VaadinSessionState.OPEN, inSession(bobSession, bobSession::getState),
        "the role change must end Bob's live session at once");
    assertNull(inSession(bobSession, () -> bobSession.getAttribute(User.class)),
        "Bob's subject is dropped");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(VaadinSessionRevocation.REASON_REVOKED, invalidated.reason());
    assertEquals("7", invalidated.subjectId());
    assertEquals(SessionRef.of(bobSessionId), invalidated.sessionId());
  }

  /** Bob's next request: his session is over, and the record it held grants nothing any more. */
  private void assertBobIsRefusedAdminRoles() {
    try {
      navigate(AdminRolesView.class);
    } catch (AssertionError | RuntimeException uiOfAClosedSession) {
      // the browserless UI belongs to a closed session, see SessionRevocationBrowserlessTest
    }
    assertNull(inSession(bobSession, () -> bobSession.getAttribute(User.class)),
        "no subject in Bob's session after his next request");
    assertFalse(permissions(new MyAuthorizationService(), BOB).contains(ADMIN_ROLES),
        "the record of Bob's former session must not grant admin:roles");
  }

  private void assertAdminStays() {
    assertEquals(VaadinSessionState.OPEN, inSession(adminSession, adminSession::getState),
        "changing somebody else must not end the administrator's session");
    assertEquals(ADMIN, inSession(adminSession, () -> adminSession.getAttribute(User.class)));
    assertTrue(permissions(new MyAuthorizationService(), ADMIN).contains(ADMIN_ROLES),
        "the acting administrator can still open /admin/roles");
  }

  // ── helpers ────────────────────────────────────────────────────

  private String logInAsBob() {
    return logInAsBob(BOB);
  }

  private String logInAsBob(User expected) {
    bobSession = VaadinSession.getCurrent();
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("bob");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(BOB_PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertEquals(Optional.of(expected.id()),
        SubjectStores.subjectStore().currentSubject(User.class).map(User::id),
        "bob must be logged in");
    return bobSession.getSession().getId();
  }

  /**
   * Runs {@code action} with a freshly built {@link AdminRolesView} in the administrator's
   * session, with a UI of its own, under its lock - see
   * {@link SessionRevocationBrowserlessTest} for why Bob's lock is released meanwhile.
   */
  private void actAsAdmin(Consumer<AdminRolesView> action) {
    Map<Class<?>, CurrentInstance> bobsInstances = CurrentInstance.getInstances();
    if (adminSession == null) {
      adminSession = openSecondSession();
    }
    ReentrantLock bobsLock = (ReentrantLock) VaadinSession.getCurrent().getLockInstance();
    int bobsHolds = bobsLock.getHoldCount();
    for (int i = 0; i < bobsHolds; i++) {
      bobsLock.unlock();
    }
    CurrentInstance.clearAll();
    VaadinSession.setCurrent(adminSession);
    adminSession.getLockInstance().lock();
    try {
      SubjectStores.subjectStore().setCurrentSubject(ADMIN, User.class);
      adminUi = new UI();
      adminUi.getInternals().setSession(adminSession);
      UI.setCurrent(adminUi);
      AdminRolesView view = new AdminRolesView();
      adminUi.add(view);
      action.accept(view);
    } finally {
      adminSession.getLockInstance().unlock();
      for (int i = 0; i < bobsHolds; i++) {
        bobsLock.lock();
      }
      CurrentInstance.clearAll();
      CurrentInstance.restoreInstances(bobsInstances);
    }
  }

  @SuppressWarnings("unchecked")
  private static Grid<User> grid(AdminRolesView view) {
    return (Grid<User>) descendants(view).filter(Grid.class::isInstance).findFirst()
        .orElseThrow(() -> new AssertionError("the view has no grid"));
  }

  private static User row(AdminRolesView view, Long id) {
    return grid(view).getGenericDataView().getItems()
        .filter(u -> u.id().equals(id)).findFirst()
        .orElseThrow(() -> new AssertionError("no row for user " + id));
  }

  @SuppressWarnings("unchecked")
  private static HorizontalLayout roleEditor(AdminRolesView view, Long id) {
    var renderer = (ComponentRenderer<HorizontalLayout, User>)
        grid(view).getColumns().get(3).getRenderer();
    return renderer.createComponent(row(view, id));
  }

  @SuppressWarnings("unchecked")
  private static Button deleteButton(AdminRolesView view, Long id) {
    var renderer = (ComponentRenderer<Button, User>) grid(view).getColumns().get(4).getRenderer();
    return renderer.createComponent(row(view, id));
  }

  private static Button button(HorizontalLayout editor, String text) {
    return editor.getChildren().filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> text.equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no button " + text));
  }

  /** The confirm dialog the delete button opened: attached to the UI before the response. */
  private ConfirmDialog openDialog() {
    adminUi.getInternals().getStateTree().runExecutionsBeforeClientResponse();
    return descendants(adminUi).filter(ConfirmDialog.class::isInstance).map(ConfirmDialog.class::cast)
        .filter(ConfirmDialog::isOpened).findFirst()
        .orElseThrow(() -> new AssertionError("Delete must ask for confirmation"));
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root), root.getChildren().flatMap(
        RoleChangeEndsSessionsBrowserlessTest::descendants));
  }

  private static List<PermissionName> permissions(MyAuthorizationService service, User user) {
    return List.copyOf(service.permissionsFor(user).permissionNames());
  }

  private static void clearInventory() {
    SessionStoreProvider.sessionStore().findAll()
        .forEach(r -> SessionStoreProvider.sessionStore().delete(r.sessionId()));
  }
}
