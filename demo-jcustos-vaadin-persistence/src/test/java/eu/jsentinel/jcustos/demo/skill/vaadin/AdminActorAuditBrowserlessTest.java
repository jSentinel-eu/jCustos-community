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
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.admin.AdminRolesView;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.ComponentUtil;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.combobox.ComboBox;
import com.vaadin.flow.component.confirmdialog.ConfirmDialog;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationTester;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.data.renderer.ComponentRenderer;
import com.vaadin.flow.dom.Element;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL114 (CWE-778, CWE-223): every change the role administration makes names the administrator
 * who made it. Until 00.86.00 the directory audited {@code UserCreated}, {@code RoleAssigned},
 * {@code RoleRevoked} and {@code UserDeleted} with the actor {@code null} - in the audit
 * contract of {@code jCustos-core} "anonymous or system" - so two administrators could not be
 * told apart in the audit trail.
 *
 * <p>No mocks: an administrator logs in through the real {@link MyLoginView}, works in the real
 * {@link AdminRolesView}, and the demo's bootstrap chain and user directory run as shipped. The
 * audit sink is the recording sink of {@code jCustos-test}, a real {@code JCustosAuditService}.
 */
@DisplayName("SL114 — the role administration audits the acting administrator")
class AdminActorAuditBrowserlessTest extends BrowserlessTest {

  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User OPS = new User(2L, "Ops",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User VIEWER = new User(3L, "Viewer", EnumSet.of(AuthorizationRole.USER));
  private static final String ADMIN_PASSWORD = "admin-pass-1234";
  private static final String OPS_PASSWORD = "ops-pass-12345";
  private static final String VIEWER_PASSWORD = "viewer-pass-123";
  private static final String NEW_PASSWORD = "Glacier-Lantern-Orbit-42";

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    SkillDemoTestSupport.runDemoBootstrap();
    JCustosServiceResolver.setJCustosAuditService(audit);
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    directory().addUser("admin", ADMIN_PASSWORD, ADMIN);
    directory().addUser("ops", OPS_PASSWORD, OPS);
    TestDirectories.resetBootstrapWiring();
  }

  @AfterEach
  void tearDown() {
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.resetBootstrapWiring();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("create, assign, revoke and delete by the administrator with id 1 carry the actor \"1\"")
  void everyChangeNamesTheAdministrator() {
    AdminRolesView view = logInAndOpenRoleAdministration("admin", ADMIN_PASSWORD, ADMIN);

    assertEquals(List.of("1", "1", "1", "1"), actorsOfAFullAccountLifecycle(view, "eve"));
  }

  @Test
  @DisplayName("a second administrator is told apart: the same changes by id 2 carry \"2\"")
  void twoAdministratorsAreToldApart() {
    AdminRolesView view = logInAndOpenRoleAdministration("ops", OPS_PASSWORD, OPS);

    assertEquals(List.of("2", "2", "2", "2"), actorsOfAFullAccountLifecycle(view, "carol"));
  }

  @Test
  @DisplayName("without a signed-in administrator the view refuses create, assign, revoke and delete: nothing is written or audited")
  void noActorNoChange() {
    directory().addUser("viewer", VIEWER_PASSWORD, VIEWER);
    AdminRolesView view = logInAndOpenRoleAdministration("admin", ADMIN_PASSWORD, ADMIN);
    // the session lost its subject while the view stayed open
    SubjectStores.subjectStore().deleteCurrentSubject(User.class);
    audit.clear();

    clickRoleButton(view, VIEWER.id(), AuthorizationRole.ADMIN, "Assign");
    clickRoleButton(view, OPS.id(), AuthorizationRole.ADMIN, "Revoke");
    deleteUser(view, OPS.id());
    createUser(view, "mallory");

    assertEquals(Optional.of(VIEWER), directory().findById(VIEWER.id()),
        "Viewer is not granted ADMIN");
    assertEquals(Optional.of(OPS), directory().findById(OPS.id()), "Ops stays as he was");
    assertEquals(3L, directory().all().count(), "no account is created");
    assertEquals(List.of(), auditedChanges(), "no change is audited");
    assertNotification(AdminRolesView.NO_ACTING_ADMINISTRATOR);
  }

  @Test
  @DisplayName("the system path - the start accounts of addUser - is the only one audited without an actor")
  void systemPathKeepsTheNullActor() {
    directory().addUser("seed", "seed-pass-1234", new User(9L, "Seed", EnumSet.of(AuthorizationRole.USER)));

    UserCreated created = audit.all(UserCreated.class).stream()
        .filter(e -> "seed".equals(e.username())).findFirst().orElseThrow();
    assertNull(created.createdBy(), "the system is the actor of a start account");
  }

  // ── the lifecycle ──────────────────────────────────────────────

  /**
   * Creates {@code username} as a USER, grants ADMIN, revokes it again and deletes the account,
   * all through the view; returns the actors of UserCreated, RoleAssigned, RoleRevoked and
   * UserDeleted in that order.
   */
  private List<String> actorsOfAFullAccountLifecycle(AdminRolesView view, String username) {
    audit.clear();
    createUser(view, username);
    User created = directory().all().filter(u -> username.equals(u.name())).findFirst()
        .orElseThrow(() -> new AssertionError(username + " must be created"));
    clickRoleButton(view, created.id(), AuthorizationRole.ADMIN, "Assign");
    clickRoleButton(view, created.id(), AuthorizationRole.ADMIN, "Revoke");
    deleteUser(view, created.id());
    assertTrue(directory().findById(created.id()).isEmpty(), username + " must be deleted");

    // Arrays.asList: a missing actor shows as null in the failure, not as an exception
    return Arrays.asList(
        audit.single(UserCreated.class).createdBy(),
        audit.single(RoleAssigned.class).assignedBy(),
        audit.single(RoleRevoked.class).revokedBy(),
        audit.single(UserDeleted.class).deletedBy());
  }

  private List<AuditEvent> auditedChanges() {
    return audit.events().stream()
        .filter(e -> e instanceof UserCreated || e instanceof UserDeleted
            || e instanceof RoleAssigned || e instanceof RoleRevoked)
        .toList();
  }

  // ── helpers ────────────────────────────────────────────────────

  private static UserDirectory directory() {
    return UserDirectoryProvider.directory();
  }

  private AdminRolesView logInAndOpenRoleAdministration(String username, String password, User expected) {
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertEquals(Optional.of(expected.id()),
        SubjectStores.subjectStore().currentSubject(User.class).map(User::id),
        username + " must be logged in");
    return navigate(AdminRolesView.class);
  }

  /** "New user" in the view: fills the dialog with a USER account and presses Create. */
  private void createUser(AdminRolesView view, String username) {
    descendants(view).filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "New user".equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no 'New user' button")).click();
    Dialog dialog = opened(Dialog.class);
    descendants(dialog).filter(TextField.class::isInstance).map(TextField.class::cast)
        .filter(f -> "Username".equals(f.getLabel())).findFirst().orElseThrow()
        .setValue(username);
    descendants(dialog).filter(PasswordField.class::isInstance).map(PasswordField.class::cast)
        .findFirst().orElseThrow().setValue(NEW_PASSWORD);
    @SuppressWarnings("unchecked")
    ComboBox<AuthorizationRole> role = descendants(dialog).filter(ComboBox.class::isInstance)
        .map(c -> (ComboBox<AuthorizationRole>) c).findFirst().orElseThrow();
    role.setValue(AuthorizationRole.USER);
    dialog.getFooter().getElement().getChildren()
        .map(Element::getComponent).flatMap(Optional::stream)
        .filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "Create".equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no 'Create' button")).click();
    dialog.close();
  }

  private static void clickRoleButton(AdminRolesView view, Long id, AuthorizationRole role,
                                      String text) {
    HorizontalLayout editor = roleEditor(view, id);
    @SuppressWarnings("unchecked")
    ComboBox<AuthorizationRole> select = (ComboBox<AuthorizationRole>) editor.getComponentAt(0);
    select.setValue(role);
    editor.getChildren().filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> text.equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no button " + text)).click();
  }

  @SuppressWarnings("unchecked")
  private static void deleteUser(AdminRolesView view, Long id) {
    var renderer = (ComponentRenderer<Button, User>) grid(view).getColumns().get(4).getRenderer();
    renderer.createComponent(row(view, id)).click();
    ConfirmDialog dialog = opened(ConfirmDialog.class);
    ComponentUtil.fireEvent(dialog, new ConfirmDialog.ConfirmEvent(dialog, false));
    dialog.close();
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

  /** The dialog the last click opened: attached to the UI before the response. */
  private static <T extends Component> T opened(Class<T> type) {
    UI ui = UI.getCurrent();
    ui.getInternals().getStateTree().runExecutionsBeforeClientResponse();
    return descendants(ui).filter(type::isInstance).map(type::cast)
        .filter(c -> (c instanceof Dialog d && d.isOpened())
            || (c instanceof ConfirmDialog cd && cd.isOpened()))
        .reduce((first, last) -> last)
        .orElseThrow(() -> new AssertionError("no open " + type.getSimpleName()));
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private void assertNotification(String expected) {
    List<String> texts = $(Notification.class).all().stream()
        .map(n -> ((NotificationTester) test(n)).getText())
        .toList();
    assertTrue(texts.stream().anyMatch(t -> t.contains(expected)),
        "expected a notification containing '" + expected + "'; got " + texts);
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root), root.getChildren().flatMap(
        AdminActorAuditBrowserlessTest::descendants));
  }
}
