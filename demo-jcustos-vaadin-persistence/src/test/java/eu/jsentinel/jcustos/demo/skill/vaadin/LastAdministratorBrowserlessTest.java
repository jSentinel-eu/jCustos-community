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
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.admin.AdminRolesView;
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

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB38-B (CWE-694, CWE-754): the role administration never replaces an account and never
 * removes the last administrator. The administrator works in the real {@link AdminRolesView}
 * after a real login through {@link MyLoginView}; the demo's bootstrap chain and user directory
 * run as shipped, no mocks.
 *
 * <p>Before the fix the directory deleted the only administrator and revoked the {@code ADMIN}
 * role from it when the view asked; the role administration then locked itself out, and the
 * first-administrator setup became required again. Creating a
 * user under the administrator's name is refused since RF10 and stays refused.
 */
@DisplayName("SB38-B — the role administration keeps the last administrator and never replaces an account")
class LastAdministratorBrowserlessTest extends BrowserlessTest {

  private static final String ADMIN_PASSWORD = "admin-pass-1234";
  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User ROOT = new User(2L, "Root",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    SkillDemoTestSupport.runDemoBootstrap();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    directory().addUser("admin", ADMIN_PASSWORD, ADMIN);
    TestDirectories.resetBootstrapWiring();
  }

  @AfterEach
  void tearDown() {
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.resetBootstrapWiring();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("Delete on the only administrator is refused: the account stays, the view warns")
  void lastAdministratorIsNotDeleted() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    deleteButton(view, ADMIN.id()).click();
    ConfirmDialog dialog = opened(ConfirmDialog.class);
    ComponentUtil.fireEvent(dialog, new ConfirmDialog.ConfirmEvent(dialog, false));

    assertEquals(Optional.of(ADMIN), directory().findById(ADMIN.id()),
        "the last administrator must not be deleted");
    assertTrue(directory().hasAnyAdministrator());
    assertFalse(BootstrapWiring.instance().stateService().bootstrapRequired(),
        "the first-administrator setup must stay closed");
    assertNotification("last administrator");
  }

  @Test
  @DisplayName("Revoke ADMIN on the only administrator is refused: the role stays, the view warns")
  void lastAdministratorKeepsTheAdminRole() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    clickInRoleEditor(view, ADMIN.id(), AuthorizationRole.ADMIN, "Revoke");

    assertEquals(Optional.of(ADMIN), directory().findById(ADMIN.id()),
        "the last administrator must keep the ADMIN role");
    assertTrue(directory().hasAnyAdministrator());
    assertFalse(BootstrapWiring.instance().stateService().bootstrapRequired(),
        "the first-administrator setup must stay closed");
    assertNotification("last administrator");
  }

  @Test
  @DisplayName("New user under the administrator's name (role USER) is refused: the administrator stays as it is")
  void administratorIsNotReplaced() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    createUser(view, "admin", "Glacier-Lantern-Orbit-42", AuthorizationRole.USER);

    assertEquals(List.of(ADMIN), directory().all().toList(),
        "the existing account must not be replaced");
    assertEquals(Optional.of(ADMIN),
        directory().findByCredentials(new Credentials("admin", ADMIN_PASSWORD)),
        "the administrator keeps the password");
    assertEquals(Optional.empty(),
        directory().findByCredentials(new Credentials("admin", "Glacier-Lantern-Orbit-42")));
    assertNotification("already taken");
  }

  @Test
  @DisplayName("with a second administrator, Delete removes the other one")
  void anotherAdministratorCanBeDeleted() {
    directory().addUser("root", "root-pass-1234", ROOT);
    AdminRolesView view = logInAndOpenRoleAdministration();

    deleteButton(view, ROOT.id()).click();
    ConfirmDialog dialog = opened(ConfirmDialog.class);
    ComponentUtil.fireEvent(dialog, new ConfirmDialog.ConfirmEvent(dialog, false));

    assertEquals(Optional.empty(), directory().findById(ROOT.id()));
    assertEquals(List.of(ADMIN), directory().all().toList());
  }

  // ── helpers ────────────────────────────────────────────────────

  private static UserDirectory directory() {
    return UserDirectoryProvider.directory();
  }

  private AdminRolesView logInAndOpenRoleAdministration() {
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("admin");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(ADMIN_PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertEquals(Optional.of(ADMIN.id()),
        SubjectStores.subjectStore().currentSubject(User.class).map(User::id),
        "admin must be logged in");
    return navigate(AdminRolesView.class);
  }

  /** "New user" in the view: fills the dialog and presses Create. */
  private void createUser(AdminRolesView view, String username, String password,
                          AuthorizationRole initialRole) {
    descendants(view).filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "New user".equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no 'New user' button")).click();
    Dialog dialog = opened(Dialog.class);
    descendants(dialog).filter(TextField.class::isInstance).map(TextField.class::cast)
        .filter(f -> "Username".equals(f.getLabel())).findFirst().orElseThrow()
        .setValue(username);
    descendants(dialog).filter(PasswordField.class::isInstance).map(PasswordField.class::cast)
        .findFirst().orElseThrow().setValue(password);
    @SuppressWarnings("unchecked")
    ComboBox<AuthorizationRole> role = descendants(dialog).filter(ComboBox.class::isInstance)
        .map(c -> (ComboBox<AuthorizationRole>) c).findFirst().orElseThrow();
    role.setValue(initialRole);
    dialog.getFooter().getElement().getChildren()
        .map(Element::getComponent).flatMap(Optional::stream)
        .filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "Create".equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no 'Create' button")).click();
  }

  /** Picks {@code role} in the row's role editor and presses {@code buttonText}. */
  @SuppressWarnings("unchecked")
  private static void clickInRoleEditor(AdminRolesView view, Long id, AuthorizationRole role,
                                        String buttonText) {
    HorizontalLayout editor = (HorizontalLayout) cell(view, id, 3);
    ComboBox<AuthorizationRole> select = descendants(editor).filter(ComboBox.class::isInstance)
        .map(c -> (ComboBox<AuthorizationRole>) c).findFirst().orElseThrow();
    select.setValue(role);
    descendants(editor).filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> buttonText.equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no '" + buttonText + "' button")).click();
  }

  private static Button deleteButton(AdminRolesView view, Long id) {
    return (Button) cell(view, id, 4);
  }

  /** The component the grid's column {@code column} renders for the row of user {@code id}. */
  @SuppressWarnings("unchecked")
  private static Component cell(AdminRolesView view, Long id, int column) {
    Grid<User> grid = (Grid<User>) descendants(view).filter(Grid.class::isInstance).findFirst()
        .orElseThrow(() -> new AssertionError("the view has no grid"));
    User row = grid.getGenericDataView().getItems()
        .filter(u -> u.id().equals(id)).findFirst()
        .orElseThrow(() -> new AssertionError("no row for user " + id));
    var renderer = (ComponentRenderer<Component, User>) grid.getColumns().get(column).getRenderer();
    return renderer.createComponent(row);
  }

  /** The dialog the last click opened: attached to the UI before the response. */
  private static <T extends Component> T opened(Class<T> type) {
    UI ui = UI.getCurrent();
    ui.getInternals().getStateTree().runExecutionsBeforeClientResponse();
    return descendants(ui).filter(type::isInstance).map(type::cast)
        .filter(LastAdministratorBrowserlessTest::isOpened).reduce((first, last) -> last)
        .orElseThrow(() -> new AssertionError("no open " + type.getSimpleName()));
  }

  private static boolean isOpened(Component component) {
    return component instanceof Dialog dialog ? dialog.isOpened()
        : component instanceof ConfirmDialog confirm && confirm.isOpened();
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
        LastAdministratorBrowserlessTest::descendants));
  }
}
