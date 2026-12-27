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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.app.TestDirectories;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.app.security.model.Credentials;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectory;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.views.AdminRolesView;
import eu.jsentinel.jcustos.demo.app.views.MyLoginView;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.combobox.ComboBox;
import com.vaadin.flow.component.combobox.ComboBoxTester;
import com.vaadin.flow.component.confirmdialog.ConfirmDialog;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.grid.GridTester;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationTester;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB38-B (CWE-694, CWE-754): the role administration of the demo never replaces an account,
 * never removes the last administrator and never issues an id twice. The administrator works
 * in the real {@link AdminRolesView} over the demo's real {@code InMemoryDemoUserDirectory};
 * no mocks.
 *
 * <p>Before the fix the view built the new account itself with "highest id in the list + 1"
 * and called {@code addUser}, which overwrote an account of the same name: creating
 * {@code admin} with role {@code USER} replaced the only administrator, and the old record
 * stayed behind under its id. The directory also deleted the only administrator and revoked the
 * {@code ADMIN} role from it on request, and the id of a deleted account came back for the next
 * account created.
 */
@DisplayName("SB38-B — AdminRolesView never replaces an account, keeps the last administrator, never reuses an id")
class AccountUniquenessBrowserlessTest extends BrowserlessTest {

  private static final MyUser ADMIN = new MyUser(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));

  @BeforeEach
  void setUp() throws Exception {
    System.setProperty("security.bootstrap.mode", "DISABLED");
    var field = BootstrapWiring.class.getDeclaredField("current");
    field.setAccessible(true);
    field.set(null, null);
    JCustosServiceResolver.resetAll();
    // user (id 2) and demo (id 3) exist only behind the development switch (JS-SEC-137)
    TestDirectories.installWithDemoAccounts();
    directory().addUser("admin", "admin", ADMIN);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    DemoUserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("New user 'admin' with role USER is refused: the only administrator stays as it is")
  void administratorIsNotReplaced() {
    navigateAsAdmin();

    createUser("admin", "other-pass-5678");

    assertEquals(Optional.of(ADMIN), directory().findById(ADMIN.id()));
    assertEquals(1, directory().all().filter(u -> "Admin".equals(u.name())).count());
    assertTrue(directory().hasAnyAdministrator(), "the administrator must not be replaced");
    assertEquals(Optional.of(ADMIN), directory().findByCredentials(new Credentials("admin", "admin")),
        "the administrator keeps the password");
    assertEquals(Optional.empty(),
        directory().findByCredentials(new Credentials("admin", "other-pass-5678")));
    assertEquals(3, directory().all().count(), "no account was added (admin, user, demo)");
    assertNotification("already taken");
  }

  @Test
  @DisplayName("Delete on the only administrator is refused: the account stays, the view warns")
  // SL098: the only administrator is the signed-in one, and the own account is never
  // changeable in the view - the refusal comes before the directory's last-administrator
  // guard, which directoryKeepsTheLastAdministrator covers
  void lastAdministratorIsNotDeleted() {
    navigateAsAdmin();
    GridTester<Grid<MyUser>, MyUser> grid = grid();

    test((Button) grid.getCellComponent(rowOf(grid, ADMIN.id()), 4)).click();
    test($(ConfirmDialog.class).first()).confirm();

    assertEquals(Optional.of(ADMIN), directory().findById(ADMIN.id()),
        "the last administrator must not be deleted");
    assertTrue(directory().hasAnyAdministrator());
    assertNotification("your own account");
  }

  @Test
  @DisplayName("Revoke ADMIN on the only administrator is refused: the role stays, the view warns")
  // SL098: refused as a change of the own account, see lastAdministratorIsNotDeleted
  void lastAdministratorKeepsTheAdminRole() {
    navigateAsAdmin();
    GridTester<Grid<MyUser>, MyUser> grid = grid();
    HorizontalLayout editor = (HorizontalLayout) grid.getCellComponent(rowOf(grid, ADMIN.id()), 3);

    @SuppressWarnings({"unchecked", "rawtypes"})
    ComboBoxTester combo = test(editor.getChildren().filter(ComboBox.class::isInstance)
        .map(ComboBox.class::cast).findFirst().orElseThrow());
    combo.selectItem(AuthorizationRole.ADMIN.name());
    test(editor.getChildren().filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "Revoke".equals(b.getText())).findFirst().orElseThrow()).click();

    assertEquals(Optional.of(ADMIN), directory().findById(ADMIN.id()),
        "the last administrator must keep the ADMIN role");
    assertNotification("your own account");
  }

  @Test
  @DisplayName("the directory itself refuses to delete the last administrator or revoke its ADMIN role")
  void directoryKeepsTheLastAdministrator() {
    assertEquals(Optional.of(UserDirectoryError.LAST_ADMINISTRATOR),
        directory().deleteUser(ADMIN.id()).fold(user -> Optional.empty(), Optional::of));
    assertEquals(Optional.of(UserDirectoryError.LAST_ADMINISTRATOR),
        directory().revokeRole(ADMIN.id(), AuthorizationRole.ADMIN)
            .fold(user -> Optional.empty(), Optional::of));
    assertEquals(Optional.of(ADMIN), directory().findById(ADMIN.id()));
  }

  @Test
  @DisplayName("after the account with the highest id is deleted, the next account gets a new id")
  void deletedIdIsNotIssuedAgain() {
    boolean deleted = directory().deleteUser(3L).fold(user -> true, refused -> false);
    assertTrue(deleted, "precondition: demo (id 3) is deleted");
    navigateAsAdmin();

    createUser("eve", "Quill-Harbour-7392");

    MyUser eve = directory().all().filter(u -> "eve".equals(u.name())).findFirst()
        .orElseThrow(() -> new AssertionError("eve was not created"));
    assertTrue(eve.id() > 3L, "the id of the deleted account must not come back; got " + eve.id());
  }

  // ── helpers ────────────────────────────────────────────────────

  private static DemoUserDirectory directory() {
    return DemoUserDirectoryProvider.directory();
  }

  private void navigateAsAdmin() {
    navigate(MyLoginView.class);
    SubjectStores.subjectStore().setCurrentSubject(ADMIN, MyUser.class);
    navigate(AdminRolesView.class);
  }

  /** "New user" in the view with the initial role USER (the default), then Create. */
  private void createUser(String username, String password) {
    test(findButton("New user")).click();
    $(TextField.class).all().stream().filter(f -> "Username".equals(f.getLabel()))
        .findFirst().orElseThrow().setValue(username);
    $(PasswordField.class).first().setValue(password);
    test(findButton("Create")).click();
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private GridTester<Grid<MyUser>, MyUser> grid() {
    return test($view(Grid.class).first());
  }

  private static int rowOf(GridTester<Grid<MyUser>, MyUser> grid, Long id) {
    for (int i = 0; i < grid.size(); i++) {
      if (grid.getRow(i).id().equals(id)) return i;
    }
    throw new AssertionError("no row with id=" + id);
  }

  private Button findButton(String label) {
    return $(Button.class).all().stream()
        .filter(b -> label.equals(b.getText()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("no button labelled '" + label + "'"));
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private void assertNotification(String expected) {
    List<String> texts = $(Notification.class).all().stream()
        .map(n -> ((NotificationTester) test(n)).getText())
        .toList();
    assertTrue(texts.stream().anyMatch(t -> t.contains(expected)),
        "expected a notification containing '" + expected + "'; got " + texts);
  }
}
