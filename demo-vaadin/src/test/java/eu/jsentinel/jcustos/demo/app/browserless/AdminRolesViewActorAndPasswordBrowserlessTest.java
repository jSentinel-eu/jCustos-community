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

import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.app.TestDirectories;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.app.security.model.Credentials;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectory;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.views.AdminRolesView;
import eu.jsentinel.jcustos.demo.app.views.MyLoginView;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.combobox.ComboBox;
import com.vaadin.flow.component.combobox.ComboBoxTester;
import com.vaadin.flow.component.confirmdialog.ConfirmDialog;
import com.vaadin.flow.component.dialog.Dialog;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL063 (CWE-778) and SL064 (CWE-521) through the real {@link AdminRolesView} over the demo's
 * real directory: every change names the signed-in administrator in its audit event, two
 * administrators are told apart, a change without a signed-in subject is refused, and the
 * dialog "New user" applies the setup's password chain - a weak password creates no account,
 * the dialog stays open, the refusal says why and the password field is cleared. No mocks.
 */
@DisplayName("SL063 / SL064 - AdminRolesView names the actor and checks new passwords")
class AdminRolesViewActorAndPasswordBrowserlessTest extends BrowserlessTest {

  private static final MyUser ALICE = new MyUser(1000L, "Alice",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final MyUser BOB = new MyUser(1001L, "Bob",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final String STRONG_PASSWORD = "Quill-Harbour-7392";

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  void setUp() throws Exception {
    System.setProperty("security.bootstrap.mode", "DISABLED");
    var field = BootstrapWiring.class.getDeclaredField("current");
    field.setAccessible(true);
    field.set(null, null);
    JCustosServiceResolver.resetAll();
    TestDirectories.installWithDemoAccounts();
    directory().addUser("alice", STRONG_PASSWORD, ALICE, DemoUserDirectory.SYSTEM_DEMO_SEED);
    directory().addUser("bob", STRONG_PASSWORD, BOB, DemoUserDirectory.SYSTEM_DEMO_SEED);
    JCustosServiceResolver.setJCustosAuditService(audit);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    DemoUserDirectoryProvider.reset();
    System.clearProperty("security.bootstrap.mode");
  }

  @Test
  @DisplayName("two administrators: each assignment names the one who made it")
  void twoAdministratorsAreToldApart() {
    navigateAs(ALICE);
    assign(2L, AuthorizationRole.NERD);
    navigateAs(BOB);
    assign(3L, AuthorizationRole.ADMIN);

    List<RoleAssigned> events = audit.events().stream()
        .filter(RoleAssigned.class::isInstance).map(RoleAssigned.class::cast).toList();
    assertEquals(2, events.size(), audit.events().toString());
    assertEquals("2", events.get(0).subjectId());
    assertEquals("1000", events.get(0).assignedBy());
    assertEquals("3", events.get(1).subjectId());
    assertEquals("1001", events.get(1).assignedBy());
  }

  @Test
  @DisplayName("delete names the administrator who confirmed it")
  void deleteNamesTheActor() {
    navigateAs(ALICE);
    GridTester<Grid<MyUser>, MyUser> grid = grid();
    test((Button) grid.getCellComponent(rowOf(grid, 3L), 4)).click();
    test($(ConfirmDialog.class).first()).confirm();

    UserDeleted event = audit.events().stream().filter(UserDeleted.class::isInstance)
        .map(UserDeleted.class::cast).findFirst()
        .orElseThrow(() -> new AssertionError(audit.events().toString()));
    assertEquals("demo", event.username());
    assertEquals("1000", event.deletedBy());
  }

  @Test
  @DisplayName("without a signed-in subject the view changes nothing and writes no event")
  void noSubjectNoChange() {
    navigateAs(ALICE);
    SubjectStores.subjectStore().deleteCurrentSubject(MyUser.class);
    assign(2L, AuthorizationRole.NERD);

    assertFalse(directory().findById(2L).orElseThrow().roles().contains(AuthorizationRole.NERD));
    assertTrue(audit.events().stream().noneMatch(RoleAssigned.class::isInstance),
        audit.events().toString());
    assertNotification("No signed-in administrator");
  }

  @Test
  @DisplayName("a weak password for a new administrator: no account, dialog open, field cleared")
  void weakPasswordIsRefusedInTheDialog() {
    navigateAs(ALICE);
    openNewUser("carol", "x", AuthorizationRole.ADMIN);
    test(findButton("Create")).click();

    assertTrue(directory().all().noneMatch(u -> "carol".equals(u.name())), "no account created");
    assertTrue(audit.events().stream().noneMatch(UserCreated.class::isInstance));
    assertTrue($(Dialog.class).all().stream().anyMatch(Dialog::isOpened), "dialog stays open");
    assertEquals("", $(PasswordField.class).first().getValue(), "password field is cleared");
    assertNotification("Password rejected");
  }

  @Test
  @DisplayName("a strong password creates the account, signed by the administrator")
  void strongPasswordCreatesTheAccount() {
    navigateAs(ALICE);
    openNewUser("carol", STRONG_PASSWORD, AuthorizationRole.ADMIN);
    test(findButton("Create")).click();

    assertTrue(directory().findByCredentials(new Credentials("carol", STRONG_PASSWORD))
        .isPresent());
    UserCreated event = audit.events().stream().filter(UserCreated.class::isInstance)
        .map(UserCreated.class::cast).findFirst()
        .orElseThrow(() -> new AssertionError(audit.events().toString()));
    assertEquals("carol", event.username());
    assertEquals("1000", event.createdBy());
    assertNotification("Created user carol");
  }

  // ── helpers ────────────────────────────────────────────────────

  private static DemoUserDirectory directory() {
    return DemoUserDirectoryProvider.directory();
  }

  private void navigateAs(MyUser admin) {
    navigate(MyLoginView.class);
    SubjectStores.subjectStore().setCurrentSubject(admin, MyUser.class);
    navigate(AdminRolesView.class);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private void assign(Long id, AuthorizationRole role) {
    GridTester<Grid<MyUser>, MyUser> grid = grid();
    HorizontalLayout editor = (HorizontalLayout) grid.getCellComponent(rowOf(grid, id), 3);
    ComboBoxTester combo = test(editor.getChildren().filter(ComboBox.class::isInstance)
        .map(ComboBox.class::cast).findFirst().orElseThrow());
    combo.selectItem(role.name());
    test(editor.getChildren().filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "Assign".equals(b.getText())).findFirst().orElseThrow()).click();
  }

  @SuppressWarnings("unchecked")
  private void openNewUser(String username, String password, AuthorizationRole role) {
    test(findButton("New user")).click();
    $(TextField.class).all().stream().filter(f -> "Username".equals(f.getLabel()))
        .findFirst().orElseThrow().setValue(username);
    $(PasswordField.class).first().setValue(password);
    ComboBox<AuthorizationRole> initialRole = $(ComboBox.class).all().stream()
        .filter(c -> "Initial role".equals(c.getLabel())).findFirst().orElseThrow();
    initialRole.setValue(role);
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  private GridTester<Grid<MyUser>, MyUser> grid() {
    return test($view(Grid.class).first());
  }

  private static int rowOf(GridTester<Grid<MyUser>, MyUser> grid, Long id) {
    for (int i = 0; i < grid.size(); i++) {
      if (grid.getRow(i).id().equals(id)) {
        return i;
      }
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
        "expected a notification containing '" + expected + "', got " + texts);
  }
}
