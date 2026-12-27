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

import eu.jsentinel.jcustos.audit.ActionDenied;
import eu.jsentinel.jcustos.audit.RoleAssigned;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.audit.UserCreated;
import eu.jsentinel.jcustos.audit.UserDeleted;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.app.TestDirectories;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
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
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL098 (CWE-269): the role administration lets an administrator act only within the own
 * rights. {@code Q_ADMIN} holds {@code admin:roles} but not {@code audit:purge}; it may neither
 * grant {@code ADMIN} - to itself or to anyone - nor create an account with it, nor revoke it
 * from or delete an {@code ADMIN}. Nobody changes the own account. A refusal writes nothing and
 * audits an {@link ActionDenied} event.
 * <p>
 * No mocks: the real {@link AdminRolesView}, the real {@code InMemoryDemoUserDirectory}
 * hashing through the configured pipeline, the demo's {@code MyAuthorizationService} resolved
 * through the SPI, and a recording audit sink.
 */
@DisplayName("SL098 — AdminRolesView: only roles and accounts within the administrator's rights")
class AdminRolesViewAuthorityBrowserlessTest extends BrowserlessTest {

  private static final MyUser ADMIN_ONE = new MyUser(10L, "Ada",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final MyUser ADMIN_TWO = new MyUser(11L, "Abe",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final MyUser QUINN = new MyUser(12L, "Quinn",
      EnumSet.of(AuthorizationRole.Q_ADMIN, AuthorizationRole.USER));
  /** The demo account {@code user} (id 2) with the role USER. */
  private static final Long PLAIN_USER = 2L;
  private static final String PASSWORD = "Quill-Harbour-7392";

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  void setUp() throws Exception {
    System.setProperty("security.bootstrap.mode", "DISABLED");
    var field = BootstrapWiring.class.getDeclaredField("current");
    field.setAccessible(true);
    field.set(null, null);
    JCustosServiceResolver.resetAll();
    TestDirectories.installWithDemoAccounts();
    directory().addUser("ada", PASSWORD, ADMIN_ONE, DemoUserDirectory.SYSTEM_DEMO_SEED);
    directory().addUser("abe", PASSWORD, ADMIN_TWO, DemoUserDirectory.SYSTEM_DEMO_SEED);
    directory().addUser("quinn", PASSWORD, QUINN, DemoUserDirectory.SYSTEM_DEMO_SEED);
    JCustosServiceResolver.setJCustosAuditService(audit);
    audit.clear();
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    DemoUserDirectoryProvider.reset();
    System.clearProperty("security.bootstrap.mode");
  }

  @Test
  @DisplayName("Q_ADMIN assigns ADMIN to itself: refused, directory unchanged, ActionDenied audited")
  void qAdminCannotGrantItselfAdmin() {
    navigateAs(QUINN);

    // the ComboBox no longer offers ADMIN - the value is set on the server, as a crafted
    // request would do
    clickInRow(QUINN.id(), AuthorizationRole.ADMIN, "Assign");

    assertEquals(QUINN.roles(), roles(QUINN.id()), "the directory must stay unchanged");
    assertNoEvent(RoleAssigned.class);
    assertDenied("12", AdminRolesView.ACTION_ASSIGN_ROLE + ":ADMIN");
    assertNotification("your own account");
  }

  @Test
  @DisplayName("Q_ADMIN assigns ADMIN to another account: refused as a role beyond its rights")
  void qAdminCannotGrantAdminToOthers() {
    navigateAs(QUINN);

    clickInRow(PLAIN_USER, AuthorizationRole.ADMIN, "Assign");

    assertFalse(roles(PLAIN_USER).contains(AuthorizationRole.ADMIN));
    assertNoEvent(RoleAssigned.class);
    assertDenied("12", AdminRolesView.ACTION_ASSIGN_ROLE + ":ADMIN");
    assertNotification("beyond your own");
  }

  @Test
  @DisplayName("Q_ADMIN creates an account with the initial role ADMIN: no account is created")
  void qAdminCannotCreateAnAdministrator() {
    navigateAs(QUINN);
    long before = directory().all().count();

    openNewUser("mallory", PASSWORD, AuthorizationRole.ADMIN);
    test(findButton("Create")).click();

    assertEquals(before, directory().all().count(), "no account may be created");
    assertTrue(directory().all().noneMatch(u -> "mallory".equals(u.name())));
    assertNoEvent(UserCreated.class);
    assertDenied("12", AdminRolesView.ACTION_CREATE_USER + ":ADMIN");
  }

  @Test
  @DisplayName("Q_ADMIN revokes ADMIN from or deletes one of two administrators: refused")
  void qAdminCannotDemoteOrDeleteAnAdministrator() {
    navigateAs(QUINN);

    clickInRow(ADMIN_TWO.id(), AuthorizationRole.ADMIN, "Revoke");
    assertEquals(ADMIN_TWO.roles(), roles(ADMIN_TWO.id()));
    assertNoEvent(RoleRevoked.class);
    assertDenied("12", AdminRolesView.ACTION_REVOKE_ROLE + ":ADMIN");

    GridTester<Grid<MyUser>, MyUser> grid = grid();
    test((Button) grid.getCellComponent(rowOf(grid, ADMIN_TWO.id()), 4)).click();
    test($(ConfirmDialog.class).first()).confirm();

    assertTrue(directory().findById(ADMIN_TWO.id()).isPresent(), "the administrator stays");
    assertNoEvent(UserDeleted.class);
    assertDenied("12", AdminRolesView.ACTION_DELETE_USER);
    assertNotification("rights beyond your own");
  }

  @Test
  @DisplayName("account promoted to ADMIN after the grid was rendered: Q_ADMIN's revoke and delete on the stale row are refused")
  void qAdminCannotChangeAnAccountPromotedBehindTheView() {
    // the account holds NERD - a role within the Q_ADMIN's rights - when the grid is rendered
    assertTrue(directory().assignRole(PLAIN_USER, AuthorizationRole.NERD,
        DemoUserDirectory.SYSTEM_DEMO_SEED).isSuccess());
    navigateAs(QUINN);
    HorizontalLayout staleEditor = editorOf(PLAIN_USER);

    // another administrator, in another session, promotes the account behind the view's back
    promoteBehindTheView(PLAIN_USER);
    Set<AuthorizationRole> promoted = roles(PLAIN_USER);

    // revoke of a role within the Q_ADMIN's rights, through the row rendered before the grant
    roleSelect(staleEditor).setValue(AuthorizationRole.NERD);
    test(staleEditor.getChildren().filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "Revoke".equals(b.getText())).findFirst().orElseThrow()).click();
    assertEquals(promoted, roles(PLAIN_USER), "the promoted account must stay unchanged");
    assertNoEvent(RoleRevoked.class);
    assertDenied("12", AdminRolesView.ACTION_REVOKE_ROLE + ":NERD");
    assertNotification("rights beyond your own");

    // the refusal refreshed the grid; render it again with the account demoted, then promote
    // it once more and delete through the button rendered before that grant
    assertTrue(directory().revokeRole(PLAIN_USER, AuthorizationRole.ADMIN,
        DemoUserDirectory.SYSTEM_DEMO_SEED).isSuccess());
    navigateAs(QUINN);
    GridTester<Grid<MyUser>, MyUser> grid = grid();
    Button staleDelete = (Button) grid.getCellComponent(rowOf(grid, PLAIN_USER), 4);
    promoteBehindTheView(PLAIN_USER);

    test(staleDelete).click();
    test($(ConfirmDialog.class).first()).confirm();
    assertTrue(directory().findById(PLAIN_USER).isPresent(), "the promoted account stays");
    assertNoEvent(UserDeleted.class);
    assertDenied("12", AdminRolesView.ACTION_DELETE_USER);
  }

  @Test
  @DisplayName("Q_ADMIN grants NERD to another user and revokes it again: both succeed")
  void qAdminManagesRolesWithinItsRights() {
    navigateAs(QUINN);

    clickInRow(PLAIN_USER, AuthorizationRole.NERD, "Assign");
    assertTrue(roles(PLAIN_USER).contains(AuthorizationRole.NERD));

    navigateAs(QUINN);
    clickInRow(PLAIN_USER, AuthorizationRole.NERD, "Revoke");
    assertFalse(roles(PLAIN_USER).contains(AuthorizationRole.NERD));

    assertEquals(1, events(RoleAssigned.class).size(), audit.events().toString());
    assertEquals(1, events(RoleRevoked.class).size(), audit.events().toString());
    assertNoEvent(ActionDenied.class);
  }

  @Test
  @DisplayName("ADMIN grants ADMIN to another user; a change of its own account is refused")
  void adminGrantsAdminButNotToItself() {
    navigateAs(ADMIN_ONE);

    clickInRow(PLAIN_USER, AuthorizationRole.ADMIN, "Assign");
    assertTrue(roles(PLAIN_USER).contains(AuthorizationRole.ADMIN));
    assertEquals(1, events(RoleAssigned.class).size());

    navigateAs(ADMIN_ONE);
    clickInRow(ADMIN_ONE.id(), AuthorizationRole.NERD, "Assign");
    assertFalse(roles(ADMIN_ONE.id()).contains(AuthorizationRole.NERD));
    assertEquals(1, events(RoleAssigned.class).size(), "the own account stays unchanged");
    assertDenied("10", AdminRolesView.ACTION_ASSIGN_ROLE + ":NERD");
    assertNotification("your own account");
  }

  @Test
  @DisplayName("the ComboBoxes of a Q_ADMIN offer no ADMIN, in the rows and in the dialog")
  void qAdminIsNotOfferedAdmin() {
    navigateAs(QUINN);

    Set<AuthorizationRole> rowItems = items(roleSelect(editorOf(PLAIN_USER)));
    assertFalse(rowItems.contains(AuthorizationRole.ADMIN), rowItems.toString());
    assertTrue(rowItems.contains(AuthorizationRole.NERD), rowItems.toString());

    test(findButton("New user")).click();
    Set<AuthorizationRole> dialogItems = items(initialRoleSelect());
    assertFalse(dialogItems.contains(AuthorizationRole.ADMIN), dialogItems.toString());
    assertTrue(dialogItems.contains(AuthorizationRole.USER), dialogItems.toString());
  }

  @Test
  @DisplayName("the ComboBoxes of an ADMIN offer every role")
  void adminIsOfferedEveryRole() {
    navigateAs(ADMIN_ONE);

    assertEquals(EnumSet.allOf(AuthorizationRole.class),
        items(roleSelect(editorOf(PLAIN_USER))));
  }

  // ── helpers ────────────────────────────────────────────────────

  private static DemoUserDirectory directory() {
    return DemoUserDirectoryProvider.directory();
  }

  /**
   * Grants {@code ADMIN} straight in the directory, as an administrator in another session
   * would, while the view keeps the row it rendered before; clears the recorded events.
   */
  private void promoteBehindTheView(Long id) {
    assertTrue(directory().assignRole(id, AuthorizationRole.ADMIN,
        DemoUserDirectory.SYSTEM_DEMO_SEED).isSuccess());
    audit.clear();
  }

  private static Set<AuthorizationRole> roles(Long id) {
    return directory().findById(id).orElseThrow().roles();
  }

  private void navigateAs(MyUser administrator) {
    navigate(MyLoginView.class);
    SubjectStores.subjectStore().setCurrentSubject(administrator, MyUser.class);
    navigate(AdminRolesView.class);
  }

  /** Sets {@code role} in the row's ComboBox on the server side and clicks {@code button}. */
  private void clickInRow(Long id, AuthorizationRole role, String button) {
    HorizontalLayout editor = editorOf(id);
    roleSelect(editor).setValue(role);
    test(editor.getChildren().filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> button.equals(b.getText())).findFirst().orElseThrow()).click();
  }

  private HorizontalLayout editorOf(Long id) {
    GridTester<Grid<MyUser>, MyUser> grid = grid();
    return (HorizontalLayout) grid.getCellComponent(rowOf(grid, id), 3);
  }

  @SuppressWarnings("unchecked")
  private static ComboBox<AuthorizationRole> roleSelect(HorizontalLayout editor) {
    return editor.getChildren().filter(ComboBox.class::isInstance)
        .map(c -> (ComboBox<AuthorizationRole>) c).findFirst().orElseThrow();
  }

  @SuppressWarnings("unchecked")
  private ComboBox<AuthorizationRole> initialRoleSelect() {
    return $(ComboBox.class).all().stream()
        .filter(c -> "Initial role".equals(c.getLabel()))
        .map(c -> (ComboBox<AuthorizationRole>) c)
        .findFirst().orElseThrow();
  }

  private static Set<AuthorizationRole> items(ComboBox<AuthorizationRole> combo) {
    return combo.getListDataView().getItems().collect(Collectors.toSet());
  }

  private void openNewUser(String username, String password, AuthorizationRole role) {
    test(findButton("New user")).click();
    $(TextField.class).all().stream().filter(f -> "Username".equals(f.getLabel()))
        .findFirst().orElseThrow().setValue(username);
    $(PasswordField.class).first().setValue(password);
    initialRoleSelect().setValue(role);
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

  private <E> List<E> events(Class<E> type) {
    return audit.events().stream().filter(type::isInstance).map(type::cast).toList();
  }

  private void assertNoEvent(Class<?> type) {
    assertTrue(audit.events().stream().noneMatch(type::isInstance), audit.events().toString());
  }

  private void assertDenied(String subjectId, String action) {
    Optional<ActionDenied> denied = events(ActionDenied.class).stream()
        .filter(event -> action.equals(event.action()))
        .findFirst();
    assertTrue(denied.isPresent(), "expected ActionDenied " + action + ", got " + audit.events());
    assertEquals(subjectId, denied.get().subjectId());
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
