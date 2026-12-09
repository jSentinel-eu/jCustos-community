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
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.permissions.AppPermission;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.MyAuthorizationService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.SessionStoreProvider;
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
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.data.renderer.ComponentRenderer;
import com.vaadin.flow.dom.Element;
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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF10 (CWE-694, CWE-613, CWE-863): since SB31 the authorisation service resolves the roles of a
 * session through the user id the session holds. Until 00.84.30 the role administration issued
 * the id of a new account as "highest id in the list + 1", so deleting the account with the
 * highest id released that id. A session the deletion did not reach - its inventory record was
 * never stored, or the account was removed outside the view - then took over the roles of the
 * next account created: Carol, deleted, became an administrator when the administrator created
 * Dave.
 *
 * <p>Two real sessions of one Vaadin service, as in {@link RoleChangeEndsSessionsBrowserlessTest}:
 * Carol logs in through the real {@link MyLoginView} in the browserless session; the acting
 * administrator works in the real {@link AdminRolesView} in a second {@link VaadinSession}. The
 * demo's bootstrap chain, user directory and session store run as shipped; no mocks.
 */
@DisplayName("RF10 — a session the deletion missed never takes over the roles of a new account")
class UserIdReuseBrowserlessTest extends BrowserlessTest {

  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));
  private static final User BOB = new User(2L, "Bob", EnumSet.of(AuthorizationRole.USER));
  /** The account with the highest id: deleting it released the id before the fix. */
  private static final User CAROL = new User(3L, "Carol", EnumSet.of(AuthorizationRole.USER));
  private static final String CAROL_PASSWORD = "carol-pass-1234";
  private static final PermissionName ADMIN_ROLES = AppPermission.ADMIN_ROLES.permissionName();

  /** Strong references: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession carolSession;
  private VaadinSession adminSession;
  private UI adminUi;

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    SkillDemoTestSupport.runDemoBootstrap();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    UserDirectoryProvider.directory().addUser("admin", "admin-pass-1234", ADMIN);
    UserDirectoryProvider.directory().addUser("bob", "bob-pass-1234", BOB);
    UserDirectoryProvider.directory().addUser("carol", CAROL_PASSWORD, CAROL);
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
  @DisplayName("no inventory record: Delete in the view misses Carol's session; Dave (ADMIN) gets a new id, Carol's session gets no role and no /admin/roles")
  void sessionWithoutInventoryRecord() {
    logInAsCarol();
    // The login view swallows a failing SessionStore.save ("session bookkeeping must not block
    // login"); the state it leaves is an open session without an inventory record.
    clearInventory();

    actAsAdmin(view -> {
      deleteButton(view, CAROL.id()).click();
      ConfirmDialog dialog = opened(ConfirmDialog.class);
      ComponentUtil.fireEvent(dialog, new ConfirmDialog.ConfirmEvent(dialog, false));
    });
    assertEquals(VaadinSessionState.OPEN, inSession(carolSession, carolSession::getState),
        "precondition: the deletion found no record and so missed Carol's session");

    createDaveAsAdministrator();

    assertCarolGainsNothing();
  }

  @Test
  @DisplayName("deleted through the directory API: Dave (ADMIN) gets a new id, Carol's session gets no role and no /admin/roles")
  void accountDeletedOutsideTheView() {
    logInAsCarol();
    UserDirectoryProvider.directory().deleteUser(CAROL.id());

    createDaveAsAdministrator();

    assertCarolGainsNothing();
  }

  // ── assertions ─────────────────────────────────────────────────

  private void assertCarolGainsNothing() {
    User dave = UserDirectoryProvider.directory().all()
        .filter(u -> "Dave".equals(u.name())).findFirst()
        .orElseThrow(() -> new AssertionError("Dave was not created"));
    assertTrue(dave.roles().contains(AuthorizationRole.ADMIN), "Dave is an administrator");

    User bound = inSession(carolSession, () -> carolSession.getAttribute(User.class));
    assertEquals(CAROL.id(), bound.id(), "Carol's session still holds her record");
    MyAuthorizationService service = new MyAuthorizationService();
    assertEquals(List.of(), List.copyOf(service.rolesFor(bound).roleNames()),
        "the session of the deleted account must not take over Dave's roles");
    assertEquals(List.of(), List.copyOf(service.permissionsFor(bound).permissionNames()),
        "the session of the deleted account must have no permission");

    try {
      navigate(AdminRolesView.class);
    } catch (AssertionError | RuntimeException refused) {
      // a refusal may surface as an error of the harness
    }
    assertFalse(getCurrentView() instanceof AdminRolesView,
        "/admin/roles must be refused to Carol's session");
    assertFalse(service.permissionsFor(bound).permissionNames().contains(ADMIN_ROLES));

    assertTrue(dave.id() > CAROL.id(),
        "the new account must get an id above every id ever issued, not Carol's " + CAROL.id()
            + "; got " + dave.id());
  }

  // ── helpers ────────────────────────────────────────────────────

  private void logInAsCarol() {
    carolSession = VaadinSession.getCurrent();
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("carol");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(CAROL_PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertEquals(Optional.of(CAROL.id()),
        SubjectStores.subjectStore().currentSubject(User.class).map(User::id),
        "carol must be logged in");
  }

  /** "New user" in the view: username dave, display name Dave, initial role ADMIN, Create. */
  private void createDaveAsAdministrator() {
    actAsAdmin(view -> {
      descendants(view).filter(Button.class::isInstance).map(Button.class::cast)
          .filter(b -> "New user".equals(b.getText())).findFirst()
          .orElseThrow(() -> new AssertionError("no 'New user' button")).click();
      Dialog dialog = opened(Dialog.class);
      textField(dialog, "Username").setValue("dave");
      textField(dialog, "Display name").setValue("Dave");
      descendants(dialog).filter(PasswordField.class::isInstance).map(PasswordField.class::cast)
          .findFirst().orElseThrow().setValue("Glacier-Lantern-Orbit-42");
      @SuppressWarnings("unchecked")
      ComboBox<AuthorizationRole> role = descendants(dialog).filter(ComboBox.class::isInstance)
          .map(c -> (ComboBox<AuthorizationRole>) c).findFirst().orElseThrow();
      role.setValue(AuthorizationRole.ADMIN);
      dialog.getFooter().getElement().getChildren()
          .map(Element::getComponent).flatMap(Optional::stream)
          .filter(Button.class::isInstance).map(Button.class::cast)
          .filter(b -> "Create".equals(b.getText())).findFirst()
          .orElseThrow(() -> new AssertionError("no 'Create' button")).click();
    });
  }

  /**
   * Runs {@code action} with a freshly built {@link AdminRolesView} in the administrator's
   * session, with a UI of its own, under its lock - see
   * {@link SessionRevocationBrowserlessTest} for why Carol's lock is released meanwhile.
   */
  private void actAsAdmin(Consumer<AdminRolesView> action) {
    Map<Class<?>, CurrentInstance> carolsInstances = CurrentInstance.getInstances();
    if (adminSession == null) {
      adminSession = openSecondSession();
    }
    ReentrantLock carolsLock = (ReentrantLock) VaadinSession.getCurrent().getLockInstance();
    int carolsHolds = carolsLock.getHoldCount();
    for (int i = 0; i < carolsHolds; i++) {
      carolsLock.unlock();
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
      for (int i = 0; i < carolsHolds; i++) {
        carolsLock.lock();
      }
      CurrentInstance.clearAll();
      CurrentInstance.restoreInstances(carolsInstances);
    }
  }

  /** The dialog the last click opened: attached to the UI before the response. */
  private <T extends Component> T opened(Class<T> type) {
    adminUi.getInternals().getStateTree().runExecutionsBeforeClientResponse();
    return descendants(adminUi).filter(type::isInstance).map(type::cast)
        .filter(UserIdReuseBrowserlessTest::isOpened).reduce((first, last) -> last)
        .orElseThrow(() -> new AssertionError("no open " + type.getSimpleName()));
  }

  private static boolean isOpened(Component component) {
    return component instanceof Dialog dialog ? dialog.isOpened()
        : component instanceof ConfirmDialog confirm && confirm.isOpened();
  }

  private static TextField textField(Dialog dialog, String label) {
    return descendants(dialog).filter(TextField.class::isInstance).map(TextField.class::cast)
        .filter(f -> label.equals(f.getLabel())).findFirst()
        .orElseThrow(() -> new AssertionError("no field " + label));
  }

  @SuppressWarnings("unchecked")
  private static Button deleteButton(AdminRolesView view, Long id) {
    Grid<User> grid = (Grid<User>) descendants(view).filter(Grid.class::isInstance).findFirst()
        .orElseThrow(() -> new AssertionError("the view has no grid"));
    User row = grid.getGenericDataView().getItems()
        .filter(u -> u.id().equals(id)).findFirst()
        .orElseThrow(() -> new AssertionError("no row for user " + id));
    var renderer = (ComponentRenderer<Button, User>) grid.getColumns().get(4).getRenderer();
    return renderer.createComponent(row);
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root), root.getChildren().flatMap(
        UserIdReuseBrowserlessTest::descendants));
  }

  private static void clearInventory() {
    SessionStoreProvider.sessionStore().findAll()
        .forEach(r -> SessionStoreProvider.sessionStore().delete(r.sessionId()));
  }
}
