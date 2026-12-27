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
import eu.jsentinel.jcustos.demo.skill.vaadin.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryError;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.services.PreflightPasswordPolicy;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.admin.AdminRolesView;
import com.svenruppert.functional.result.Result;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.combobox.ComboBox;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.notification.NotificationTester;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.dom.Element;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL066 (CWE-521): every account the role administration creates passes the directory's
 * password policy - at least {@link BootstrapBuilder#MIN_PASSWORD_LENGTH} code points. The
 * administrator works in the real {@link AdminRolesView} after a real login through
 * {@link MyLoginView}; the demo's bootstrap chain and user directory run as shipped, no mocks.
 *
 * <p>Before the fix the "New user" dialog only refused an empty password: {@code x9} became a
 * user account and {@code a1} an administrator account, while the first administrator had to
 * pass a policy. In this layer the dialog ran the {@code PasswordPreflight} itself, without a
 * minimum length, so a short password passed whenever the breach check did not answer. Since
 * 00.87.00 the preflight is part of the directory's account policy
 * ({@link PreflightPasswordPolicy#forAccounts}). The HaveIBeenPwned range API is a
 * {@link LoopbackHibp} - the tests never reach the public API.
 */
@DisplayName("SL066 — new accounts pass the directory's password policy")
class AccountPasswordPolicyBrowserlessTest extends BrowserlessTest {

  private static final String ADMIN_PASSWORD = "admin-pass-1234";
  private static final String STRONG_PASSWORD = "Glacier-Lantern-Orbit-42";
  /** Twelve characters and more, listed by the loopback range API only. */
  private static final String BREACHED = "Tangerine-Harbour-Kite-77";
  private static final User ADMIN = new User(1L, "Admin",
      EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER));

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  private LoopbackHibp hibp;

  @BeforeEach
  void setUp() throws IOException {
    hibp = LoopbackHibp.listing(BREACHED);
    SkillDemoTestSupport.runDemoBootstrap();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    directory().addUser("admin", ADMIN_PASSWORD, ADMIN);
    TestDirectories.resetBootstrapWiring();
  }

  @AfterEach
  void tearDown() {
    hibp.close();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    TestDirectories.resetBootstrapWiring();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a password of two characters for a USER account is refused, nothing is created")
  void shortUserPasswordIsRefused() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    createUser(view, "eve", "x9", AuthorizationRole.USER);

    assertEquals(List.of(ADMIN), directory().all().toList(), "no account may be created");
    assertEquals(Optional.empty(), directory().findByCredentials(new Credentials("eve", "x9")));
    assertNotification("at least " + BootstrapBuilder.MIN_PASSWORD_LENGTH + " characters");
  }

  @Test
  @DisplayName("a password of two characters for an ADMIN account is refused, nothing is created")
  void shortAdministratorPasswordIsRefused() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    createUser(view, "mallory", "a1", AuthorizationRole.ADMIN);

    assertEquals(List.of(ADMIN), directory().all().toList(), "no account may be created");
    assertNotification("at least " + BootstrapBuilder.MIN_PASSWORD_LENGTH + " characters");
  }

  @Test
  @DisplayName("a password of twelve characters or more creates the account, which can log in")
  void strongPasswordCreatesTheAccount() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    createUser(view, "bob", STRONG_PASSWORD, AuthorizationRole.USER);

    assertEquals(2L, directory().all().count());
    assertTrue(directory().findByCredentials(new Credentials("bob", STRONG_PASSWORD)).isPresent(),
        "the new account must log in with its password");
  }

  @Test
  @DisplayName("a long password the range API lists is refused without naming the list")
  void breachedPasswordIsRefused() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    createUser(view, "bob", BREACHED, AuthorizationRole.USER);

    assertEquals(List.of(ADMIN), directory().all().toList(), "no account may be created");
    assertTrue(hibp.queries() > 0, "the range API must have been asked");
    assertNotification(PreflightPasswordPolicy.REJECTED);
  }

  @Test
  @DisplayName("a long password on the local block list is refused by the directory")
  void locallyListedPasswordIsRefused() {
    assertEquals(Optional.of(UserDirectoryError.PASSWORD_POLICY_VIOLATION),
        refusal(directory().createUser("eve", "password1234", "Eve",
            EnumSet.of(AuthorizationRole.USER))));
    assertEquals(List.of(ADMIN), directory().all().toList());
  }

  @Test
  @DisplayName("the length rule comes first: a short password never reaches the range API")
  void shortPasswordDoesNotReachTheRangeApi() {
    assertEquals(Optional.of(UserDirectoryError.PASSWORD_POLICY_VIOLATION),
        refusal(directory().createUser("eve", "x9", "Eve", EnumSet.of(AuthorizationRole.USER))));
    assertEquals(0, hibp.queries(), "a password refused by length is not sent anywhere");
  }

  @Test
  @DisplayName("range API unreachable: a short password is still refused, a long one is accepted (WARN)")
  void unreachableRangeApi() throws IOException {
    hibp.close();
    LoopbackHibp.unreachable();
    try {
      assertEquals(Optional.of(UserDirectoryError.PASSWORD_POLICY_VIOLATION),
          refusal(directory().createUser("eve", "a1", "Eve",
              EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER))),
          "until 00.86.00 this created an administrator");
      assertEquals(Optional.empty(),
          refusal(directory().createUser("bob", STRONG_PASSWORD, "Bob",
              EnumSet.of(AuthorizationRole.USER))),
          "CheckFailurePolicy.WARN: a failed query counts as not listed (SL095-D1)");
    } finally {
      hibp = LoopbackHibp.listing(BREACHED);
    }
  }

  @Test
  @DisplayName("the dialog shows the minimum length next to the password field")
  void dialogShowsTheMinimumLength() {
    AdminRolesView view = logInAndOpenRoleAdministration();

    newUserButton(view).click();
    PasswordField password = descendants(opened(Dialog.class))
        .filter(PasswordField.class::isInstance).map(PasswordField.class::cast)
        .findFirst().orElseThrow();

    assertEquals("At least " + BootstrapBuilder.MIN_PASSWORD_LENGTH + " characters.",
        password.getHelperText());
  }

  @Test
  @DisplayName("the directory refuses a short password itself, whoever asks")
  void directoryRefusesShortPassword() {
    long before = directory().highestIssuedId();

    Optional<UserDirectoryError> refused = directory()
        .createUser("eve", "x9", "Eve", EnumSet.of(AuthorizationRole.USER))
        .fold(user -> Optional.empty(), Optional::of);

    assertEquals(Optional.of(UserDirectoryError.PASSWORD_POLICY_VIOLATION), refused);
    assertEquals(List.of(ADMIN), directory().all().toList(), "nothing may be stored");
    assertEquals(before, directory().highestIssuedId(), "no id may be issued");
  }

  @Test
  @DisplayName("the policy counts code points: eleven are refused, twelve accepted")
  void boundaryCountsCodePoints() {
    // six emoji: twelve UTF-16 chars, but only six code points
    String sixEmoji = "\uD83D\uDE00".repeat(6);
    assertEquals(Optional.of(UserDirectoryError.PASSWORD_POLICY_VIOLATION),
        refusal(directory().createUser("u1", sixEmoji, "U1", EnumSet.of(AuthorizationRole.USER))));
    assertEquals(Optional.of(UserDirectoryError.PASSWORD_POLICY_VIOLATION),
        refusal(directory().createUser("u2", "Kite-Orbit7", "U2",
            EnumSet.of(AuthorizationRole.USER))), "eleven characters");
    assertEquals(Optional.empty(),
        refusal(directory().createUser("u3", "Kite-Orbit-7", "U3",
            EnumSet.of(AuthorizationRole.USER))), "twelve characters");
    assertEquals(2L, directory().all().count());
  }

  @Test
  @DisplayName("the directory's policy names the floor of BootstrapBuilder")
  void policyNamesTheFloor() {
    assertEquals(OptionalInt.of(BootstrapBuilder.MIN_PASSWORD_LENGTH),
        directory().passwordPolicy().minLength());
    assertEquals(12, BootstrapBuilder.MIN_PASSWORD_LENGTH);
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH, PreflightPasswordPolicy.MIN_LENGTH,
        "the first administrator follows the same floor");
  }

  // ── helpers ────────────────────────────────────────────────────

  private static UserDirectory directory() {
    return UserDirectoryProvider.directory();
  }

  private static Optional<UserDirectoryError> refusal(Result<User, UserDirectoryError> result) {
    return result.fold(user -> Optional.empty(), Optional::of);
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

  private static Button newUserButton(AdminRolesView view) {
    return descendants(view).filter(Button.class::isInstance).map(Button.class::cast)
        .filter(b -> "New user".equals(b.getText())).findFirst()
        .orElseThrow(() -> new AssertionError("no 'New user' button"));
  }

  /** "New user" in the view: fills the dialog and presses Create. */
  private void createUser(AdminRolesView view, String username, String password,
                          AuthorizationRole initialRole) {
    newUserButton(view).click();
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

  /** The dialog the last click opened: attached to the UI before the response. */
  private static <T extends Component> T opened(Class<T> type) {
    UI ui = UI.getCurrent();
    ui.getInternals().getStateTree().runExecutionsBeforeClientResponse();
    return descendants(ui).filter(type::isInstance).map(type::cast)
        .filter(c -> c instanceof Dialog d && d.isOpened()).reduce((first, last) -> last)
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
        AccountPasswordPolicyBrowserlessTest::descendants));
  }
}
