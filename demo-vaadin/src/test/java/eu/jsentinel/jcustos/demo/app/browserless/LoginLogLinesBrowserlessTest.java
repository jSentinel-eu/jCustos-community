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

import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.views.MyLoginView;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL089 (CWE-117, CWE-532): the demo's login view writes no raw user name to the log. The
 * user name is unfiltered client input - a line break in it would forge a log line, and a
 * password typed into the user-name field would land in the log.
 * <p>
 * No mocks: the real {@link MyLoginView}, the real {@link InMemoryLoginAttemptPolicy} with its
 * default threshold, and the test logging binding slf4j-simple, which writes to the current
 * {@code System.err}; only that stream is swapped for the duration of the attempts.
 */
@DisplayName("SL089 — the demo's login view logs no raw user name")
class LoginLogLinesBrowserlessTest extends BrowserlessTest {

  private static final String FORGED = "FORGED-LINE";
  private static final String HOSTILE_NAME = "a\n" + FORGED;
  private static final String MISTYPED_PASSWORD = "Synth-Pass-1234";

  /** The accounts exist before the Vaadin service starts, so the bootstrap finds an administrator. */
  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    try {
      System.setProperty("security.bootstrap.mode", "DISABLED");
      var field = BootstrapWiring.class.getDeclaredField("current");
      field.setAccessible(true);
      field.set(null, null);

      JCustosServiceResolver.resetAll();
      DemoUserDirectoryProvider.reset();
      DemoUserDirectoryProvider.directory().addUser("admin", "admin",
          new MyUser(1L, "Admin", EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)));
      JCustosServiceResolver.setLoginAttemptPolicy(new InMemoryLoginAttemptPolicy());
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
    super.initVaadinEnvironment();
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    DemoUserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("a user name with a line break forges no log line, also once the attempts are throttled")
  void hostileNameForgesNoLine() {
    String output = captureStdErr(() -> attemptBeyondTheThreshold(HOSTILE_NAME));

    assertTrue(output.contains("Login throttled"),
        "precondition: the capture sees the view's log lines, the throttle was reached:\n" + output);
    assertFalse(output.contains(HOSTILE_NAME), "the raw user name reached the log:\n" + output);
    assertTrue(output.lines().noneMatch(line -> line.startsWith(FORGED)),
        "a log line starts with the forged text:\n" + output);
  }

  @Test
  @DisplayName("a password typed into the user-name field does not reach the log")
  void mistypedPasswordStaysOutOfTheLog() {
    String output = captureStdErr(() -> attemptBeyondTheThreshold(MISTYPED_PASSWORD));

    // the demo's own lines; the library's audit line names the attempted subject by design and
    // is out of scope here
    assertTrue(output.contains("Login throttled"), "precondition: the capture sees the view's log "
        + "lines:\n" + output);
    assertTrue(output.lines()
            .filter(line -> line.contains("eu.jsentinel.jcustos.demo.app."))
            .noneMatch(line -> line.contains(MISTYPED_PASSWORD)),
        "the value of the user-name field reached a log line of the demo:\n" + output);
  }

  /** Failed attempts up to the threshold, then one that the throttle refuses. */
  private void attemptBeyondTheThreshold(String username) {
    navigate(MyLoginView.class);
    int threshold = LoginAttemptConfiguration.defaults().failureThreshold();
    for (int i = 0; i <= threshold; i++) {
      test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
      test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue("wrong guess " + i);
      test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    }
  }

  private static synchronized String captureStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }
}
