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
package eu.jsentinel.jcustos.demo.restclient.security;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.views.MyLoginView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL089 (CWE-117, CWE-532): the REST client demo's login view writes no raw user name to the
 * log - not for a failed attempt, not for a throttled one and not when the backend cannot
 * check the credentials. The user name is unfiltered client input: a line break in it would
 * forge a log line, and a password typed into the user-name field would land in the log.
 * <p>
 * No mocks: the demo's own bootstrap, the real {@link MyLoginView}, a real {@code demo-rest}
 * on loopback port 0, and the test logging binding slf4j-simple, which writes to the current
 * {@code System.err}; only that stream is swapped for the duration of the attempts.
 */
@DisplayName("SL089 — the REST client demo's login view logs no raw user name")
class LoginLogLinesBrowserlessTest extends BrowserlessTest {

  private static final String FORGED = "FORGED-LINE";
  private static final String HOSTILE_NAME = "a\n" + FORGED;
  private static final String MISTYPED_PASSWORD = "Synth-Pass-1234";

  private DemoRestServer server;

  @BeforeEach
  void setUp() throws IOException {
    server = BackendSessionTestSupport.startBackend();
    BackendSessionTestSupport.runDemoBootstrap();
    BackendClientProvider.setClient(BackendSessionTestSupport.clientFor(server));
  }

  @AfterEach
  void tearDown() {
    if (server != null) {
      server.stop();
    }
    BackendClientProvider.reset();
    BackendSessionTestSupport.resetSecurity();
  }

  @Test
  @DisplayName("failed and throttled attempts with a line break in the user name forge no log line")
  void hostileNameForgesNoLine() {
    String output = captureStdErr(() -> attemptBeyondTheThreshold(HOSTILE_NAME));

    assertTrue(output.contains("Login failed") && output.contains("Login throttled"),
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
    assertFalse(demoLinesContain(output, MISTYPED_PASSWORD),
        "the value of the user-name field reached a log line of the demo:\n" + output);
  }

  @Test
  @DisplayName("a backend that cannot check the credentials: no raw user name in the log")
  void unavailableBackendLogsNoName() throws IOException {
    server.stop();
    server = null;
    BackendClientProvider.setClient(BackendSessionTestSupport.unreachableClient());

    String output = captureStdErr(() -> {
      navigate(MyLoginView.class);
      submit(HOSTILE_NAME, "any password");
      submit(MISTYPED_PASSWORD, "any password");
    });

    assertTrue(output.contains("Login could not be checked by the backend"),
        "precondition: the capture sees the view's log line:\n" + output);
    assertFalse(output.contains(HOSTILE_NAME), "the raw user name reached the log:\n" + output);
    assertFalse(demoLinesContain(output, MISTYPED_PASSWORD),
        "the value of the user-name field reached a log line of the demo:\n" + output);
    assertTrue(output.lines().noneMatch(line -> line.startsWith(FORGED)),
        "a log line starts with the forged text:\n" + output);
  }

  /** Whether a log line of the demo's own loggers contains {@code value}. */
  private static boolean demoLinesContain(String output, String value) {
    return output.lines()
        .filter(line -> line.contains("eu.jsentinel.jcustos.demo.restclient."))
        .anyMatch(line -> line.contains(value));
  }

  /** Failed attempts up to the threshold, then one that the throttle refuses. */
  private void attemptBeyondTheThreshold(String username) {
    navigate(MyLoginView.class);
    int threshold = LoginAttemptConfiguration.defaults().failureThreshold();
    for (int i = 0; i <= threshold; i++) {
      submit(username, "wrong guess " + i);
    }
  }

  private void submit(String username, String password) {
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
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
