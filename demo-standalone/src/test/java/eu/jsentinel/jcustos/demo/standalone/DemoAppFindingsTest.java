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
package eu.jsentinel.jcustos.demo.standalone;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.Reader;
import java.io.StringReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests of {@link DemoApp} for SL092 (the bootstrap registers a {@code LogoutService},
 * every end of the session reaches it, {@code logout/missing-service} is gone) and SL108 (the
 * password is read through {@link SecretPrompt} into a {@code char[]} that is overwritten after the
 * login; without a terminal nothing is read). The counterpart of {@code BaseCliFindingsTest} of
 * the skill reference.
 *
 * <p>Real demo classes, the real bootstrap of {@link DemoApp#installSecurity()} and the real user
 * directory. The only stand-ins are JDK dynamic proxies: one around the registered
 * {@link LogoutService}, which counts the calls that reach it, and one around the real
 * {@link DemoAuthenticationService}, which keeps the {@link Credentials} it is handed - the array
 * itself, not a copy - so the test can see whether the CLI overwrote it.
 *
 * <p>The audit count alone would not show the registration: without a registered service the
 * login flow audits {@code LogoutPerformed} itself.
 */
@DisplayName("SL092 / SL108 - demo-standalone logout service and secrets")
class DemoAppFindingsTest {

  private static final String USERNAME = "findings-user";
  private static final String PASSWORD = "Findings-user-pass-2026";

  private final List<Credentials> handedToAuthentication = new ArrayList<>();
  private final AtomicInteger logoutCalls = new AtomicInteger();
  private JCustosRuntime runtime;

  @BeforeEach
  void install() {
    if (UserDirectory.instance().storedPasswordHash(USERNAME).isEmpty()) {
      UserDirectory.instance().addUser(USERNAME, PASSWORD,
          new User(USERNAME, "Findings User", EnumSet.of(Role.MEMBER)));
    }
    // a start like a new process: nothing registered before the bootstrap runs
    JCustosServiceResolver.setLogoutService(null);
    runtime = DemoApp.installSecurity();
  }

  @AfterEach
  void reset() {
    SubjectStores.subjectStore().deleteCurrentSubject(User.class);
    DemoApp.installSecurity();
  }

  // ── SL092 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL092: the bootstrap registers a SubjectClearingLogoutService, logout/missing-service is gone")
  void logoutServiceIsRegistered() {
    assertInstanceOf(SubjectClearingLogoutService.class,
        JCustosServiceResolver.findLogoutService().orElseThrow(
            () -> new AssertionError("no LogoutService registered: " + runtime.log())));
    assertFalse(runtime.warnings().stream()
        .anyMatch(warning -> "logout/missing-service".equals(warning.code())), runtime.log());
  }

  @Test
  @DisplayName("SL092: quit and the end of the input reach the registered LogoutService once each")
  void everyEndOfTheSessionReachesTheService() throws Exception {
    countLogoutCalls();
    for (String ending : List.of("list\nquit\n", "list\n")) {
      int callsBefore = logoutCalls.get();
      int eventsBefore = events(LogoutPerformed.class).size();

      String out = run(USERNAME + "\n" + PASSWORD + "\n" + ending);

      assertTrue(out.contains("Welcome, Findings User"), out);
      assertTrue(out.contains("Logged out."), out);
      assertEquals(callsBefore + 1, logoutCalls.get(), "the service ended the session: " + ending);
      assertEquals(eventsBefore + 1, events(LogoutPerformed.class).size(),
          "exactly one logout, not two: " + ending);
      assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isEmpty(), ending);
    }
  }

  @Test
  @DisplayName("SL092: a failing input aborts the loop and still ends the session through the service")
  void abortedLoopReachesTheService() {
    countLogoutCalls();
    int eventsBefore = events(LogoutPerformed.class).size();
    BufferedReader reader = new BufferedReader(
        new FailingAfterReader(USERNAME + "\n" + PASSWORD + "\n"));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      assertThrows(IOException.class,
          () -> new DemoApp(reader, out, SecretPrompt.visibleInput(reader, out)).run());
    }
    assertTrue(bytes.toString(StandardCharsets.UTF_8).contains("Welcome, Findings User"));
    assertEquals(1, logoutCalls.get(), "the finally block reached the service");
    assertEquals(eventsBefore + 1, events(LogoutPerformed.class).size());
    assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isEmpty(),
        "no subject stays bound");
  }

  @Test
  @DisplayName("SL092: a failed login ends without a logout")
  void failedLoginEndsWithoutALogout() throws Exception {
    countLogoutCalls();
    String out = run(USERNAME + "\nwrong-password-2026\n");
    assertTrue(out.contains("Login failed."), out);
    assertEquals(0, logoutCalls.get());
  }

  // ── SL108 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL108: Credentials carries the password as char[], and the CLI overwrites it after the login")
  void passwordIsACharArrayAndOverwritten() throws Exception {
    for (RecordComponent component : Credentials.class.getRecordComponents()) {
      if (component.getName().equals("password")) {
        assertEquals(char[].class, component.getType());
      }
    }
    assertFalse(new Credentials(USERNAME, PASSWORD.toCharArray()).toString().contains(PASSWORD));
    keepCredentials();

    String out = run(USERNAME + "\n" + PASSWORD + "\nquit\n");

    assertTrue(out.contains("Welcome, Findings User"), out);
    assertTrue(out.contains("Password" + SecretPrompt.VISIBLE_INPUT_NOTICE), out);
    assertFalse(handedToAuthentication.isEmpty(), "the authentication service saw the login");
    for (Credentials credentials : handedToAuthentication) {
      assertArrayEquals(new char[PASSWORD.length()], credentials.password(),
          "the CLI overwrote the password array");
    }
  }

  @Test
  @DisplayName("SL108: the password of a rejected attempt is overwritten as well")
  void rejectedPasswordIsOverwritten() throws Exception {
    keepCredentials();
    String wrong = "wrong-password-2026";

    String out = run(USERNAME + "\n" + wrong + "\n");

    assertTrue(out.contains("Login rejected."), out);
    assertFalse(handedToAuthentication.isEmpty());
    for (Credentials credentials : handedToAuthentication) {
      assertArrayEquals(new char[wrong.length()], credentials.password());
    }
  }

  @Test
  @DisplayName("SL108: without a terminal and without the switch the CLI reads no password")
  void noTerminalReadsNoPassword() throws Exception {
    assertFalse(Boolean.getBoolean(DemoApp.VISIBLE_SECRET_INPUT_PROPERTY),
        "the switch is not set in the test fork");
    BufferedReader reader = new BufferedReader(new StringReader(USERNAME + "\n" + PASSWORD + "\n"));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      // the two-argument constructor of main(); a test fork has no terminal
      new DemoApp(reader, out).run();
    }
    String out = bytes.toString(StandardCharsets.UTF_8);
    assertTrue(out.contains(SecretPrompt.NO_TERMINAL), out);
    assertFalse(out.contains("Welcome"), out);
    assertFalse(out.contains(SecretPrompt.VISIBLE_INPUT_NOTICE), out);
    assertEquals(PASSWORD, reader.readLine(), "the password line was not read");
  }

  // ── helpers ────────────────────────────────────────────────────

  private static <E extends AuditEvent> List<E> events(Class<E> type) {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.ofType(type)).stream()
        .map(type::cast)
        .toList();
  }

  /** The registered service behind a JDK dynamic proxy that counts the logouts reaching it. */
  private void countLogoutCalls() {
    LogoutService registered = JCustosServiceResolver.findLogoutService().orElseThrow();
    JCustosServiceResolver.setLogoutService((LogoutService) Proxy.newProxyInstance(
        LogoutService.class.getClassLoader(), new Class<?>[] {LogoutService.class},
        (proxy, method, args) -> {
          if (method.getName().equals("logout")) {
            logoutCalls.incrementAndGet();
          }
          return invoke(registered, method, args);
        }));
  }

  /**
   * The real authentication service behind a JDK dynamic proxy that keeps every
   * {@link Credentials} it is handed. The CLI's login flow resolves the service when the CLI is
   * built, so the proxy is set before {@link #run(String)} builds it.
   */
  private void keepCredentials() {
    AuthenticationService<Credentials, User> real = new DemoAuthenticationService();
    @SuppressWarnings("unchecked")
    AuthenticationService<Credentials, User> keeping =
        (AuthenticationService<Credentials, User>) Proxy.newProxyInstance(
            AuthenticationService.class.getClassLoader(),
            new Class<?>[] {AuthenticationService.class}, (proxy, method, args) -> {
              if (args != null && args.length == 1 && args[0] instanceof Credentials c) {
                handedToAuthentication.add(c);
              }
              return invoke(real, method, args);
            });
    JCustosServiceResolver.setAuthenticationService(keeping);
  }

  private static Object invoke(Object target, java.lang.reflect.Method method, Object[] args)
      throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException thrown) {
      throw thrown.getCause();
    }
  }

  private static String run(String input) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      BufferedReader reader = new BufferedReader(new StringReader(input));
      new DemoApp(reader, out, SecretPrompt.visibleInput(reader, out)).run();
    }
    return bytes.toString(StandardCharsets.UTF_8);
  }

  /** Serves {@code text}, then fails like a terminal that went away. */
  private static final class FailingAfterReader extends Reader {

    private final StringReader text;

    FailingAfterReader(String text) {
      this.text = new StringReader(text);
    }

    @Override
    public int read(char[] buffer, int offset, int length) throws IOException {
      int read = text.read(buffer, offset, length);
      if (read < 0) {
        throw new IOException("input closed");
      }
      return read;
    }

    @Override
    public void close() {
      text.close();
    }
  }
}
