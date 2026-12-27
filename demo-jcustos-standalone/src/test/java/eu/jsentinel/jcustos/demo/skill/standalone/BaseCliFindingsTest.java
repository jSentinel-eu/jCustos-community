package eu.jsentinel.jcustos.demo.skill.standalone;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.StringReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests of the base-layer reference CLI for SL092 (a registered {@code LogoutService}
 * audits every end of the session, {@code logout/missing-service} is gone), SL086 (the runtime is
 * evaluated; no ERROR finding) and SL108 (the password is read through {@link SecretPrompt} into a
 * {@code char[]} that is overwritten after the login). Real demo classes and the real bootstrap;
 * the only stand-in is a JDK dynamic proxy around the real user directory that keeps the
 * credentials it is handed.
 */
class BaseCliFindingsTest {

  private static final String USERNAME = "findings-user";
  private static final String PASSWORD = "Findings-user-pass-2026";

  private final List<Credentials> handedToDirectory = new ArrayList<>();
  private JCustosRuntime runtime;

  @BeforeEach
  void install() {
    InMemoryUserDirectory real = new InMemoryUserDirectory();
    real.addUser(USERNAME, PASSWORD,
        new User(7001L, "Findings User", EnumSet.of(AuthorizationRole.USER)));
    UserDirectoryProvider.setDirectory(keepingCredentials(real));
    runtime = Main.installSecurity();
  }

  @AfterEach
  void reset() {
    UserDirectoryProvider.reset();
    Main.installSecurity();
  }

  @Test
  @DisplayName("SL092: the bootstrap registers a SubjectClearingLogoutService, logout/missing-service is gone")
  void logoutServiceIsRegistered() {
    assertInstanceOf(SubjectClearingLogoutService.class,
        JCustosServiceResolver.findLogoutService().orElseThrow());
    assertFalse(runtime.warnings().stream()
        .anyMatch(warning -> "logout/missing-service".equals(warning.code())), runtime.log());
    assertTrue(runtime.warnings().stream()
        .noneMatch(warning -> warning.severity() == Severity.ERROR), runtime.log());
  }

  @Test
  @DisplayName("SL092: quit and the end of the input - one LoginSucceeded, then one LogoutPerformed each")
  void everyEndOfTheSessionIsAuditedOnce() throws IOException {
    for (String ending : List.of("whoami\nquit\n", "whoami\n")) {
      int loginsBefore = events(LoginSucceeded.class).size();
      int logoutsBefore = events(LogoutPerformed.class).size();

      String out = run(USERNAME + "\n" + PASSWORD + "\n" + ending);

      assertTrue(out.contains("Welcome"), out);
      assertEquals(loginsBefore + 1, events(LoginSucceeded.class).size(), ending);
      assertEquals(logoutsBefore + 1, events(LogoutPerformed.class).size(),
          "exactly one logout, not two: " + ending);
      assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isEmpty(), ending);
    }
  }

  @Test
  @DisplayName("SL108: Credentials carries the password as char[], and the CLI overwrites it after the login")
  void passwordIsACharArrayAndOverwritten() throws IOException {
    for (RecordComponent component : Credentials.class.getRecordComponents()) {
      if (component.getName().equals("password")) {
        assertEquals(char[].class, component.getType());
      }
    }
    assertFalse(new Credentials(USERNAME, PASSWORD.toCharArray()).toString().contains(PASSWORD));

    String out = run(USERNAME + "\n" + PASSWORD + "\nquit\n");

    assertTrue(out.contains("Welcome"), out);
    assertTrue(out.contains("Password" + SecretPrompt.VISIBLE_INPUT_NOTICE), out);
    assertFalse(handedToDirectory.isEmpty(), "the directory saw the login");
    for (Credentials credentials : handedToDirectory) {
      assertEquals(PASSWORD.length(), credentials.password().length);
      assertTrue(Arrays.equals(new char[PASSWORD.length()], credentials.password()),
          "the CLI overwrote the password array");
    }
  }

  @Test
  @DisplayName("SL108: without a terminal and without the switch the CLI reads no password")
  void noTerminalReadsNoPassword() throws IOException {
    BufferedReader reader = new BufferedReader(new StringReader(USERNAME + "\n" + PASSWORD + "\n"));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      new Main(reader, out, SecretPrompt.terminal(reader, out)).run();
    }
    String out = bytes.toString(StandardCharsets.UTF_8);
    assertTrue(out.contains(SecretPrompt.NO_TERMINAL), out);
    assertFalse(out.contains("Welcome"), out);
    assertEquals(PASSWORD, reader.readLine(), "the password line was not read");
  }

  private static <E extends AuditEvent> List<E> events(Class<E> type) {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.ofType(type)).stream()
        .map(type::cast)
        .toList();
  }

  private UserDirectory keepingCredentials(UserDirectory real) {
    return (UserDirectory) Proxy.newProxyInstance(UserDirectory.class.getClassLoader(),
        new Class<?>[] {UserDirectory.class}, (proxy, method, args) -> {
          if (args != null && args.length == 1 && args[0] instanceof Credentials c) {
            handedToDirectory.add(c);
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException thrown) {
            throw thrown.getCause();
          }
        });
  }

  private static String run(String input) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      BufferedReader reader = new BufferedReader(new StringReader(input));
      new Main(reader, out, SecretPrompt.visibleInput(reader, out)).run();
    }
    return bytes.toString(StandardCharsets.UTF_8);
  }
}
