package eu.jsentinel.jcustos.demo.skill.standalone;

import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InitialAdminCreationResult;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.compromised.hibp.HaveIBeenPwnedCompromisedPasswordChecker;
import eu.jsentinel.jcustos.demo.skill.standalone.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.standalone.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.Credentials;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.EclipseStoreUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.User;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectory;
import eu.jsentinel.jcustos.demo.skill.standalone.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.standalone.security.services.MyAuthenticationService;
import eu.jsentinel.jcustos.demo.skill.standalone.security.services.MyAuthorizationService;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.SecretPrompt;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneSecurity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.Reader;
import java.io.StringReader;
import java.lang.reflect.InvocationTargetException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.lang.reflect.Proxy;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.SERVICE_UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests of the hardening-layer reference CLI for SL086 (STRICT start, the runtime is
 * evaluated), SL092 (a registered {@code LogoutService} audits every end of the session) and
 * SL108 (secrets without echo, into {@code char[]}). Every test starts like a new process: empty
 * resolver, real Eclipse-Store storage in a temporary directory, the real {@link Main}. The only
 * stand-in is a JDK dynamic proxy around the real user directory that keeps the credentials it is
 * handed, so the test can see whether the CLI overwrote the password afterwards.
 * Echo-free typing on a real terminal is not covered by an automated test.
 */
class ReferenceCliFindingsTest {

  private static final String ADMIN = "findings-admin";
  private static final String ADMIN_PASSWORD = "Findings-admin-pass-2026";
  private static final String SECOND_ADMIN = "second-admin";
  private static final String STRONG_PASSWORD = "Glacier-Lantern-Orbit-42";
  private static final String DEV_PROPERTY = "jcustos.dev";

  @TempDir
  Path storageDir;

  private JCustosStoragePair storage;
  private JCustosRuntime runtime;
  private final AtomicReference<String> token = new AtomicReference<>();
  private final List<Credentials> handedToDirectory = new ArrayList<>();

  @BeforeEach
  void setUp() throws IOException {
    // No HaveIBeenPwned calls from tests; the local blocklist stays active.
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    start();
    String setup = run(token.get() + "\n" + ADMIN + "\n" + ADMIN_PASSWORD + "\n");
    assertTrue(setup.contains("Created admin " + ADMIN), setup);
  }

  @AfterEach
  void tearDown() {
    PasswordPreflight.useOnlineChecker(null);
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    if (storage != null) {
      storage.close();
    }
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  // ── SL086 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL086: the reference starts in STRICT, without an ERROR finding")
  void strictStartWithoutErrorFindings() {
    assertEquals(JCustosBootstrapMode.STRICT, Main.MODE);
    assertEquals(JCustosBootstrapMode.STRICT, runtime.mode());
    List<JCustosBootstrapWarning> errors = runtime.warnings().stream()
        .filter(warning -> warning.severity() == Severity.ERROR)
        .toList();
    assertTrue(errors.isEmpty(), runtime.log());
    assertFalse(runtime.warnings().stream()
        .anyMatch(warning -> "logout/missing-service".equals(warning.code())), runtime.log());
  }

  @Test
  @DisplayName("SL086: a runtime with an ERROR finding is refused, also outside STRICT")
  void runtimeWithAnErrorIsRefused() {
    JCustosServiceResolver.resetAll();
    // a real PRODUCTION start without a logout service: install() returns, in the state FAILED
    JCustosRuntime production = StandaloneSecurity.bootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .denyByDefault(true)
        .authentication(new MyAuthenticationService())
        .authorization(new MyAuthorizationService())
        .install();
    assertTrue(production.healthCheck().hasErrors(), production.log());

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> Main.requireNoErrors(production));
    assertTrue(refused.getMessage().startsWith(Main.STARTUP_REFUSED), refused.getMessage());
    assertTrue(refused.getMessage().contains("logout/missing-service"), refused.getMessage());
  }

  @Test
  @DisplayName("SL086: the reference's chain with a no-op login throttle added later refuses the start")
  void noopThrottleRefusesTheStart() {
    JCustosServiceResolver.resetAll();
    // the chain of Main.installSecurity() - BootstrapBuilder.apply with the persistence
    // extension's store-backed throttle - and a NoopLoginAttemptPolicy an integrator adds later
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> BootstrapBuilder.apply(StandaloneSecurity.bootstrap()
                .mode(Main.MODE)
                .denyByDefault(true)
                .authentication(new MyAuthenticationService())
                .authorization(new MyAuthorizationService())
                .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), User.class)))
            .bruteForce(NoopLoginAttemptPolicy.INSTANCE)
            .install());
    assertTrue(refused.warnings().stream().anyMatch(warning ->
            warning.severity() == Severity.ERROR && "bruteforce/noop-policy".equals(warning.code())),
        refused.getMessage());
  }

  @Test
  @DisplayName("SL086: a no-op throttle registered before Main.installSecurity() does not survive the start")
  void resolverNoopThrottleIsReplacedByTheReference() {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setLoginAttemptPolicy(NoopLoginAttemptPolicy.INSTANCE);
    assertTrue(JCustosServiceResolver.isLoginThrottlingDisabled());

    JCustosRuntime restarted = Main.installSecurity();

    // the reference sets its own store-backed throttle explicitly; it wins over the registration
    assertInstanceOf(StoreBackedLoginAttemptPolicy.class,
        JCustosServiceResolver.findLoginAttemptPolicy().orElseThrow());
    assertFalse(JCustosServiceResolver.isLoginThrottlingDisabled());
    assertTrue(restarted.warnings().stream()
        .noneMatch(warning -> warning.severity() == Severity.ERROR), restarted.log());
  }

  // ── SL092 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL092: the bootstrap registers a SubjectClearingLogoutService")
  void logoutServiceIsRegistered() {
    assertInstanceOf(SubjectClearingLogoutService.class,
        JCustosServiceResolver.findLogoutService().orElseThrow());
  }

  @Test
  @DisplayName("SL092: quit - one LoginSucceeded, then one LogoutPerformed")
  void quitIsAuditedOnce() throws IOException {
    assertSessionAudited(ADMIN + "\n" + ADMIN_PASSWORD + "\nwhoami\nquit\n");
  }

  @Test
  @DisplayName("SL092: the end of the input - one LoginSucceeded, then one LogoutPerformed")
  void endOfInputIsAuditedOnce() throws IOException {
    assertSessionAudited(ADMIN + "\n" + ADMIN_PASSWORD + "\nwhoami\n");
  }

  @Test
  @DisplayName("SL092: a failing input ends the session as well")
  void abortedLoopLogsOut() {
    int logoutsBefore = events(LogoutPerformed.class).size();
    Reader failing = new FailingAfterReader(ADMIN + "\n" + ADMIN_PASSWORD + "\n");
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      BufferedReader reader = new BufferedReader(failing);
      assertThrows(IOException.class,
          () -> new Main(reader, out, SecretPrompt.visibleInput(reader, out)).run());
    }
    assertTrue(bytes.toString(StandardCharsets.UTF_8).contains("Welcome, " + ADMIN));
    assertEquals(logoutsBefore + 1, events(LogoutPerformed.class).size());
    assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isEmpty(),
        "no subject stays bound");
  }

  // ── SL108 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL108: Credentials carries the password as char[], not as String")
  void credentialsCarryNoStringPassword() {
    for (RecordComponent component : Credentials.class.getRecordComponents()) {
      if (component.getName().equals("password")) {
        assertEquals(char[].class, component.getType());
      }
    }
    String description = new Credentials(ADMIN, ADMIN_PASSWORD.toCharArray()).toString();
    assertFalse(description.contains(ADMIN_PASSWORD), description);
  }

  @Test
  @DisplayName("SL108: the password array handed to the login is overwritten after it")
  void passwordArrayIsOverwrittenAfterTheLogin() throws IOException {
    handedToDirectory.clear();
    String out = run(ADMIN + "\n" + ADMIN_PASSWORD + "\nquit\n");

    assertTrue(out.contains("Welcome, " + ADMIN), out);
    assertFalse(handedToDirectory.isEmpty(), "the directory saw the login");
    for (Credentials credentials : handedToDirectory) {
      char[] password = credentials.password();
      assertEquals(ADMIN_PASSWORD.length(), password.length);
      char[] zeros = new char[password.length];
      assertTrue(Arrays.equals(zeros, password), "the CLI overwrote the password array");
    }
  }

  @Test
  @DisplayName("SL108: without a terminal no secret is read - neither visibly nor at all")
  void noTerminalReadsNoSecret() throws IOException {
    BufferedReader reader = new BufferedReader(
        new StringReader(ADMIN + "\n" + ADMIN_PASSWORD + "\n"));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
      // a test fork has no terminal, so this is the path of a piped start without the switch
      new Main(reader, out, SecretPrompt.terminal(reader, out)).run();
    }
    String out = bytes.toString(StandardCharsets.UTF_8);
    assertTrue(out.contains(SecretPrompt.NO_TERMINAL), out);
    assertFalse(out.contains("Welcome"), out);
    assertEquals(ADMIN_PASSWORD, reader.readLine(), "the password line was not read");
  }

  @Test
  @DisplayName("SL108: the token and the password of the set-up are overwritten, the administrator can log in")
  void setupSecretsAreOverwritten(@TempDir Path freshStorage) throws IOException {
    restartUninitialised(freshStorage, NoOpCompromisedPasswordChecker.INSTANCE);
    String second = "second-admin";
    String secondPassword = "Second-admin-pass-2026";

    // a refused set-up overwrites both arrays as well
    char[] tokenChars = token.get().toCharArray();
    char[] tooShort = "short".toCharArray();
    assertInstanceOf(InitialAdminCreationResult.PasswordPolicyViolation.class,
        Main.createInitialAdmin(tokenChars, second, tooShort));
    assertArrayEquals(new char[tokenChars.length], tokenChars, "the token array was overwritten");
    assertArrayEquals(new char["short".length()], tooShort, "the password array was overwritten");

    tokenChars = token.get().toCharArray();
    char[] password = secondPassword.toCharArray();
    assertInstanceOf(InitialAdminCreationResult.Created.class,
        Main.createInitialAdmin(tokenChars, second, password));
    assertArrayEquals(new char[tokenChars.length], tokenChars, "the token array was overwritten");
    assertArrayEquals(new char[secondPassword.length()], password,
        "the password array was overwritten");

    String out = run(second + "\n" + secondPassword + "\nquit\n");
    assertTrue(out.contains("Welcome, " + second), "the hash came from the password: " + out);
  }

  // ── SL095 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL095: during a breach-check outage the real set-up refuses the first administrator, and can be repeated")
  void firstAdministratorIsRefusedDuringABreachCheckOutage(@TempDir Path freshStorage)
      throws IOException {
    AtomicInteger queries = new AtomicInteger();
    HttpServer hibp = unavailableHibp(queries);
    try {
      restartUninitialised(freshStorage, hibpCheckerAgainst(hibp));
      String setupInput = token.get() + "\n" + SECOND_ADMIN + "\n" + STRONG_PASSWORD + "\n";

      // HardeningBootstrapExtension -> PasswordPreflight.firstAdministratorPolicy: BLOCK
      String refused = run(setupInput);

      assertTrue(refused.contains("Password policy: " + PasswordPreflight.RETRY_LATER_REASON),
          refused);
      assertTrue(refused.contains("Setup failed."), refused);
      assertTrue(queries.get() >= 1, "the range API was asked");
      assertFalse(UserDirectoryProvider.directory().hasAnyAdministrator(),
          "no administrator in the real store");
      assertEquals(0, UserDirectoryProvider.directory().all().count());
      assertTrue(BootstrapWiring.instance().stateService().bootstrapRequired(),
          "the set-up stays open");

      // the check answers again: the same token and password now create the administrator
      PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
      String created = run(setupInput);
      assertTrue(created.contains("Created admin " + SECOND_ADMIN), created);
      assertTrue(UserDirectoryProvider.directory().hasAnyAdministrator());
    } finally {
      hibp.stop(0);
    }
  }

  // ── helpers ────────────────────────────────────────────────────

  /**
   * A new process on an empty storage: the set-up is required again, a new token is issued. The
   * preflight asks {@code online} in place of the HaveIBeenPwned API.
   */
  private void restartUninitialised(Path freshStorage, CompromisedPasswordChecker online) {
    tearDown();
    PasswordPreflight.useOnlineChecker(online);
    storageDir = freshStorage;
    start();
    assertTrue(BootstrapWiring.instance().stateService().bootstrapRequired());
  }

  /** A range API on loopback that answers every query with 503 and counts the queries. */
  private HttpServer unavailableHibp(AtomicInteger queries) throws IOException {
    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/range/", exchange -> {
      queries.incrementAndGet();
      exchange.sendResponseHeaders(SERVICE_UNAVAILABLE.code(), -1);
      exchange.close();
    });
    server.start();
    return server;
  }

  /**
   * The real HIBP checker against {@code server}. Loopback http is accepted only with
   * {@code -Djcustos.dev=true}, which the checker reads at construction.
   */
  private static CompromisedPasswordChecker hibpCheckerAgainst(HttpServer server) {
    URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
    String previous = System.getProperty(DEV_PROPERTY);
    System.setProperty(DEV_PROPERTY, "true");
    try {
      return HaveIBeenPwnedCompromisedPasswordChecker.usingJdkHttpClient(endpoint,
          Duration.ofSeconds(5));
    } finally {
      if (previous == null) {
        System.clearProperty(DEV_PROPERTY);
      } else {
        System.setProperty(DEV_PROPERTY, previous);
      }
    }
  }

  private void assertSessionAudited(String input) throws IOException {
    int loginsBefore = events(LoginSucceeded.class).size();
    int logoutsBefore = events(LogoutPerformed.class).size();

    String out = run(input);

    assertTrue(out.contains("Welcome, " + ADMIN), out);
    List<LoginSucceeded> logins = events(LoginSucceeded.class);
    List<LogoutPerformed> logouts = events(LogoutPerformed.class);
    assertEquals(loginsBefore + 1, logins.size(), "exactly one login");
    assertEquals(logoutsBefore + 1, logouts.size(), "exactly one logout, not two");
    LoginSucceeded login = logins.getLast();
    LogoutPerformed logout = logouts.getLast();
    assertEquals(ADMIN, login.username());
    assertFalse(logout.timestamp().isBefore(login.timestamp()), "the logout follows the login");
    assertTrue(SubjectStores.subjectStore().currentSubject(User.class).isEmpty());
  }

  private static <E extends AuditEvent> List<E> events(Class<E> type) {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.ofType(type)).stream()
        .map(type::cast)
        .toList();
  }

  /** What a new process does: empty resolver, storage reopened, stack installed again. */
  private void start() {
    JCustosServiceResolver.resetAll();
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    UserDirectory real = new PersistentUserDirectory(
        new EclipseStoreUserDirectoryPersistence(storage.app()));
    UserDirectoryProvider.setDirectory(keepingCredentials(real));
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (bootstrapToken, configuration) -> token.set(bootstrapToken.value())));
    runtime = Main.installSecurity();
  }

  /**
   * The real directory behind a JDK dynamic proxy that keeps every {@link Credentials} handed to
   * a lookup - the array itself, not a copy.
   */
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
