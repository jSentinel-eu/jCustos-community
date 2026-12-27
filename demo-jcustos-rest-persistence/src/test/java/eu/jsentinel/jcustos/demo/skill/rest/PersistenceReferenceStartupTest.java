package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenLogoutService;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL099 and SL100 on the persistence reference, end to end over the real JDK
 * {@code HttpServer} on loopback with a real Eclipse-Store storage in a temporary directory.
 *
 * <ul>
 *   <li>SL099 (CWE-1188, CWE-307): the server installs in {@code PRODUCTION} without
 *       {@code logout/missing-service} and {@code bruteforce/in-memory-with-shared-sessions};
 *       a lockout survives a restart over the same storage; the logout runs through the
 *       registered {@code LogoutService}.</li>
 *   <li>SL100 (CWE-532): the start prints the path of the token file, never the token, and the
 *       banner points to the file.</li>
 * </ul>
 *
 * <p>No mocks: real stores, real start-up, real audit service.
 */
@DisplayName("SL099, SL100 - the persistence reference starts in PRODUCTION, keeps lockouts and names the token file")
class PersistenceReferenceStartupTest {

  private static final String ADMIN = "sl-admin";
  private static final String ADMIN_PASSWORD = "Sl-admin-pass-2026";
  private static final String TWELVE = "Kq7-mzt-Rwp4";

  @TempDir
  Path storageDir;

  private JCustosStoragePair storage;
  private PersistentUserDirectory directory;
  private RestServer server;
  private DemoHttp http;

  @BeforeEach
  void prepare() throws IOException {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    UserDirectoryProvider.setDirectory(directory);
  }

  @AfterEach
  void restore() {
    if (server != null) {
      server.stop();
    }
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    AuthHandler.useLoginRateLimit(null);
    storage.close();
  }

  // ── SL099 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL099: PRODUCTION installs with a logout service and a store-backed login throttle")
  void productionInstallsWithoutTheTwoFindings() throws Exception {
    assertEquals(JCustosBootstrapMode.PRODUCTION, RestServer.MODE);
    startWithAdministrator();

    List<String> codes = server.runtime().warnings().stream()
        .map(JCustosBootstrapWarning::code)
        .toList();
    assertFalse(codes.contains("logout/missing-service"), codes.toString());
    assertFalse(codes.contains("bruteforce/in-memory-with-shared-sessions"), codes.toString());
    assertFalse(codes.contains("sessions/no-timeout-policy"), codes.toString());
    assertFalse(codes.contains("deny-by-default/discovery-disabled"), codes.toString());
    assertInstanceOf(TokenLogoutService.class,
        JCustosServiceResolver.findLogoutService().orElseThrow());
    assertInstanceOf(StoreBackedLoginAttemptPolicy.class,
        JCustosServiceResolver.loginAttemptPolicy());
  }

  @Test
  @DisplayName("SL099: a weaker mode only by name; an unknown name refuses the start")
  void bootstrapModeComesFromTheProperty() {
    assertEquals(JCustosBootstrapMode.PRODUCTION, RestServer.bootstrapMode(new Properties()));
    Properties development = new Properties();
    development.setProperty(RestServer.BOOTSTRAP_MODE_PROPERTY, "development");
    assertEquals(JCustosBootstrapMode.DEVELOPMENT, RestServer.bootstrapMode(development));
    Properties typo = new Properties();
    typo.setProperty(RestServer.BOOTSTRAP_MODE_PROPERTY, "strickt");
    assertThrows(IllegalArgumentException.class, () -> RestServer.bootstrapMode(typo));
  }

  @Test
  @DisplayName("SL099: a lockout survives a restart over the same storage - 429 with Retry-After")
  void lockoutSurvivesARestart() throws Exception {
    startWithAdministrator();
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    http.createUser(admin, "kim-locked", TWELVE, "USER");
    DemoHttp.Response last = null;
    for (int i = 0; i < 6; i++) {
      last = http.post("/api/auth/login",
          "{\"username\":\"kim-locked\",\"password\":\"wrong-guess-" + i + "\"}", null);
    }
    assertEquals(TOO_MANY_REQUESTS.code(), last.status(), last.body());

    restart();

    DemoHttp.Response afterRestart = http.post("/api/auth/login",
        "{\"username\":\"kim-locked\",\"password\":\"" + TWELVE + "\"}", null);
    assertEquals(TOO_MANY_REQUESTS.code(), afterRestart.status(),
        "the restart must not forget the lockout: " + afterRestart.body());
    assertNotNull(afterRestart.header("Retry-After"));
  }

  @Test
  @DisplayName("SL110: the session records of an earlier run are no longer ACTIVE after a restart")
  void recordsOfAnEarlierRunEndAtStartUp() throws Exception {
    startWithAdministrator();
    String reference = SessionRef.of(http.login(ADMIN, ADMIN_PASSWORD));
    assertEquals(SessionStatus.ACTIVE, SessionStoreProvider.sessionStore()
        .findById(SessionId.of(reference)).orElseThrow().status());

    restart();

    assertEquals(SessionStatus.EXPIRED, SessionStoreProvider.sessionStore()
        .findById(SessionId.of(reference)).orElseThrow().status(),
        "the token ended with the earlier run, so must its record");
    assertTrue(SessionStoreProvider.sessionStore().findAll().stream()
        .noneMatch(record -> record.status() == SessionStatus.ACTIVE));
  }

  @Test
  @DisplayName("SL099: POST /api/auth/logout runs through the registered LogoutService")
  void logoutRunsThroughTheRegisteredService() throws Exception {
    startWithAdministrator();
    List<String> told = new CopyOnWriteArrayList<>();
    LogoutService service = JCustosServiceResolver.findLogoutService().orElseThrow();
    LogoutListener listener = (subjectId, sessionId, scope) -> told.add(sessionId + "/" + scope);
    service.addListener(listener);
    try {
      String token = http.login(ADMIN, ADMIN_PASSWORD);
      String reference = SessionRef.of(token);
      assertTrue(SessionStoreProvider.sessionStore().findById(SessionId.of(reference)).isPresent());

      assertEquals(OK.code(), http.post("/api/auth/logout", null, token).status());

      assertEquals(UNAUTHORIZED.code(), http.get("/api/whoami", token).status());
      assertTrue(SessionStoreProvider.sessionStore().findById(SessionId.of(reference)).isEmpty(),
          "the session record must be deleted");
      assertEquals(List.of(reference + "/" + LogoutScope.CurrentSession), told);
      assertTrue(auditEvents().stream().anyMatch(e -> e instanceof LogoutPerformed p
          && reference.equals(p.sessionId())), "LogoutPerformed must be audited");
    } finally {
      service.removeListener(listener);
    }
  }

  // ── SL100 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL100: the start prints the token file's path, never the token, and the banner names the file")
  void bannerNamesTheFileNotTheToken() throws Exception {
    Path tokenFile = Files.createDirectories(storageDir.resolve("tokens")).resolve("bootstrap.token");
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    PrintStream original = System.out;
    try (PrintStream out = new PrintStream(captured, true, StandardCharsets.UTF_8)) {
      System.setOut(out);
      BootstrapWiring.setInstance(BootstrapWiring.create(
          BootstrapConfiguration.persistent(tokenFile), new FileBootstrapTokenStore(tokenFile),
          new FileBootstrapTokenOutput()));
      server = RestServer.launch(0, out);
    } finally {
      System.setOut(original);
    }
    http = new DemoHttp(server.port());
    String output = captured.toString(StandardCharsets.UTF_8);
    String token = Files.readAllLines(tokenFile).stream()
        .filter(line -> line.startsWith("token="))
        .map(line -> line.substring("token=".length()))
        .findFirst().orElseThrow();

    assertTrue(output.contains(tokenFile.toAbsolutePath().toString()), output);
    assertFalse(output.contains(token), "the token must not reach stdout");
    assertTrue(output.contains(RestServer.FIRST_START_HINT), output);
    assertTrue(RestServer.FIRST_START_HINT.contains("file"));
    assertFalse(output.contains("Look on stdout for the bootstrap token"), output);

    DemoHttp.Response setup = http.post("/api/setup", "{\"token\":\"" + token
        + "\",\"username\":\"" + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\"}", null);
    assertEquals(CREATED.code(), setup.status(), setup.body());
  }

  // ── fixtures ───────────────────────────────────────────────────

  /** Starts the server and creates the first administrator through {@code POST /api/setup}. */
  private void startWithAdministrator() throws Exception {
    AtomicReference<String> bootstrapToken = new AtomicReference<>();
    BootstrapWiring.setInstance(BootstrapWiring.create(transientConfiguration(),
        new InMemoryBootstrapTokenStore(),
        (token, configuration) -> bootstrapToken.set(token.value())));
    server = RestServer.start(0);
    http = new DemoHttp(server.port());
    DemoHttp.Response setup = http.post("/api/setup", "{\"token\":\"" + bootstrapToken.get()
        + "\",\"username\":\"" + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\"}", null);
    assertEquals(CREATED.code(), setup.status(), setup.body());
  }

  /** Stops the server and starts it again over the same storage directory, as a new JVM would. */
  private void restart() throws IOException {
    server.stop();
    server = null;
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    // a new JVM starts without the counters of an in-memory throttle
    JCustosServiceResolver.setLoginAttemptPolicy(null);
    JCustosStorageProvider.setPair(null);
    storage.close();
    storage = JCustosStorageFactory.openAt(storageDir);
    JCustosStorageProvider.setPair(storage);
    BootstrapWiring.setInstance(BootstrapWiring.create(transientConfiguration(),
        new InMemoryBootstrapTokenStore(), (token, configuration) -> { }));
    server = RestServer.start(0);
    http = new DemoHttp(server.port());
  }

  private static BootstrapConfiguration transientConfiguration() {
    return new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
        BootstrapConfiguration.DEFAULT_VALIDITY);
  }

  private static List<AuditEvent> auditEvents() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.all());
  }
}
