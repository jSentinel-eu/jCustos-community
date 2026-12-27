package eu.jsentinel.jcustos.demo.skill.rest;

import com.sun.net.httpserver.HttpExchange;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenOutput;
import eu.jsentinel.jcustos.bootstrap.FileBootstrapTokenStore;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordResult;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.MyRestSubjectResolver;
import eu.jsentinel.jcustos.demo.skill.rest.security.SessionStoreProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenLogoutService;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapBuilder;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.MyAuthenticationService;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.MyAuthorizationService;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.rest.bootstrap.RestSecurity;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.logout.LogoutListener;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.LogoutService;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import eu.jsentinel.jcustos.session.SessionId;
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
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNPROCESSABLE_CONTENT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL091, SL099, SL100 and SL105 on the hardening reference, end to end over the real JDK
 * {@code HttpServer} on loopback with a real Eclipse-Store storage in a temporary directory.
 *
 * <ul>
 *   <li>SL099 (CWE-1188, CWE-307): the server installs in {@code STRICT} without
 *       {@code logout/missing-service} and {@code bruteforce/in-memory-with-shared-sessions};
 *       the same chain without a logout service is refused; a lockout survives a restart over
 *       the same storage; the logout runs through the registered {@code LogoutService}.</li>
 *   <li>SL091 (CWE-521): the user API holds every account to the length rule of the first
 *       administrator, also while the breach check is unavailable.</li>
 *   <li>SL100 (CWE-532): the start prints the path of the token file, never the token, and the
 *       banner points to the file.</li>
 *   <li>SL105 (CWE-613): a restricted method of a {@code @PublicRoute} class is checked for
 *       drift.</li>
 * </ul>
 *
 * <p>No mocks: real stores, real start-up, real audit service.
 */
@DisplayName("SL091, SL099, SL100, SL105 - the hardening reference starts in STRICT and holds its rules")
class HardenedReferenceStartupTest {

  private static final String ADMIN = "sl-admin";
  private static final String ADMIN_PASSWORD = "Sl-admin-pass-2026";
  private static final String TWELVE = "Kq7-mzt-Rwp4";
  private static final String ELEVEN = "Kq7-mzt-Rwp";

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
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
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
    PasswordPreflight.useOnlineChecker(null);
    AuthHandler.useLoginRateLimit(null);
    storage.close();
  }

  // ── SL099 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL099: STRICT installs with a logout service and a store-backed login throttle")
  void strictInstallsWithoutTheTwoFindings() throws Exception {
    assertEquals(JCustosBootstrapMode.STRICT, RestServer.MODE);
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
  @DisplayName("SL099: the same chain without .logout(...) is refused in STRICT with logout/missing-service")
  void strictWithoutLogoutServiceIsRefused() {
    // no service left over from an earlier start in this JVM
    JCustosServiceResolver.setLogoutService(null);
    List<Router.Route> routes = RestServer.routes();
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> BootstrapBuilder.apply(RestSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .denyByDefault(true)
            .authentication(new MyAuthenticationService())
            .authorization(new MyAuthorizationService())
            .subjectResolver(new MyRestSubjectResolver())
            .clientAddress(ClientAddressResolver.remoteAddress())
            .discoverHandlers(Router.handlerDiscovery(routes))).install());
    assertTrue(refused.getMessage().contains("logout/missing-service"), refused.getMessage());
  }

  @Test
  @DisplayName("SL099: a weaker mode only by name; an unknown name refuses the start")
  void bootstrapModeComesFromTheProperty() {
    assertEquals(JCustosBootstrapMode.STRICT, RestServer.bootstrapMode(new Properties()));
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

    // restart: server, storage and bootstrap are built anew over the same directory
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

    DemoHttp.Response afterRestart = http.post("/api/auth/login",
        "{\"username\":\"kim-locked\",\"password\":\"" + TWELVE + "\"}", null);
    assertEquals(TOO_MANY_REQUESTS.code(), afterRestart.status(),
        "the restart must not forget the lockout: " + afterRestart.body());
    assertNotNull(afterRestart.header("Retry-After"));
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

  // ── SL091 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL091: the user API refuses a password below the first administrator's length")
  void userApiHoldsTheLengthRule() throws Exception {
    startWithAdministrator();
    String admin = http.login(ADMIN, ADMIN_PASSWORD);

    for (String weak : List.of("", ELEVEN)) {
      DemoHttp.Response refused = http.post("/api/users", "{\"username\":\"weak-" + weak.length()
          + "\",\"password\":\"" + weak + "\",\"role\":\"USER\"}", admin);
      assertEquals(UNPROCESSABLE_CONTENT.code(), refused.status(), refused.body());
      String refusedName = "weak-" + weak.length();
      assertTrue(directory.all().noneMatch(u -> u.name().equals(refusedName)));
    }
    long kim = http.createUser(admin, "kim-twelve", TWELVE, "USER");
    http.login("kim-twelve", TWELVE);

    for (String weak : List.of("", ELEVEN)) {
      DemoHttp.Response refused = http.send("PUT", "/api/users/" + kim + "/password",
          admin, "{\"password\":\"" + weak + "\"}");
      assertEquals(UNPROCESSABLE_CONTENT.code(), refused.status(), refused.body());
    }
    http.login("kim-twelve", TWELVE);
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH, BootstrapWiring.MIN_ADMIN_PASSWORD_LENGTH);
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH,
        BootstrapBuilder.accountPasswordPolicy().minLength().orElseThrow());
    assertEquals(BootstrapBuilder.MIN_PASSWORD_LENGTH,
        BootstrapBuilder.firstAdministratorPasswordPolicy().minLength().orElseThrow());
  }

  @Test
  @DisplayName("SL091: while the breach check is unavailable a short password is still refused")
  void lengthRuleHoldsDuringABreachCheckOutage() throws Exception {
    startWithAdministrator();
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    PasswordPreflight.useOnlineChecker(password -> new CompromisedPasswordResult.CheckFailed(
        CompromisedPasswordResult.FailureReason.NETWORK));

    DemoHttp.Response shortOne = http.post("/api/users",
        "{\"username\":\"lea-outage\",\"password\":\"" + ELEVEN + "\",\"role\":\"USER\"}", admin);
    assertEquals(UNPROCESSABLE_CONTENT.code(), shortOne.status(), shortOne.body());
    // WARN (SL095-D1): an account of the full length is created during the outage
    DemoHttp.Response fullLength = http.post("/api/users",
        "{\"username\":\"lea-outage\",\"password\":\"" + TWELVE + "\",\"role\":\"USER\"}", admin);
    assertEquals(CREATED.code(), fullLength.status(), fullLength.body());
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

  // ── SL105 ──────────────────────────────────────────────────────

  @Test
  @DisplayName("SL105: a restricted method of a @PublicRoute class is checked for drift")
  void restrictedMethodOfAPublicClassIsCheckedForDrift() throws Exception {
    startWithAdministrator();
    List<Router.Route> probe = new Router.Builder()
        .add("GET", "/api/probe/restricted", PublicClassProbe.class, "restricted")
        .add("GET", "/api/probe/open", PublicClassProbe.class, "open")
        .build();
    assertEquals(Router.Access.RESTRICTED, probe.get(0).access());
    assertEquals(Router.Access.PUBLIC, probe.get(1).access());
    com.sun.net.httpserver.HttpServer probeServer = com.sun.net.httpserver.HttpServer.create(
        new java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0), 0);
    probeServer.createContext("/api", new Router(new MyRestSubjectResolver(), probe));
    probeServer.start();
    try {
      DemoHttp probeHttp = new DemoHttp(probeServer.getAddress().getPort());
      assertEquals(UNAUTHORIZED.code(), probeHttp.get("/api/probe/restricted", null).status(),
          "the restriction applies without a token");
      assertEquals(OK.code(), probeHttp.get("/api/probe/open", null).status());
      String admin = http.login(ADMIN, ADMIN_PASSWORD);
      long kim = http.createUser(admin, "kim-drift-public", TWELVE, "USER");
      String kimToken = http.login("kim-drift-public", TWELVE);
      // SB39: a request to the restricted method records the session's activity
      Instant loggedIn = TokenStore.INSTANCE.resolve(kimToken).orElseThrow().lastActivityAt();
      TokenStore.INSTANCE.useClock(Clock.fixed(loggedIn.plusSeconds(60), ZoneOffset.UTC));
      assertEquals(OK.code(), probeHttp.get("/api/probe/restricted", kimToken).status());
      assertEquals(loggedIn.plusSeconds(60),
          TokenStore.INSTANCE.resolve(kimToken).orElseThrow().lastActivityAt());
      TokenStore.INSTANCE.useClock(Clock.systemUTC());

      // the role change bumps kim's security version: the open token is stale
      assertEquals(OK.code(),
          http.send("POST", "/api/users/" + kim + "/roles/ADMIN", admin, null).status());

      DemoHttp.Response stale = probeHttp.get("/api/probe/restricted", kimToken);
      assertEquals(UNAUTHORIZED.code(), stale.status(), stale.body());
      assertEquals("SessionStale", stale.header("WWW-Authenticate"));
      assertTrue(auditEvents().stream().anyMatch(SessionStale.class::isInstance),
          "the stale session must be audited");
      assertEquals(OK.code(), probeHttp.get("/api/probe/open", null).status(),
          "the method without a restriction stays public");
      assertEquals(UNAUTHORIZED.code(), http.get("/api/whoami", kimToken).status(),
          "a restricted route outside the class refuses the stale token as before");
    } finally {
      probeServer.stop(0);
    }
  }

  /** SL105 fixture: {@code @PublicRoute} on the class, a restriction on one method. */
  @PublicRoute
  public static final class PublicClassProbe {

    private PublicClassProbe() {
    }

    @RequiresPermission("api:view")
    public static void restricted(HttpExchange exchange, JCustosSubject subject)
        throws IOException {
      Router.respondJson(exchange, OK.code(), "{\"restricted\":true}");
    }

    public static void open(HttpExchange exchange, JCustosSubject subject) throws IOException {
      Router.respondJson(exchange, OK.code(), "{\"open\":true}");
    }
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

  private static BootstrapConfiguration transientConfiguration() {
    return new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
        BootstrapConfiguration.DEFAULT_VALIDITY);
  }

  private static List<AuditEvent> auditEvents() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.all());
  }
}
