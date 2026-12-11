package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * NB05 (CWE-674, CWE-400, CWE-770): a long JSON string no longer drops the
 * connection of the hardening demo. Until 00.84.30 {@code Json.parseFlat}
 * read strings with a regular expression with a recursive alternation; a
 * value of some 4 000 characters threw {@code StackOverflowError} in the
 * request thread, and the connection closed without an answer.
 * <ul>
 *   <li>{@code POST /api/setup} with a 10 000-character user name, name or
 *       e-mail address is a {@code 400}; the bootstrap token stays valid.</li>
 *   <li>A 10 000-character user name is a {@code 400} at login and at user
 *       creation; a 10 000-character password is an ordinary failed login
 *       ({@code 401}).</li>
 * </ul>
 * Real {@link RestServer} on the loopback interface, port 0, the real
 * first-administrator bootstrap, the real {@link PersistentUserDirectory}
 * with an Eclipse-Store storage in a temporary directory and the JDK
 * {@code HttpClient}. No mocks. HaveIBeenPwned is not called; the local
 * blocklist stays active.
 */
@DisplayName("NB05 — a long JSON value is a 400, not a dropped connection (hardening demo)")
class LongFieldValueTest {

  private static final Duration BUDGET = Duration.ofSeconds(5);
  private static final String ADMIN = "root-admin";
  private static final String ADMIN_PASSWORD = "Root-admin-pass-2026";
  private static final String PASSWORD = "Long-field-pass-2026";
  private static final String LONG = "a".repeat(10_000);

  @TempDir
  static Path serverStorage;

  private static RestServer server;
  private static DemoHttp http;
  private static JCustosStoragePair storage;
  private static final List<DemoHttp.Response> REFUSED_SETUPS = new ArrayList<>();

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    storage = JCustosStorageFactory.openAt(serverStorage);
    JCustosStorageProvider.setPair(storage);
    UserDirectoryProvider.setDirectory(
        new PersistentUserDirectory(new InMemoryUserDirectoryPersistence()));
    AtomicReference<String> bootstrapToken = new AtomicReference<>();
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (token, configuration) -> bootstrapToken.set(token.value())));
    server = RestServer.start(0, BUDGET);
    http = new DemoHttp(server.port());
    String token = bootstrapToken.get();
    REFUSED_SETUPS.add(http.post("/api/setup", "{\"token\":\"" + token + "\",\"username\":\""
        + LONG + "\",\"password\":\"" + ADMIN_PASSWORD + "\"}", null));
    REFUSED_SETUPS.add(http.post("/api/setup", "{\"token\":\"" + token + "\",\"username\":\""
        + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\",\"name\":\"" + LONG + "\"}", null));
    REFUSED_SETUPS.add(http.post("/api/setup", "{\"token\":\"" + token + "\",\"username\":\""
        + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\",\"email\":\"" + LONG + "\"}", null));
    DemoHttp.Response setup = http.post("/api/setup", "{\"token\":\"" + token
        + "\",\"username\":\"" + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\"}", null);
    assertEquals(CREATED.code(), setup.status(), "the token stays valid: " + setup.body());
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    PasswordPreflight.useOnlineChecker(null);
    AuthHandler.useLoginRateLimit(null);
    storage.close();
  }

  @Test
  @DisplayName("POST /api/setup with a 10 000-character user name, name or e-mail address is a 400")
  void longSetupFieldsAreBadRequest() {
    assertEquals(3, REFUSED_SETUPS.size());
    for (DemoHttp.Response refused : REFUSED_SETUPS) {
      assertEquals(BAD_REQUEST.code(), refused.status(), refused.body());
    }
  }

  @Test
  @DisplayName("parseFlat reads a 10 000-character value")
  void parseFlatReadsLongValues() {
    assertEquals(LONG, Json.parseFlat("{\"username\":\"" + LONG + "\"}").get("username"));
  }

  @Test
  @DisplayName("a 10 000-character user name at login is a 400, a 10 000-character password a 401")
  void longLoginFields() throws Exception {
    DemoHttp.Response longName = http.post("/api/auth/login",
        "{\"username\":\"" + LONG + "\",\"password\":\"" + PASSWORD + "\"}", null);
    assertEquals(BAD_REQUEST.code(), longName.status(), longName.body());
    DemoHttp.Response longPassword = http.post("/api/auth/login",
        "{\"username\":\"" + ADMIN + "\",\"password\":\"" + LONG + "\"}", null);
    assertEquals(UNAUTHORIZED.code(), longPassword.status(), longPassword.body());
  }

  @Test
  @DisplayName("a 10 000-character user name or name at user creation is a 400")
  void longFieldsAtCreationAreBadRequest() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    DemoHttp.Response longName = http.post("/api/users", "{\"username\":\"" + LONG
        + "\",\"password\":\"" + PASSWORD + "\",\"role\":\"USER\"}", admin);
    assertEquals(BAD_REQUEST.code(), longName.status(), longName.body());
    DemoHttp.Response longDisplayName = http.post("/api/users", "{\"username\":\"nb05-long-name\""
        + ",\"password\":\"" + PASSWORD + "\",\"name\":\"" + LONG + "\",\"role\":\"USER\"}", admin);
    assertEquals(BAD_REQUEST.code(), longDisplayName.status(), longDisplayName.body());
    DemoHttp.Response accepted = http.post("/api/users", "{\"username\":\"nb05-short\""
        + ",\"password\":\"" + PASSWORD + "\",\"role\":\"USER\"}", admin);
    assertEquals(CREATED.code(), accepted.status(), accepted.body());
  }

  @Test
  @DisplayName("RF11: a unicode escape takes ASCII hex digits only, as RFC 8259 demands")
  void unicodeEscapeTakesAsciiHexDigitsOnly() {
    // backslash-u and ARABIC-INDIC DIGIT ZERO, ZERO, SIX, ONE: Character.digit read it as "a"
    assertTrue(Json.parseFlat("{\"v\":\"\\u\u0660\u0660\u0666\u0661\"}").isEmpty(),
        "arabic-indic digits");
    assertTrue(Json.parseFlat(
            "{\"username\":\"ad\\u\u0660\u0660\u0666\u0661\",\"password\":\"x\"}").isEmpty(),
        "no 'ada' that a reader following the RFC never sees");
    // backslash-u and FULLWIDTH DIGIT ZERO, ZERO, FOUR, ONE: Character.digit read "Admin"
    assertTrue(Json.parseFlat("{\"v\":\"\\u\uFF10\uFF10\uFF14\uFF11dmin\"}").isEmpty(),
        "fullwidth digits");
    // FULLWIDTH LATIN SMALL LETTER A as the last digit: Character.digit read "J"
    assertTrue(Json.parseFlat("{\"v\":\"\\u\uFF10\uFF10\uFF14\uFF41\"}").isEmpty(),
        "fullwidth letter");
    assertEquals(Map.of("v", "\u00e9"), Json.parseFlat("{\"v\":\"\\u00e9\"}"));
    assertEquals(Map.of("v", "\u00e9A"), Json.parseFlat("{\"v\":\"\\u00E9\\u0041\"}"));
  }
}
