package eu.jsentinel.jcustos.demo.skill.rest;

import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * NB05 (CWE-674, CWE-400, CWE-770): a long JSON string no longer drops the
 * connection. Until 00.84.30 {@code Json.parseFlat} read strings with a
 * regular expression with a recursive alternation; a value of some 4 000
 * characters threw {@code StackOverflowError} in the request thread, and the
 * connection closed without an answer.
 * <ul>
 *   <li>{@code parseFlat} reads a 10 000- and a 60 000-character value.</li>
 *   <li>A 10 000-character user name is a {@code 400} at login and at user
 *       creation, like a name with a control character; a 10 000-character
 *       password is an ordinary failed login ({@code 401}).</li>
 *   <li>A user name of exactly {@link Json#MAX_FIELD_LENGTH} characters is
 *       still accepted.</li>
 * </ul>
 * Real {@link RestServer} on the loopback interface, port 0, the real
 * {@link InMemoryUserDirectory} and the JDK {@code HttpClient}. No mocks.
 */
@DisplayName("NB05 — a long JSON value is a 400, not a dropped connection")
class LongFieldValueTest {

  private static final Duration BUDGET = Duration.ofSeconds(5);
  private static final String PASSWORD = "Long-field-pass-2026";
  private static final String LONG = "a".repeat(10_000);

  private static RestServer server;
  private static DemoHttp http;

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    InMemoryUserDirectory directory = new InMemoryUserDirectory();
    UserDirectoryProvider.setDirectory(directory);
    server = RestServer.start(0, BUDGET);
    directory.seedInsecureDemoAccounts();
    http = new DemoHttp(server.port());
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    AuthHandler.useLoginRateLimit(null);
  }

  @Test
  @DisplayName("parseFlat reads values of 10 000 and 60 000 characters")
  void parseFlatReadsLongValues() {
    assertEquals(Map.of("username", LONG, "password", "x"),
        Json.parseFlat("{\"username\":\"" + LONG + "\",\"password\":\"x\"}"));
    String escaped = "\\\"".repeat(30_000);
    assertEquals("\"".repeat(30_000), Json.parseFlat("{\"v\":\"" + escaped + "\"}").get("v"));
  }

  @Test
  @DisplayName("parseFlat decodes escapes, skips non-string members and refuses malformed bodies")
  void parseFlatReadsOneFlatObject() {
    assertEquals(Map.of("a", "x\"y\\z\né/", "d", "e"), Json.parseFlat(
        " {\"a\" : \"x\\\"y\\\\z\\n\\u00e9\\/\", \"n\": -1.5e3, \"t\": true, \"z\": null,"
            + " \"o\": {\"username\": \"inner\", \"l\": [1, \"]\", {}]}, \"d\": \"e\"} "));
    assertTrue(Json.parseFlat("{}").isEmpty());
    assertTrue(Json.parseFlat("{\"a\":\"b\",\"a\":\"c\"}").isEmpty(), "duplicate key");
    assertTrue(Json.parseFlat("{\"a\":\"b\"} {}").isEmpty(), "content after the object");
    assertTrue(Json.parseFlat("{\"a\":\"b\"").isEmpty(), "unterminated object");
    assertTrue(Json.parseFlat("{\"a\":\"b\\x\"}").isEmpty(), "unknown escape");
    assertTrue(Json.parseFlat("{\"a\":\"b\u0001\"}").isEmpty(), "raw control character");
    assertTrue(Json.parseFlat("{\"a\":01}").isEmpty(), "not a JSON number");
    assertTrue(Json.parseFlat("{\"a\":[1,2}").isEmpty(), "mismatched bracket");
    assertTrue(Json.parseFlat("[\"a\",\"b\"]").isEmpty(), "not an object");
    assertTrue(Json.parseFlat(null).isEmpty());
    String deep = "[".repeat(30_000) + "]".repeat(30_000);
    assertEquals(Map.of("b", "c"), Json.parseFlat("{\"a\":" + deep + ",\"b\":\"c\"}"),
        "deep nesting is skipped without recursion");
  }

  @Test
  @DisplayName("encode escapes every control character, so parseFlat reads its own output back")
  void encodeRoundTripsControlCharacters() {
    String displayName = "A\u0001B\bC\fD\tE\nF\rG\u001f\"\\";
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("id", "7");
    answer.put("displayName", displayName);
    String encoded = Json.encode(answer);

    assertTrue(encoded.chars().noneMatch(c -> c < 0x20), "no raw control character: " + encoded);
    assertEquals("{\"id\":\"7\",\"displayName\":\"A\\u0001B\\u0008C\\u000cD\\tE\\nF\\rG\\u001f"
        + "\\\"\\\\\"}", encoded);
    assertEquals(Map.of("id", "7", "displayName", displayName), Json.parseFlat(encoded));
  }

  @Test
  @DisplayName("whoami of a user whose name holds a control character is readable JSON")
  void whoamiWithControlCharacterInTheNameIsReadable() throws Exception {
    String admin = http.login("admin", "admin");
    DemoHttp.Response created = http.post("/api/users", "{\"username\":\"nb05-control-name\""
        + ",\"password\":\"" + PASSWORD + "\",\"name\":\"A\\u0001B\",\"role\":\"USER\"}", admin);
    assertEquals(CREATED.code(), created.status(), created.body());

    String token = http.login("nb05-control-name", PASSWORD);
    DemoHttp.Response whoami = http.get("/api/whoami", token);
    Map<String, String> subject = Json.parseFlat(whoami.body());
    assertEquals("A\u0001B", subject.get("displayName"), whoami.body());
    assertNotNull(subject.get("id"), "the subject id is read, not lost to an empty map");
  }

  @Test
  @DisplayName("a 10 000-character user name at login is a 400")
  void longUserNameAtLoginIsBadRequest() throws Exception {
    DemoHttp.Response response = http.post("/api/auth/login",
        "{\"username\":\"" + LONG + "\",\"password\":\"" + PASSWORD + "\"}", null);
    assertEquals(BAD_REQUEST.code(), response.status(), response.body());
    assertTrue(response.body().contains("invalid username"), response.body());
  }

  @Test
  @DisplayName("a user name with a control character at login is a 400")
  void controlCharacterAtLoginIsBadRequest() throws Exception {
    DemoHttp.Response response = http.post("/api/auth/login",
        "{\"username\":\"admin\\u0007\",\"password\":\"admin\"}", null);
    assertEquals(BAD_REQUEST.code(), response.status(), response.body());
  }

  @Test
  @DisplayName("a 10 000-character password at login is an ordinary 401")
  void longPasswordAtLoginIsUnauthorized() throws Exception {
    DemoHttp.Response response = http.post("/api/auth/login",
        "{\"username\":\"user\",\"password\":\"" + LONG + "\"}", null);
    assertEquals(UNAUTHORIZED.code(), response.status(), response.body());
  }

  @Test
  @DisplayName("a 10 000-character user name or name at user creation is a 400; 256 characters are accepted")
  void longFieldsAtCreationAreBadRequest() throws Exception {
    String admin = http.login("admin", "admin");
    DemoHttp.Response longName = http.post("/api/users", "{\"username\":\"" + LONG
        + "\",\"password\":\"" + PASSWORD + "\",\"role\":\"USER\"}", admin);
    assertEquals(BAD_REQUEST.code(), longName.status(), longName.body());

    DemoHttp.Response longDisplayName = http.post("/api/users", "{\"username\":\"nb05-long-name\""
        + ",\"password\":\"" + PASSWORD + "\",\"name\":\"" + LONG + "\",\"role\":\"USER\"}", admin);
    assertEquals(BAD_REQUEST.code(), longDisplayName.status(), longDisplayName.body());

    DemoHttp.Response control = http.post("/api/users", "{\"username\":\"nb05\\nforged\""
        + ",\"password\":\"" + PASSWORD + "\",\"role\":\"USER\"}", admin);
    assertEquals(BAD_REQUEST.code(), control.status(), control.body());

    String longest = "b".repeat(Json.MAX_FIELD_LENGTH);
    DemoHttp.Response accepted = http.post("/api/users", "{\"username\":\"" + longest
        + "\",\"password\":\"" + PASSWORD + "\",\"role\":\"USER\"}", admin);
    assertEquals(CREATED.code(), accepted.status(), accepted.body());
    assertFalse(http.login(longest, PASSWORD).isEmpty());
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
