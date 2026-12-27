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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.UsernameRule;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CONFLICT;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL097, SL112 (CWE-521, CWE-20, CWE-116, CWE-1289): {@code POST /api/admin/users} applies the
 * bootstrap's password policy and user-name rule, and refuses case twins of an existing name.
 * Real {@link DemoRestServer} on loopback, port 0, first administrator created through the
 * persistent bootstrap flow, real {@code DemoUserStore}, JDK {@code HttpClient}; no mocks.
 */
@DisplayName("SL097, SL112 - demo-rest creates accounts under the bootstrap's rules")
class DemoCreateUserRulesTest {

  private static final String ADMIN = "admin";
  private static final String ADMIN_PASSWORD = "Admin-Pass-7x9q-Lw3";
  private static final String SEVEN = "Ab3-x9q";
  private static final String TWELVE = "Ops-Pass-7x9";

  private DemoRestServer server;
  private CliOperationClient client;
  private Path tokenFile;
  private String adminToken;

  @BeforeEach
  void start(@TempDir Path tmp) throws Exception {
    tokenFile = tmp.resolve("bootstrap.token");
    server = DemoRestServer.start(0, BootstrapConfiguration.persistent(tokenFile), false);
    client = new CliOperationClient("http://127.0.0.1:" + server.port());
  }

  @AfterEach
  void stop() {
    server.stop();
  }

  @Test
  @DisplayName("acceptance 1, 2: a one- and a seven-character password are 400, twelve characters are created and sign in")
  void passwordPolicyApplies() throws Exception {
    bootstrapAdmin();
    assertEquals(BAD_REQUEST.code(), create("ops", "x", "ROLE_ADMIN").statusCode());
    assertEquals(BAD_REQUEST.code(), create("ops", SEVEN, "ROLE_ADMIN").statusCode());
    assertFalse(usernames().contains("ops"), "no account was created");

    HttpResponse<String> created = create("ops.1", TWELVE, "ROLE_ADMIN");
    assertEquals(CREATED.code(), created.statusCode(), created.body());
    assertEquals(OK.code(), client.login("ops.1", TWELVE).statusCode());
  }

  @Test
  @DisplayName("acceptance 3: next to admin - Admin is 409, 'admin ' and 65 characters and a line break are 400")
  void nameRuleApplies() throws Exception {
    bootstrapAdmin();
    assertEquals(CONFLICT.code(), create("Admin", TWELVE, "ROLE_ADMIN").statusCode());
    assertEquals(CONFLICT.code(), create("ADMIN", TWELVE, "ROLE_VIEWER").statusCode());
    assertEquals(BAD_REQUEST.code(), create("admin ", TWELVE, "ROLE_ADMIN").statusCode());
    assertEquals(BAD_REQUEST.code(),
        create("a".repeat(UsernameRule.MAX_LENGTH + 1), TWELVE, "ROLE_VIEWER").statusCode());
    assertEquals(BAD_REQUEST.code(), create("evil\nadmin", TWELVE, "ROLE_VIEWER").statusCode(),
        "SB74 regression: a control character");
    assertEquals(List.of(ADMIN), usernames());
  }

  @ParameterizedTest
  @ValueSource(strings = {"bob?x", "a b", "x|y", "a%2Fb", "bob#x", "a/b"})
  @DisplayName("SL112 acceptance 4: names with URI characters are 400 and create nothing")
  void uriCharactersAreRefused(String name) throws Exception {
    bootstrapAdmin();
    assertEquals(BAD_REQUEST.code(), create(name, TWELVE, "ROLE_VIEWER").statusCode(), name);
    assertEquals(List.of(ADMIN), usernames());
  }

  @Test
  @DisplayName("acceptance 4: the bootstrap and createUser refuse the same short password")
  void bothWaysShareThePolicy() throws Exception {
    HttpResponse<String> bootstrapRefused = bootstrap(SEVEN);
    assertEquals(BAD_REQUEST.code(), bootstrapRefused.statusCode(), bootstrapRefused.body());
    assertTrue(bootstrapRefused.body().contains("password_policy_violation"),
        bootstrapRefused.body());
    bootstrapAdmin();
    assertEquals(BAD_REQUEST.code(), create("ops", SEVEN, "ROLE_VIEWER").statusCode(),
        "the password the bootstrap refused is refused for every further account too");
  }

  private void bootstrapAdmin() throws Exception {
    HttpResponse<String> created = bootstrap(ADMIN_PASSWORD);
    assertEquals(CREATED.code(), created.statusCode(), created.body());
    HttpResponse<String> login = client.login(ADMIN, ADMIN_PASSWORD);
    assertEquals(OK.code(), login.statusCode(), login.body());
    adminToken = String.valueOf(DemoJson.decodeObject(login.body()).get("token"));
  }

  private HttpResponse<String> bootstrap(String password) throws Exception {
    return client.bootstrapAdmin(DemoJson.encode(Map.of(
        "bootstrapToken", bootstrapToken(), "username", ADMIN, "password", password)));
  }

  private HttpResponse<String> create(String username, String password, String role)
      throws Exception {
    return client.call("POST", DemoEndpoints.ADMIN_USERS, adminToken, DemoJson.encode(Map.of(
        "username", username, "password", password, "role", role)));
  }

  private List<String> usernames() throws Exception {
    HttpResponse<String> listed = client.call("GET", DemoEndpoints.ADMIN_USERS, adminToken, null);
    assertEquals(OK.code(), listed.statusCode(), listed.body());
    Object users = DemoJson.decodeObject(listed.body()).get("users");
    return ((List<?>) users).stream()
        .map(user -> String.valueOf(((Map<?, ?>) user).get("username")))
        .toList();
  }

  private String bootstrapToken() throws Exception {
    for (String line : Files.readAllLines(tokenFile)) {
      if (line.startsWith("token=")) {
        return line.substring("token=".length()).trim();
      }
    }
    throw new AssertionError("token line missing in " + tokenFile);
  }
}
