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

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.NO_CONTENT;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL113 (CWE-778): every change {@code /api/admin/users} makes names the administrator who made
 * it. Until 00.86.00 {@code DemoUserStore} audited {@code UserCreated}, {@code RoleRevoked},
 * {@code RoleAssigned} and {@code UserDeleted} with the actor {@code null} - in the audit
 * contract of {@code jCustos-core} "anonymous or system" - so two administrators could not be
 * told apart in the audit trail. The demo's subject ids are user names (SB32), so the actor is
 * the administrator's user name.
 *
 * <p>A real {@link DemoRestServer} on loopback (port 0), the real store and audit service; the
 * events are read through {@code GET /api/audit}. Synthetic accounts only, no mocks.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("SL113 - the user administration audits the acting administrator")
class DemoAdministratorActorAuditTest {

  private static final String PASSWORD = "synthetic-Passw0rd-SL113";
  private static final String SECOND_ADMIN = "ops-sl113";
  private static final Pattern NULL_ACTOR = Pattern.compile(
      "new (UserDeleted|RoleAssigned|RoleRevoked)\\([^;]*,\\s*null\\)\\)");

  private DemoRestServer server;
  private CliOperationClient client;
  private HttpClient http;
  private String baseUrl;

  @BeforeAll
  void start() throws IOException, InterruptedException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    baseUrl = "http://localhost:" + server.port();
    client = new CliOperationClient(baseUrl);
    http = HttpClient.newHttpClient();
    createUser(login("admin", "admin"), SECOND_ADMIN, "ROLE_ADMIN");
  }

  @AfterAll
  void stop() {
    server.stop();
  }

  @Test
  @DisplayName("create, role change and delete by \"admin\" carry the actor \"admin\"")
  void everyChangeNamesTheAdministrator() throws Exception {
    assertEquals(List.of("admin", "admin", "admin", "admin"),
        actorsOfAFullAccountLifecycle(login("admin", "admin"), "eve-sl113"));
  }

  @Test
  @DisplayName("a second administrator is told apart: the same changes carry its name")
  void twoAdministratorsAreToldApart() throws Exception {
    assertEquals(List.of(SECOND_ADMIN, SECOND_ADMIN, SECOND_ADMIN, SECOND_ADMIN),
        actorsOfAFullAccountLifecycle(login(SECOND_ADMIN, PASSWORD), "carol-sl113"));
  }

  @Test
  @DisplayName("the store source audits no deletion or role change with a fixed null actor")
  void noFixedNullActorInTheSource() throws IOException {
    String source = Files.readString(
        Path.of("src/main/java/eu/jsentinel/jcustos/demo/rest/domain/DemoUserStore.java"));
    assertFalse(NULL_ACTOR.matcher(source).find(),
        "a deletion or role change is still audited with the actor null");
  }

  /**
   * Creates {@code username} as a viewer, makes it an editor and deletes it, all over HTTP as
   * the administrator behind {@code token}. Answers the actors of {@code UserCreated},
   * {@code RoleRevoked}, {@code RoleAssigned} and {@code UserDeleted}.
   */
  private List<Object> actorsOfAFullAccountLifecycle(String token, String username)
      throws IOException, InterruptedException {
    createUser(token, username, "ROLE_VIEWER");
    HttpResponse<String> promote = send("PUT", DemoEndpoints.ADMIN_USER_BY_NAME + username,
        token, "{\"role\":\"ROLE_EDITOR\"}");
    assertEquals(OK.code(), promote.statusCode(), promote.body());
    HttpResponse<String> delete = send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME + username,
        token, null);
    assertEquals(NO_CONTENT.code(), delete.statusCode(), delete.body());

    return Arrays.asList(
        actor(token, "UserCreated", "username", username, "createdBy"),
        actor(token, "RoleRevoked", "subjectId", username, "revokedBy"),
        actor(token, "RoleAssigned", "subjectId", username, "assignedBy"),
        actor(token, "UserDeleted", "username", username, "deletedBy"));
  }

  /** The actor field of the one event of {@code type} about {@code account}. */
  private Object actor(String token, String type, String accountField, String account,
                       String actorField) throws IOException, InterruptedException {
    HttpResponse<String> audit = send("GET", DemoEndpoints.AUDIT + "?type=" + type, token, null);
    assertEquals(OK.code(), audit.statusCode(), audit.body());
    Object events = DemoJson.decodeObject(audit.body()).get("events");
    assertTrue(events instanceof List<?>, audit.body());
    List<Map<?, ?>> matching = ((List<?>) events).stream()
        .<Map<?, ?>>map(e -> (Map<?, ?>) e)
        .filter(e -> account.equals(e.get(accountField)))
        .toList();
    assertEquals(1, matching.size(), audit.body());
    return matching.getFirst().get(actorField);
  }

  private void createUser(String token, String username, String role)
      throws IOException, InterruptedException {
    HttpResponse<String> created = send("POST", DemoEndpoints.ADMIN_USERS, token,
        "{\"username\":\"" + username + "\",\"password\":\"" + PASSWORD
            + "\",\"role\":\"" + role + "\"}");
    assertEquals(CREATED.code(), created.statusCode(), created.body());
  }

  private HttpResponse<String> send(String method, String path, String token, String body)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
        .header("Authorization", "Bearer " + token);
    if (body != null) {
      builder.header("Content-Type", MediaType.APPLICATION_JSON.mime());
    }
    builder.method(method, body == null
        ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  private String login(String username, String password)
      throws IOException, InterruptedException {
    HttpResponse<String> response = client.login(username, password);
    assertEquals(OK.code(), response.statusCode(), response.body());
    return String.valueOf(DemoJson.decodeObject(response.body()).get("token"));
  }
}
