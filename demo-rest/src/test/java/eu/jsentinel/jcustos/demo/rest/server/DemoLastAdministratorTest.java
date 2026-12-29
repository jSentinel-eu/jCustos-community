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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.svenruppert.dependencies.core.net.HttpStatus.CONFLICT;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.NO_CONTENT;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL076 (CWE-269, context CWE-841): demo-rest refuses to delete or demote the last account with
 * {@code ROLE_ADMIN} with {@code 409}, so the instance cannot lose its last administrator
 * through the REST API. A real {@link DemoRestServer} on loopback per test, synthetic
 * accounts only, no mocks.
 */
@DisplayName("SL076 - the last administrator cannot be deleted or demoted")
class DemoLastAdministratorTest {

  private static final String PASSWORD = "synthetic-Passw0rd-SL076";

  private DemoRestServer server;
  private CliOperationClient client;
  private HttpClient http;
  private String baseUrl;

  @BeforeEach
  void start() throws IOException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    baseUrl = "http://localhost:" + server.port();
    client = new CliOperationClient(baseUrl);
    http = HttpClient.newHttpClient();
  }

  @AfterEach
  void stop() {
    server.stop();
  }

  @Test
  @DisplayName("the only administrator: DELETE and demotion answer 409, the account stays")
  void singleAdministrator() throws Exception {
    String admin = login("admin", "admin");

    HttpResponse<String> delete = send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME + "admin",
        admin, null);
    assertEquals(CONFLICT.code(), delete.statusCode());
    assertEquals(DemoHandlers.LAST_ADMINISTRATOR_DELETE_MESSAGE, delete.body());

    HttpResponse<String> demote = send("PUT", DemoEndpoints.ADMIN_USER_BY_NAME + "admin",
        admin, "{\"role\":\"ROLE_VIEWER\"}");
    assertEquals(CONFLICT.code(), demote.statusCode());
    assertEquals(DemoHandlers.LAST_ADMINISTRATOR_ROLE_MESSAGE, demote.body());

    // nothing was bumped or revoked: the token still works and still carries the role
    HttpResponse<String> me = send("GET", DemoEndpoints.ME, admin, null);
    assertEquals(OK.code(), me.statusCode(), me.body());
    assertTrue(me.body().contains("ROLE_ADMIN"), me.body());

    // keeping the role is no change and stays allowed
    assertEquals(OK.code(), send("PUT", DemoEndpoints.ADMIN_USER_BY_NAME + "admin", admin,
        "{\"role\":\"ROLE_ADMIN\"}").statusCode());
  }

  @Test
  @DisplayName("two administrators: the first change succeeds, the change of the last one is 409")
  void twoAdministrators() throws Exception {
    String admin = login("admin", "admin");
    createAdmin(admin, "second-admin");

    assertEquals(OK.code(), send("PUT", DemoEndpoints.ADMIN_USER_BY_NAME + "second-admin",
        admin, "{\"role\":\"ROLE_EDITOR\"}").statusCode());
    assertEquals(CONFLICT.code(), send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME + "admin",
        admin, null).statusCode());

    createAdmin(admin, "third-admin");
    assertEquals(NO_CONTENT.code(), send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME
        + "third-admin", admin, null).statusCode());
    assertEquals(CONFLICT.code(), send("PUT", DemoEndpoints.ADMIN_USER_BY_NAME + "admin",
        admin, "{\"role\":\"ROLE_VIEWER\"}").statusCode());
  }

  @Test
  @DisplayName("an API key with admin:roles cannot remove the last administrator either")
  void apiKeyCaller() throws Exception {
    String admin = login("admin", "admin");
    HttpResponse<String> minted = send("POST", DemoEndpoints.ADMIN_API_KEYS, admin,
        "{\"name\":\"sl076\",\"subjectId\":\"admin\",\"scopes\":[\"admin:roles\"]}");
    assertEquals(CREATED.code(), minted.statusCode(), minted.body());
    String plainKey = (String) DemoJson.decodeObject(minted.body()).get("plainKey");

    HttpResponse<String> delete = http.send(HttpRequest.newBuilder(
            URI.create(baseUrl + DemoEndpoints.ADMIN_USER_BY_NAME + "admin"))
        .header(DemoSubjectResolver.API_KEY_HEADER, plainKey)
        .DELETE().build(), HttpResponse.BodyHandlers.ofString());
    assertEquals(CONFLICT.code(), delete.statusCode(), delete.body());
    assertEquals(OK.code(), send("GET", DemoEndpoints.ME, admin, null).statusCode());
  }

  @Test
  @DisplayName("two administrators deleting each other at once: one of them remains")
  void parallelDeletion() throws Exception {
    String first = login("admin", "admin");
    createAdmin(first, "rival-admin");
    String second = login("rival-admin", PASSWORD);

    CountDownLatch go = new CountDownLatch(1);
    List<Future<Integer>> results = new ArrayList<>();
    try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
      results.add(pool.submit(() -> {
        go.await();
        return send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME + "rival-admin", first, null)
            .statusCode();
      }));
      results.add(pool.submit(() -> {
        go.await();
        return send("DELETE", DemoEndpoints.ADMIN_USER_BY_NAME + "admin", second, null)
            .statusCode();
      }));
      go.countDown();
      pool.shutdown();
      assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));
    }
    int deleted = 0;
    for (Future<Integer> result : results) {
      if (result.get() == NO_CONTENT.code()) {
        deleted++;
      }
    }
    assertTrue(deleted <= 1, "at most one of the two deletions may succeed");
    int remaining = 0;
    for (String[] account : List.of(new String[]{"admin", "admin"},
        new String[]{"rival-admin", PASSWORD})) {
      if (client.login(account[0], account[1]).statusCode() == OK.code()) {
        remaining++;
      }
    }
    assertTrue(remaining >= 1, "an administrator remains");
  }

  private void createAdmin(String token, String username) throws Exception {
    HttpResponse<String> created = send("POST", DemoEndpoints.ADMIN_USERS, token,
        "{\"username\":\"" + username + "\",\"password\":\"" + PASSWORD
            + "\",\"role\":\"ROLE_ADMIN\"}");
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
    Map<String, Object> payload = DemoJson.decodeObject(response.body());
    return String.valueOf(payload.get("token"));
  }
}
