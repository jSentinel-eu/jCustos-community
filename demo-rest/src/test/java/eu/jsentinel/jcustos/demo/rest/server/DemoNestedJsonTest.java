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
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.INTERNAL_SERVER_ERROR;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL079 (CWE-674, CWE-755): a deeply nested body under the 64 KiB limit is a {@code 400} with a
 * complete answer, it no longer spends a bootstrap attempt, and a throwable out of a handler is
 * answered with {@code 500} and logged by its class. Real {@link DemoRestServer} on loopback,
 * port 0, with the real strict bootstrap throttle ({@code strictBootstrap}, three attempts), a
 * persistent bootstrap token file and real {@link HttpClient} calls; no mocks.
 */
@DisplayName("SL079 - nested JSON bodies and failing handlers get an answer and keep no reservation")
class DemoNestedJsonTest {

  /** Under 64 KiB, and deep enough to exhaust the stack of the unbounded parser. */
  private static final String NESTED = "[".repeat(60_000);
  private static final String ADMIN = "root";
  private static final String ADMIN_PASSWORD = "Root-Pass-7x9q-Lw3";
  private static final String FAILING_PATH = DemoEndpoints.API_PREFIX + "/sl079/failing";
  private static final String SECRET_MESSAGE = "message-with-request-data";

  private final HttpClient http = HttpClient.newHttpClient();
  private DemoRestServer server;

  /** The handler of {@link #FAILING_PATH}: protected, and it fails with an {@link Error}. */
  public static final class FailingHandlers {
    @RequiresPermission("admin:roles")
    public void failing(RestRequest request, RestResponse response) {
      throw new StackOverflowError(SECRET_MESSAGE);
    }
  }

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop();
    }
  }

  @Test
  @DisplayName("acceptance 3: three nested bootstrap bodies get 400, the fourth, well-formed request creates the admin")
  void nestedBootstrapBodiesKeepNoReservation(@TempDir Path tmp) throws Exception {
    Path tokenFile = tmp.resolve("bootstrap.token");
    server = DemoRestServer.start(0, BootstrapConfiguration.persistent(tokenFile),
        new InMemoryLoginAttemptPolicy(), DemoRestServer.defaultBootstrapAttemptPolicy(), false);
    for (int attempt = 1; attempt <= 3; attempt++) {
      HttpResponse<String> nested = post(DemoEndpoints.BOOTSTRAP_ADMIN, NESTED);
      assertEquals(BAD_REQUEST.code(), nested.statusCode(), "attempt " + attempt);
    }
    HttpResponse<String> created = post(DemoEndpoints.BOOTSTRAP_ADMIN, DemoJson.encode(Map.of(
        "bootstrapToken", bootstrapToken(tokenFile),
        "username", ADMIN, "password", ADMIN_PASSWORD)));
    assertEquals(CREATED.code(), created.statusCode(),
        "the nested bodies did not spend the three attempts of strictBootstrap: "
            + created.body());
  }

  @Test
  @DisplayName("acceptance 4: a nested login body gets a complete 400")
  void nestedLoginBodyIsAnswered() throws Exception {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    HttpResponse<String> nested = post(DemoEndpoints.LOGIN, NESTED);
    assertEquals(BAD_REQUEST.code(), nested.statusCode(), nested.body());
    HttpResponse<String> nestedObject = post(DemoEndpoints.LOGIN,
        "{\"username\":" + "[".repeat(60_000));
    assertEquals(BAD_REQUEST.code(), nestedObject.statusCode(), nestedObject.body());
    assertEquals(OK.code(), new CliOperationClient(baseUrl()).login("viewer", "viewer")
        .statusCode(), "the server keeps serving");
  }

  @Test
  @DisplayName("a login body with a repeated or trailing member is a 400")
  void lenientBodiesAreRefused() throws Exception {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    assertEquals(BAD_REQUEST.code(), post(DemoEndpoints.LOGIN,
        "{\"username\":\"viewer\",\"password\":\"x\",\"password\":\"viewer\"}").statusCode());
    assertEquals(BAD_REQUEST.code(), post(DemoEndpoints.LOGIN,
        "{\"username\":\"viewer\",\"password\":\"viewer\"}{}").statusCode());
  }

  @Test
  @DisplayName("acceptance 5: an Error out of a handler is a 500, logged by its class without its message")
  void errorOutOfHandlerIsAnswered() throws Exception {
    FailingHandlers failing = new FailingHandlers();
    Method target = FailingHandlers.class.getMethod("failing", RestRequest.class,
        RestResponse.class);
    DemoHttpRouter.AdditionalRoute route = new DemoHttpRouter.AdditionalRoute("GET",
        FAILING_PATH, failing::failing, target, FailingHandlers.class);
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(),
        new InMemoryLoginAttemptPolicy(), new InMemoryLoginAttemptPolicy(), true,
        Duration.ofSeconds(10), List.of(), List.of(route));
    HttpResponse<String> login = new CliOperationClient(baseUrl()).login("admin", "admin");
    String token = String.valueOf(DemoJson.decodeObject(login.body()).get("token"));

    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    HttpResponse<String> answer;
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      answer = http.send(HttpRequest.newBuilder(URI.create(baseUrl() + FAILING_PATH))
              .header("Authorization", "Bearer " + token).GET().build(),
          HttpResponse.BodyHandlers.ofString());
    } finally {
      System.setErr(original);
    }
    assertEquals(INTERNAL_SERVER_ERROR.code(), answer.statusCode(), answer.body());
    assertFalse(answer.body().contains(SECRET_MESSAGE), answer.body());
    List<String> routerLines = captured.toString(StandardCharsets.UTF_8).lines()
        .filter(line -> line.contains("Demo request GET"))
        .toList();
    assertEquals(1, routerLines.size(), captured.toString(StandardCharsets.UTF_8));
    assertTrue(routerLines.getFirst().contains(StackOverflowError.class.getName()),
        routerLines.getFirst());
    assertFalse(routerLines.getFirst().contains(SECRET_MESSAGE), routerLines.getFirst());
  }

  private String baseUrl() {
    return "http://127.0.0.1:" + server.port();
  }

  private HttpResponse<String> post(String path, String body) throws Exception {
    return http.send(HttpRequest.newBuilder(URI.create(baseUrl() + path))
            .header("Content-Type", MediaType.APPLICATION_JSON.mime())
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static String bootstrapToken(Path tokenFile) throws Exception {
    for (String line : Files.readAllLines(tokenFile)) {
      if (line.startsWith("token=")) {
        return line.substring("token=".length()).trim();
      }
    }
    throw new AssertionError("token line missing in " + tokenFile);
  }
}
