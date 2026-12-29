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
package eu.jsentinel.jcustos.demo.rest.cli;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SL075 (CWE-549, CWE-214): the demo CLI takes {@code login <username>} and asks for the
 * password on a prompt of its own - never on the command line. A real {@link DemoRestServer}
 * on loopback answers the logins; a loopback JDK {@link HttpServer} counts the requests the
 * refused old form would have sent. No mocks.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("SL075 - the demo CLI asks for the login password on its own prompt")
class CliLoginPasswordPromptTest {

  private static final String SPACED_PASSWORD = "correct horse battery staple 75";

  private DemoRestServer server;
  private String baseUrl;

  @BeforeAll
  void start() throws IOException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    baseUrl = "http://localhost:" + server.port();
  }

  @AfterAll
  void stop() {
    server.stop();
  }

  private record Run(String out, String prompts) {
  }

  private static Run run(CliOperationClient client, String... lines) throws IOException {
    ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    ByteArrayOutputStream promptBytes = new ByteArrayOutputStream();
    new CliCommandLoop(
        new BufferedReader(new StringReader(String.join("\n", lines) + "\n")),
        new PrintStream(outBytes, true, StandardCharsets.UTF_8),
        new PrintStream(promptBytes, true, StandardCharsets.UTF_8), client).run();
    return new Run(outBytes.toString(StandardCharsets.UTF_8),
        promptBytes.toString(StandardCharsets.UTF_8));
  }

  @Test
  @DisplayName("login <username> reads the password from the next line and signs in")
  void loginWithPrompt() throws IOException {
    assumeTrue(System.console() == null, "only meaningful without a console, as under Maven");
    Run run = run(new CliOperationClient(baseUrl), "login viewer", "viewer", "me", "exit");
    assertTrue(run.out().contains("Login successful"), run.out());
    assertTrue(run.prompts().contains("Password (input will be visible)"), run.prompts());
    assertFalse(run.out().contains("Not logged in"), run.out());
  }

  @Test
  @DisplayName("the old form login <username> <password> is refused without a request")
  void oldFormRefused() throws IOException {
    AtomicInteger logins = new AtomicInteger();
    HttpServer counter = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    counter.createContext(DemoEndpoints.LOGIN, exchange -> {
      logins.incrementAndGet();
      exchange.sendResponseHeaders(HttpStatus.UNAUTHORIZED.code(), -1);
      exchange.close();
    });
    counter.start();
    try {
      Run run = run(new CliOperationClient("http://127.0.0.1:" + counter.getAddress().getPort()),
          "login viewer viewer", "exit");
      assertTrue(run.out().contains(CliCommandLoop.LOGIN_USAGE), run.out());
      assertEquals(0, logins.get(), "no request for the refused form");
      assertFalse(run.prompts().contains("Password"), run.prompts());
    } finally {
      counter.stop(0);
    }
  }

  @Test
  @DisplayName("a password with spaces works, as it is no longer split into words")
  void spacedPassword() throws Exception {
    assumeTrue(System.console() == null, "only meaningful without a console, as under Maven");
    CliOperationClient client = new CliOperationClient(baseUrl);
    String admin = String.valueOf(DemoJson.decodeObject(
        client.login("admin", "admin").body()).get("token"));
    HttpResponse<String> created = HttpClient.newHttpClient().send(
        HttpRequest.newBuilder(URI.create(baseUrl + DemoEndpoints.ADMIN_USERS))
            .header("Authorization", "Bearer " + admin)
            .header("Content-Type", MediaType.APPLICATION_JSON.mime())
            .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"spaced75\","
                + "\"password\":\"" + SPACED_PASSWORD + "\",\"role\":\"ROLE_VIEWER\"}"))
            .build(), HttpResponse.BodyHandlers.ofString());
    assertEquals(HttpStatus.CREATED.code(), created.statusCode(), created.body());

    Run run = run(client, "login spaced75", SPACED_PASSWORD, "exit");
    assertTrue(run.out().contains("Login successful"), run.out());
  }

  @Test
  @DisplayName("the help names login <username> without a password argument")
  void help() throws IOException {
    Run run = run(new CliOperationClient(baseUrl), "help", "exit");
    assertTrue(run.out().contains("login <username>"), run.out());
    assertFalse(run.out().contains("<password>"), run.out());
  }
}
