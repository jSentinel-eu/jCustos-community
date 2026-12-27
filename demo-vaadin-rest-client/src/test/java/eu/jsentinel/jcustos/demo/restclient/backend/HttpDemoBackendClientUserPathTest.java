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
package eu.jsentinel.jcustos.demo.restclient.backend;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRole;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;
import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL112 (CWE-116, CWE-74): the client sends a user name as one percent-encoded path segment,
 * so delete and role change reach exactly the named account; SL079 (CWE-674): an answer the
 * bounded decoder refuses is a {@link BackendException}. Real in-process {@link DemoRestServer}
 * on loopback, port 0, with its real account store - accounts with names the creation rules
 * now refuse are brought in through the store, as an earlier store may hold them - and a JDK
 * {@link HttpServer} as a hostile backend; no mocks.
 */
@DisplayName("SL112, SL079 - HttpDemoBackendClient encodes user names and survives hostile answers")
class HttpDemoBackendClientUserPathTest {

  private DemoRestServer server;
  private HttpDemoBackendClient client;
  private String adminToken;

  @BeforeEach
  void start() throws IOException {
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    client = new HttpDemoBackendClient(new BackendConfig("http://localhost:" + server.port(),
        Duration.ofSeconds(2), Duration.ofSeconds(5)));
    LoginResult login = client.login(new Credentials("admin", "admin"));
    adminToken = ((LoginResult.Authenticated) login).token();
    client.createUser(adminToken, "bob", "Bob-Pass-7x9q-Lw", null, "ROLE_EDITOR");
  }

  @AfterEach
  void stop() {
    server.stop();
  }

  @ParameterizedTest
  @ValueSource(strings = {"bob?x", "bob#x", "bob%3Fx", "evil admin", "bob/x", "bob+x"})
  @DisplayName("acceptance 1-3: role change and delete hit exactly the named account, never bob")
  void actionsHitTheNamedAccount(String legacyName) {
    server.userStore().register(new DemoUser(legacyName, legacyName, "no-sign-in",
        DemoRole.ROLE_VIEWER));

    RemoteUserEntry changed = client.setUserRole(adminToken, legacyName, "ROLE_EDITOR");
    assertEquals(legacyName, changed.username());
    assertEquals("ROLE_EDITOR", roles().get(legacyName));
    assertEquals("ROLE_EDITOR", roles().get("bob"), "bob's role is unchanged");

    client.setUserRole(adminToken, legacyName, "ROLE_VIEWER");
    assertEquals("ROLE_VIEWER", roles().get(legacyName));
    assertEquals("ROLE_EDITOR", roles().get("bob"), "bob was not demoted");

    client.deleteUser(adminToken, legacyName);
    Map<String, String> after = roles();
    assertFalse(after.containsKey(legacyName), legacyName + " is deleted");
    assertTrue(after.containsKey("bob"), "bob is still there");
  }

  @Test
  @DisplayName("the path segment is percent-encoded, a space as %20")
  void userPathEncodes() {
    assertEquals("/api/admin/users/bob%3Fx", HttpDemoBackendClient.userPath("bob?x"));
    assertEquals("/api/admin/users/evil%20admin", HttpDemoBackendClient.userPath("evil admin"));
    assertEquals("/api/admin/users/bob%253Fx", HttpDemoBackendClient.userPath("bob%3Fx"));
    assertEquals("/api/admin/users/ops.1", HttpDemoBackendClient.userPath("ops.1"));
  }

  @Test
  @DisplayName("acceptance 4 via the client: names outside the rule are refused as BadRequest")
  void createUserRefusesUriCharacters() {
    for (String name : new String[]{"bob?x", "a b", "x|y", "a%2Fb"}) {
      BackendException refused = assertThrows(BackendException.class,
          () -> client.createUser(adminToken, name, "Bob-Pass-7x9q-Lw", null, "ROLE_VIEWER"));
      assertEquals(BackendException.Kind.BadRequest, refused.kind(), name);
    }
    assertEquals(Map.of("admin", "ROLE_ADMIN", "bob", "ROLE_EDITOR", "editor", "ROLE_EDITOR",
        "viewer", "ROLE_VIEWER"), roles());
  }

  @Test
  @DisplayName("acceptance 5: a base URL that is no valid URI is refused when the configuration is built (SL067)")
  void invalidUriIsRefusedUpFront() {
    // Since SL067 (00.87.00) BackendConfig parses the base URL, so a client whose request URIs
    // cannot be built is never constructed; send(...) keeps its BackendException for the rest.
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> new BackendConfig("http://localhost:" + server.port() + "/a b",
            Duration.ofSeconds(2), Duration.ofSeconds(5)));
    assertEquals("baseUrl is not a valid URI", refused.getMessage());
  }

  @Test
  @DisplayName("SL079 acceptance 6: a backend answering 60 000 nested brackets ends the call with a BackendException")
  void nestedAnswerIsAControlledFailure() throws IOException {
    HttpServer hostile = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    byte[] nested = "[".repeat(60_000).getBytes(StandardCharsets.UTF_8);
    hostile.createContext("/", exchange -> {
      exchange.getResponseHeaders().add("Content-Type", MediaType.APPLICATION_JSON.mime());
      exchange.sendResponseHeaders(HttpStatus.OK.code(), nested.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(nested);
      }
    });
    hostile.start();
    try {
      HttpDemoBackendClient victim = new HttpDemoBackendClient(new BackendConfig(
          "http://127.0.0.1:" + hostile.getAddress().getPort(), Duration.ofSeconds(2),
          Duration.ofSeconds(5)));
      BackendException users = assertThrows(BackendException.class,
          () -> victim.listUsers("token"));
      assertEquals(BackendException.Kind.ServerError, users.kind());
      assertEquals(HttpDemoBackendClient.UNREADABLE_BODY_REASON, users.getMessage());
      assertThrows(BackendException.class, victim::bootstrapStatus);
      assertEquals(LoginResult.Unavailable.class,
          victim.login(new Credentials("admin", "admin")).getClass());
    } finally {
      hostile.stop(0);
    }
  }

  private Map<String, String> roles() {
    return client.listUsers(adminToken).stream()
        .collect(Collectors.toMap(RemoteUserEntry::username, RemoteUserEntry::role));
  }
}
