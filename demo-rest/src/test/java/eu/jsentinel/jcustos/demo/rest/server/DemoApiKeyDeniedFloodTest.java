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
import eu.jsentinel.jcustos.audit.ApiKeyDenied;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authentication.ApiKeyAuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL011 (CWE-779, CWE-400), end to end over HTTP: a flood of made-up {@code X-Api-Key} values is
 * still answered with {@code 401}, but the audit holds only a few {@link ApiKeyDenied} events
 * whose {@link ApiKeyDenied#refusalCount()} add up to the refused requests. Real
 * {@link DemoRestServer} on the loopback interface (port 0), requests through
 * {@link HttpClient}. No mocks.
 */
@DisplayName("SL011 - demo-rest bundles the audit of unknown API keys")
class DemoApiKeyDeniedFloodTest {

  private static final String ADMIN = "root";
  private static final String ADMIN_PASSWORD = "Root-Pass-7x9q-Lw3";
  private static final int FLOOD = 500;

  private final HttpClient http = HttpClient.newHttpClient();
  private DemoRestServer server;
  private String baseUrl;

  @BeforeEach
  void start(@TempDir Path tmp) throws Exception {
    // an audit store of its own: the default ring buffer would let the AccessDenied of the
    // refused requests push the first ApiKeyDenied out before the test reads it
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(
        new StoreBackedJCustosAuditService(new InMemoryAuditEventStore()));
    Path tokenFile = tmp.resolve("bootstrap.token");
    server = DemoRestServer.start(0, BootstrapConfiguration.persistent(tokenFile), false);
    baseUrl = "http://127.0.0.1:" + server.port();
    HttpResponse<String> bootstrap = send("POST", DemoEndpoints.BOOTSTRAP_ADMIN, null, null,
        DemoJson.encode(Map.of("bootstrapToken", readBootstrapToken(tokenFile),
            "username", ADMIN, "password", ADMIN_PASSWORD)));
    assertEquals(CREATED.code(), bootstrap.statusCode(), bootstrap.body());
  }

  @AfterEach
  void stop() {
    server.stop();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("acceptance 5: 500 random keys give 401 and a few events whose refusals sum to 500; a valid key still works")
  void floodOfUnknownKeysIsBundled() throws Exception {
    String adminToken = login();
    String validKey = mintKey(adminToken);
    server.flushApiKeyRefusalAudit();
    List<ApiKeyDenied> before = unknownDenials();

    SecureRandom random = new SecureRandom();
    for (int i = 0; i < FLOOD; i++) {
      byte[] key = new byte[24];
      random.nextBytes(key);
      HttpResponse<String> refused =
          send("GET", DemoEndpoints.ADMIN_USERS, null, HexFormat.of().formatHex(key), null);
      assertEquals(UNAUTHORIZED.code(), refused.statusCode(), "request " + (i + 1));
    }
    server.flushApiKeyRefusalAudit();

    List<ApiKeyDenied> flood = unknownDenials().subList(before.size(), unknownDenials().size());
    int refusals = flood.stream().mapToInt(ApiKeyDenied::refusalCount).sum();
    assertEquals(FLOOD, refusals, "every refused request is counted");
    assertTrue(flood.size() <= 20,
        flood.size() + " events for " + FLOOD + " refusals - one per second and address");

    assertEquals(OK.code(),
        send("GET", DemoEndpoints.ADMIN_USERS, null, validKey, null).statusCode(),
        "a valid key is accepted as before");
  }

  private static List<ApiKeyDenied> unknownDenials() {
    return JCustosServiceResolver.securityAuditService().query(AuditQuery.ofType(ApiKeyDenied.class))
        .stream()
        .map(ApiKeyDenied.class::cast)
        .filter(e -> ApiKeyAuthenticationService.REASON_UNKNOWN.equals(e.reason()))
        .toList();
  }

  private String login() throws Exception {
    HttpResponse<String> login = send("POST", DemoEndpoints.LOGIN, null, null,
        DemoJson.encode(Map.of("username", ADMIN, "password", ADMIN_PASSWORD)));
    assertEquals(OK.code(), login.statusCode(), login.body());
    return String.valueOf(DemoJson.decodeObject(login.body()).get("token"));
  }

  private String mintKey(String bearer) throws Exception {
    HttpResponse<String> minted = send("POST", DemoEndpoints.ADMIN_API_KEYS, bearer, null,
        DemoJson.encode(Map.of("name", "flood-check", "subjectId", ADMIN,
            "scopes", List.of("admin:access", "admin:roles", "audit:read"))));
    assertEquals(CREATED.code(), minted.statusCode(), minted.body());
    return (String) DemoJson.decodeObject(minted.body()).get("plainKey");
  }

  private HttpResponse<String> send(String method, String path, String bearer, String apiKey,
                                    String body) throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path));
    if (bearer != null) {
      builder.header("Authorization", "Bearer " + bearer);
    }
    if (apiKey != null) {
      builder.header(DemoSubjectResolver.API_KEY_HEADER, apiKey);
    }
    if (body != null) {
      builder.header("Content-Type", MediaType.APPLICATION_JSON.mime());
    }
    builder.method(method, body == null
        ? HttpRequest.BodyPublishers.noBody()
        : HttpRequest.BodyPublishers.ofString(body));
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  private static String readBootstrapToken(Path tokenFile) throws IOException {
    for (String line : Files.readAllLines(tokenFile)) {
      if (line.startsWith("token=")) {
        return line.substring("token=".length()).trim();
      }
    }
    throw new AssertionError("token line missing in " + tokenFile);
  }
}
