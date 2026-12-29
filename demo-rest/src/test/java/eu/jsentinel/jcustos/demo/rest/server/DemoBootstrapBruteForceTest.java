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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Brute-force throttling against the bootstrap endpoint
 * {@code POST /api/bootstrap/admin}, with a tight test config so the
 * lockout is reached fast.
 */
@DisplayName("Demo REST server — bootstrap brute-force throttling")
class DemoBootstrapBruteForceTest {

  private static final int FAILURE_THRESHOLD = 2;

  private DemoRestServer server;
  private final HttpClient http = HttpClient.newHttpClient();

  private DemoRestServer startServer(Path tokenFile) throws IOException {
    LoginAttemptConfiguration tight = new LoginAttemptConfiguration(
        FAILURE_THRESHOLD,
        Duration.ofMinutes(5),
        Duration.ofMinutes(5),
        Duration.ofMinutes(10));
    InMemoryLoginAttemptPolicy bootstrapPolicy = new InMemoryLoginAttemptPolicy(
        tight, Clock.systemUTC(), null);

    return DemoRestServer.start(
        0,
        BootstrapConfiguration.persistent(tokenFile),
        new InMemoryLoginAttemptPolicy(),
        bootstrapPolicy);
  }

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop();
    }
  }

  @Test
  @DisplayName("threshold-many wrong tokens against /api/bootstrap/admin → 429 with Retry-After")
  void wrongTokensTriggerLockout(@TempDir Path tmp) throws Exception {
    Path tokenFile = tmp.resolve("bootstrap.token");
    server = startServer(tokenFile);
    String base = "http://localhost:" + server.port();

    for (int i = 0; i < FAILURE_THRESHOLD; i++) {
      HttpResponse<String> wrong = postBootstrap(
          base, "WRONG-TOKEN-VALUE-FORMATTED-OK", "root", "verystrong-1");
      assertEquals(FORBIDDEN.code(), wrong.statusCode(),
          "wrong-token attempt before lockout must surface as 403 invalid_bootstrap_token");
      assertTrue(wrong.body().contains("invalid_bootstrap_token"));
    }

    HttpResponse<String> locked = postBootstrap(
        base, "ANY-TOKEN-VALUE-NOW-IGNORED", "root", "verystrong-1");
    assertEquals(TOO_MANY_REQUESTS.code(), locked.statusCode(),
        "after the threshold, /api/bootstrap/admin must lock out further attempts");
    String retryAfter = locked.headers().firstValue("Retry-After").orElse(null);
    assertNotNull(retryAfter, "Retry-After header must be present on 429");
    assertTrue(Long.parseLong(retryAfter) >= 1,
        "Retry-After value must be a positive number of seconds");
  }

  @Test
  @DisplayName("policy violation does NOT count toward bootstrap throttling")
  void policyViolationsDoNotCount(@TempDir Path tmp) throws Exception {
    Path tokenFile = tmp.resolve("bootstrap.token");
    server = startServer(tokenFile);
    String base = "http://localhost:" + server.port();
    String validToken = readPersistentTokenValue(tokenFile);

    // 5 attempts with the correct token but a too-short password →
    // PasswordPolicyViolation. These must NOT count toward the
    // brute-force threshold (verified by the legitimate call below
    // succeeding even though we exceeded `FAILURE_THRESHOLD = 2`).
    for (int i = 0; i < 5; i++) {
      HttpResponse<String> r = postBootstrap(base, validToken, "root", "x");
      assertEquals(BAD_REQUEST.code(), r.statusCode());
      assertTrue(r.body().contains("password_policy_violation"));
    }

    HttpResponse<String> ok = postBootstrap(base, validToken, "root", "verystrong-1");
    assertEquals(CREATED.code(), ok.statusCode(),
        "policy violations must not have blocked the legitimate bootstrap call");
  }

  @Test
  @DisplayName("SC114: the throttling key binds the client address; without one it is the shared key")
  void throttleKeyWithoutAddressFallsBackToSharedBucket() {
    assertEquals(DemoBootstrapHandlers.BOOTSTRAP_THROTTLE_KEY, DemoBootstrapHandlers.throttleKey(null));
    assertNotEquals(DemoBootstrapHandlers.throttleKey("203.0.113.7"),
        DemoBootstrapHandlers.throttleKey("198.51.100.9"));
    assertNotEquals(DemoBootstrapHandlers.BOOTSTRAP_THROTTLE_KEY,
        DemoBootstrapHandlers.throttleKey("203.0.113.7"));
  }

  /**
   * SC114 (CWE-645): behind a trusted proxy the clients have different addresses, and the
   * bootstrap throttle counts per address. Until 00.86.00 every client shared the policy's
   * per-user-name counter of the fixed key {@code __bootstrap__}: three wrong tokens from one
   * address answered the right token from another with {@code 429}. The server runs with the
   * demo's strict default policy; the client addresses come from {@code X-Forwarded-For}.
   */
  @Nested
  @DisplayName("SC114 — the bootstrap throttle counts per client address")
  class PerClientAddress {

    private static final String ATTACKER = "203.0.113.7";
    private static final String OPERATOR = "198.51.100.9";
    private static final String WRONG_TOKEN = "WRONG-TOKEN-VALUE-FORMATTED-OK";

    private ClientAddressResolver previousResolver;
    private String previousProperty;

    @BeforeEach
    void trustLoopbackProxy() {
      previousResolver = JCustosServiceResolver.findClientAddressResolver().orElse(null);
      previousProperty = System.getProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
      JCustosServiceResolver.setClientAddressResolver(null);
      System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, "127.0.0.1,::1");
    }

    @AfterEach
    void restore() {
      stop();
      server = null;
      if (previousProperty == null) {
        System.clearProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY);
      } else {
        System.setProperty(DemoRestServer.TRUSTED_PROXIES_PROPERTY, previousProperty);
      }
      JCustosServiceResolver.setClientAddressResolver(previousResolver);
    }

    private DemoRestServer startStrict(Path tokenFile) throws IOException {
      return DemoRestServer.start(0, BootstrapConfiguration.persistent(tokenFile),
          new InMemoryLoginAttemptPolicy(), DemoRestServer.defaultBootstrapAttemptPolicy());
    }

    @Test
    @DisplayName("wrong tokens from one address do not lock the right token from another")
    void wrongTokensFromOneAddressDoNotLockAnother(@TempDir Path tmp) throws Exception {
      Path tokenFile = tmp.resolve("bootstrap.token");
      server = startStrict(tokenFile);
      String base = "http://localhost:" + server.port();
      int threshold = LoginAttemptConfiguration.strictBootstrap().failureThreshold();

      for (int i = 0; i < threshold; i++) {
        HttpResponse<String> wrong = postBootstrap(base, WRONG_TOKEN, "root", "verystrong-1",
            ATTACKER);
        assertEquals(FORBIDDEN.code(), wrong.statusCode(), wrong.body());
        assertTrue(wrong.body().contains("invalid_bootstrap_token"));
      }
      HttpResponse<String> locked = postBootstrap(base, WRONG_TOKEN, "root", "verystrong-1",
          ATTACKER);
      assertEquals(TOO_MANY_REQUESTS.code(), locked.statusCode(),
          "the throttle still locks the client that guessed");
      assertTrue(Long.parseLong(locked.headers().firstValue("Retry-After").orElseThrow()) >= 1);

      HttpResponse<String> operator = postBootstrap(base, readPersistentTokenValue(tokenFile),
          "root", "verystrong-1", OPERATOR);
      assertEquals(CREATED.code(), operator.statusCode(),
          "the operator's right token from another address must not be locked: "
              + operator.body());
    }

    @Test
    @DisplayName("failures of different addresses are counted separately")
    void failuresOfDifferentAddressesAreCountedSeparately(@TempDir Path tmp) throws Exception {
      server = startStrict(tmp.resolve("bootstrap.token"));
      String base = "http://localhost:" + server.port();
      int threshold = LoginAttemptConfiguration.strictBootstrap().failureThreshold();

      for (int i = 0; i < threshold - 1; i++) {
        assertEquals(FORBIDDEN.code(),
            postBootstrap(base, WRONG_TOKEN, "root", "verystrong-1", ATTACKER).statusCode());
        assertEquals(FORBIDDEN.code(),
            postBootstrap(base, WRONG_TOKEN, "root", "verystrong-1", OPERATOR).statusCode());
      }

      HttpResponse<String> next = postBootstrap(base, WRONG_TOKEN, "root", "verystrong-1",
          ATTACKER);
      assertEquals(FORBIDDEN.code(), next.statusCode(),
          "together over the threshold, but each address below it: " + next.body());
    }
  }

  private static String readPersistentTokenValue(Path tokenFile) throws IOException {
    // FileBootstrapTokenStore writes "token=...\ncreatedAt=...\n"
    String content = Files.readString(tokenFile);
    for (String line : content.split("\\R")) {
      if (line.startsWith("token=")) {
        return line.substring("token=".length()).trim();
      }
    }
    throw new IllegalStateException("token line not found in " + tokenFile);
  }

  private HttpResponse<String> postBootstrap(
      String base, String token, String username, String password) throws Exception {
    return postBootstrap(base, token, username, password, null);
  }

  private HttpResponse<String> postBootstrap(String base, String token, String username,
                                             String password, String forwardedFor)
      throws Exception {
    String json = DemoJson.encode(Map.of(
        "bootstrapToken", token,
        "username", username,
        "password", password));
    HttpRequest.Builder request = HttpRequest.newBuilder(
            URI.create(base + DemoEndpoints.BOOTSTRAP_ADMIN))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(json));
    if (forwardedFor != null) {
      request.header("X-Forwarded-For", forwardedFor);
    }
    return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }
}
