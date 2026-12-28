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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.abuse.AbuseAttemptType;
import eu.jsentinel.jcustos.credential.abuse.AbuseDimension;
import eu.jsentinel.jcustos.credential.abuse.AbuseLimitsPolicy;
import eu.jsentinel.jcustos.credential.abuse.InMemoryAbuseDetectionService;
import eu.jsentinel.jcustos.credential.compromised.CompromisedPasswordPolicy;
import eu.jsentinel.jcustos.credential.compromised.LocalBlocklistCompromisedPasswordChecker;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.demo.rest.domain.DemoDocumentStore;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRole;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUserStore;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.rest.RestThrottleResponses;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.TOO_MANY_REQUESTS;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL026 (CWE-684, CWE-307), acceptance 6: end to end over a JDK {@link HttpServer} on loopback
 * (port 0), the demo login answers a blocked account with {@code 429} and a {@code Retry-After}
 * that a client can honour - an attempt shortly before the block ends is still refused with
 * {@code 429}, an attempt once the announced wait has passed is admitted. The limit blocks for
 * longer than its window ({@code blockLen} 5 s against a window of 2 s - long enough for the
 * password check of the first failure), so the test fails when the
 * block ends with the window, as it did until 00.87.00, and when the announced wait is shorter than
 * the block. Real {@link DemoHandlers}, real {@link InMemoryAbuseDetectionService}, real
 * {@link HttpClient}, the system clock; no mocks.
 */
@DisplayName("SL026 - demo REST login over loopback: 429 with a Retry-After that is honoured")
class DemoLoginRetryAfterTest {

  private static final String USER = "retry-user";
  private static final String PASSWORD = "correct horse";
  private static final Duration WINDOW = Duration.ofSeconds(2);
  private static final Duration BLOCK_LENGTH = Duration.ofSeconds(5);
  private static final int BLOCK_AT = 2;
  /** How long before the earliest possible end of the block the last refused attempt is sent. */
  private static final Duration BEFORE_THE_END = Duration.ofSeconds(1);
  /** Slack after the announced wait before the admitted attempt is sent. */
  private static final Duration AFTER_THE_END = Duration.ofMillis(100);
  private static final Clock CLOCK = Clock.systemUTC();

  private HttpServer server;

  @BeforeEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void stopServer() {
    if (server != null) {
      server.stop(0);
    }
  }

  @Test
  @DisplayName("blocked with 429 and Retry-After; still 429 just before the block ends, admitted after the wait")
  void retryAfterIsHonoured() throws Exception {
    URI login = startServer();
    HttpClient http = HttpClient.newHttpClient();

    assertEquals(UNAUTHORIZED.code(), send(http, login, "wrong").statusCode(), "first failure");
    Instant beforeTheBlockStarted = CLOCK.instant();
    assertEquals(UNAUTHORIZED.code(), send(http, login, "wrong").statusCode(),
        "second failure reaches the block threshold");

    HttpResponse<String> blocked = send(http, login, PASSWORD);
    Instant blockedReceived = CLOCK.instant();
    assertEquals(TOO_MANY_REQUESTS.code(), blocked.statusCode(),
        "the right password is refused while the account is blocked");
    long retryAfterSeconds = Long.parseLong(blocked.headers()
        .firstValue(RestThrottleResponses.RETRY_AFTER).orElseThrow());
    assertTrue(retryAfterSeconds >= 1 && retryAfterSeconds <= BLOCK_LENGTH.toSeconds(),
        "Retry-After within the block length: " + retryAfterSeconds);

    // The block started no earlier than the second failure was sent, so it lasts at least until
    // beforeTheBlockStarted + BLOCK_LENGTH. The window has long passed by then: until 00.87.00
    // this attempt was admitted.
    sleepUntil(beforeTheBlockStarted.plus(BLOCK_LENGTH).minus(BEFORE_THE_END));
    HttpResponse<String> stillBlocked = send(http, login, PASSWORD);
    assertEquals(TOO_MANY_REQUESTS.code(), stillBlocked.statusCode(),
        "shortly before the block ends the attempt is still refused");
    long remainingSeconds = Long.parseLong(stillBlocked.headers()
        .firstValue(RestThrottleResponses.RETRY_AFTER).orElseThrow());
    assertTrue(remainingSeconds <= retryAfterSeconds,
        "the announced wait shrinks: " + remainingSeconds + " after " + retryAfterSeconds);

    // The block ends no later than the instant the first 429 announced.
    sleepUntil(blockedReceived.plusSeconds(retryAfterSeconds).plus(AFTER_THE_END));
    HttpResponse<String> admitted = send(http, login, PASSWORD);
    assertEquals(OK.code(), admitted.statusCode(),
        "once the announced wait has passed the attempt is admitted: " + admitted.body());
  }

  private URI startServer() throws IOException {
    DemoUserStore users = new DemoUserStore(PasswordHashingServices.defaults());
    users.create(USER, PASSWORD, "Retry User", DemoRole.ROLE_VIEWER);
    AbuseLimitsPolicy policy = AbuseLimitsPolicy.builder()
        .with(AbuseAttemptType.LOGIN, AbuseDimension.USERNAME, new AbuseLimitsPolicy.Limit(
            WINDOW, 0, 0, BLOCK_AT, Duration.ofSeconds(1), BLOCK_LENGTH))
        .build();
    DemoHandlers handlers = handlers(users, new InMemoryAbuseDetectionService(policy,
        JCustosServiceResolver.securityAuditService()));
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(DemoEndpoints.LOGIN, exchange -> serve(handlers, exchange));
    server.start();
    return URI.create("http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + DemoEndpoints.LOGIN);
  }

  /** Hands the exchange to the demo login handler and writes its answer back. */
  private static void serve(DemoHandlers handlers, HttpExchange exchange) throws IOException {
    try (exchange) {
      byte[] body;
      try (InputStream in = exchange.getRequestBody()) {
        body = in.readAllBytes();
      }
      DemoHttpRequest request = DemoHttpRequest.fromHeaderLines(
          exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
          Map.copyOf(exchange.getRequestHeaders()), Map.of(), body,
          exchange.getRemoteAddress().getAddress().getHostAddress());
      DemoHttpResponse response = new DemoHttpResponse();
      handlers.login(request, response);
      response.getHeaders().forEach(exchange.getResponseHeaders()::add);
      byte[] answer = response.getBody().getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(response.status(), answer.length == 0 ? -1 : answer.length);
      if (answer.length > 0) {
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(answer);
        }
      }
    }
  }

  private static HttpResponse<String> send(HttpClient http, URI login, String password)
      throws IOException, InterruptedException {
    String json = DemoJson.encode(Map.of("username", USER, "password", password));
    HttpRequest request = HttpRequest.newBuilder(login)
        .header("Content-Type", MediaType.APPLICATION_JSON.mime())
        .POST(HttpRequest.BodyPublishers.ofString(json))
        .build();
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private static void sleepUntil(Instant target) throws InterruptedException {
    Duration wait = Duration.between(CLOCK.instant(), target);
    if (wait.isPositive()) {
      Thread.sleep(wait);
    }
  }

  private static DemoHandlers handlers(DemoUserStore users,
                                       InMemoryAbuseDetectionService abuseDetection) {
    DemoTokenStore tokens = new DemoTokenStore();
    DemoSubjectResolver resolver = new DemoSubjectResolver(tokens, new DemoRolePermissionMapping());
    return new DemoHandlers(users, tokens, new DemoDocumentStore(), new DemoOperationRegistry(),
        resolver, NoopLoginAttemptPolicy.INSTANCE, abuseDetection,
        new LocalBlocklistCompromisedPasswordChecker(List.of("password")),
        CompromisedPasswordPolicy.defaults());
  }
}
