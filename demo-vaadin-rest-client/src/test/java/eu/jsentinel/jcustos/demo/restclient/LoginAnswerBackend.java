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
package eu.jsentinel.jcustos.demo.restclient;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendConfig;
import eu.jsentinel.jcustos.demo.restclient.backend.HttpDemoBackendClient;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Test support for SB75: a JDK {@link HttpServer} on loopback that stands in for
 * {@code demo-rest} and answers {@code POST /api/login} with whatever the test sets - a
 * token, 401, 429 or 503 with {@code Retry-After}, 500, a body without a token, invalid JSON,
 * or no answer at all. {@code GET /api/bootstrap/status} reports an initialised backend and
 * {@code GET /api/me} confirms the user of the last token, so the login view and the
 * navigation after a successful sign-in run as against the real backend. No mocks.
 */
public final class LoginAnswerBackend implements AutoCloseable {

  private static final String RETRY_AFTER = "Retry-After";

  /**
   * One answer of the login endpoint.
   *
   * @param status     the HTTP status code
   * @param body       the response body, or {@code null} for none
   * @param retryAfter the {@code Retry-After} value, or {@code null} for none
   * @param hang       {@code true} to answer only once the backend is closed
   */
  public record Answer(int status, String body, String retryAfter, boolean hang) {

    /** HTTP 200 with {@code token} and the user {@code alice}. */
    public static Answer token(String token) {
      return new Answer(HttpStatus.OK.code(),
          "{\"token\":\"" + token + "\",\"displayName\":\"Alice\","
              + "\"roles\":[\"ROLE_VIEWER\"],\"permissions\":[\"document:list\"]}",
          null, false);
    }

    /** {@code status} with a small JSON error body and no {@code Retry-After}. */
    public static Answer status(HttpStatus status) {
      return new Answer(status.code(), "{\"error\":\"" + status.reason() + "\"}", null, false);
    }

    /** {@code status} with the given {@code Retry-After} value. */
    public static Answer status(HttpStatus status, String retryAfter) {
      return new Answer(status.code(), "{\"error\":\"" + status.reason() + "\"}", retryAfter, false);
    }

    /** A raw status code, also one {@link HttpStatus} does not know. */
    public static Answer rawStatus(int status) {
      return new Answer(status, null, null, false);
    }

    /** HTTP 200 with {@code body} as it is. */
    public static Answer ok(String body) {
      return new Answer(HttpStatus.OK.code(), body, null, false);
    }

    /** No answer until the backend is closed. */
    public static Answer noAnswer() {
      return new Answer(HttpStatus.OK.code(), null, null, true);
    }
  }

  private final HttpServer server;
  private final ExecutorService executor = Executors.newCachedThreadPool();
  private final CountDownLatch closed = new CountDownLatch(1);
  private final AtomicInteger loginCalls = new AtomicInteger();
  private volatile Answer loginAnswer = Answer.status(HttpStatus.UNAUTHORIZED);

  private LoginAnswerBackend(HttpServer server) {
    this.server = server;
  }

  /**
   * Starts the backend on {@code 127.0.0.1:0}; until told otherwise it answers 401.
   *
   * @return the started backend
   * @throws IOException when the server cannot bind
   */
  public static LoginAnswerBackend start() throws IOException {
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    LoginAnswerBackend backend = new LoginAnswerBackend(server);
    server.createContext(DemoEndpoints.LOGIN, backend::answerLogin);
    server.createContext(DemoEndpoints.BOOTSTRAP_STATUS, exchange -> respond(exchange,
        HttpStatus.OK.code(), "{\"bootstrapRequired\":false,\"mode\":\"DISABLED\"}", Map.of()));
    server.createContext(DemoEndpoints.ME, exchange -> respond(exchange, HttpStatus.OK.code(),
        "{\"subjectId\":\"alice\",\"displayName\":\"Alice\","
            + "\"roles\":[\"ROLE_VIEWER\"],\"permissions\":[\"document:list\"]}", Map.of()));
    server.createContext(DemoEndpoints.LOGOUT, exchange ->
        respond(exchange, HttpStatus.OK.code(), "{}", Map.of()));
    server.createContext(DemoEndpoints.API_PREFIX, exchange ->
        respond(exchange, HttpStatus.NOT_FOUND.code(), "{\"error\":\"not_found\"}", Map.of()));
    // a hanging answer must not hold up the other requests
    server.setExecutor(backend.executor);
    server.start();
    return backend;
  }

  /** Sets the answer of every following {@code POST /api/login}. */
  public void answerLoginWith(Answer answer) {
    this.loginAnswer = answer;
  }

  /** @return how many sign-in requests reached this backend */
  public int loginCalls() {
    return loginCalls.get();
  }

  /** @return the base URL of this backend */
  public String baseUrl() {
    return "http://127.0.0.1:" + server.getAddress().getPort();
  }

  /** @return a real client against this backend, request timeout five seconds */
  public HttpDemoBackendClient client() {
    return new HttpDemoBackendClient(new BackendConfig(
        baseUrl(), Duration.ofSeconds(2), Duration.ofSeconds(5)));
  }

  @Override
  public void close() {
    closed.countDown();
    server.stop(0);
    executor.shutdownNow();
  }

  private void answerLogin(HttpExchange exchange) throws IOException {
    loginCalls.incrementAndGet();
    exchange.getRequestBody().readAllBytes();
    Answer answer = loginAnswer;
    if (answer.hang()) {
      try {
        closed.await(30, TimeUnit.SECONDS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
      exchange.close();
      return;
    }
    respond(exchange, answer.status(), answer.body(),
        answer.retryAfter() == null ? Map.of() : Map.of(RETRY_AFTER, answer.retryAfter()));
  }

  private static void respond(HttpExchange exchange, int status, String body,
                              Map<String, String> headers) throws IOException {
    headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
    if (body == null) {
      exchange.sendResponseHeaders(status, -1);
      exchange.close();
      return;
    }
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", MediaType.APPLICATION_JSON.mime());
    exchange.sendResponseHeaders(status, bytes.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }
}
