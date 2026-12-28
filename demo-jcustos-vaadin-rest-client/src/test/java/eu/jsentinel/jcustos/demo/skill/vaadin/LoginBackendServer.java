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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.audit.LogoutPerformed;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.test.RecordingAuditSink;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A real HTTP backend for the demo's login path: a JDK {@link HttpServer} on
 * {@code 127.0.0.1:0} that answers {@code /api/auth/login} with whatever the test has
 * scripted. No mocking framework - the client under test speaks real HTTP to it.
 *
 * <p>The token half follows the {@code jcustos-rest} backend: a token handed out by a login
 * is live; {@code /api/whoami} answers a fixed user for a live bearer token and {@code 401}
 * for every other request; {@code POST /api/auth/logout} revokes the bearer token, answers
 * {@code 200} for unknown tokens as well, and audits {@code LogoutPerformed} for a live one
 * into {@link #audit()} - as {@code AuthHandler.logout} does (SB79).
 */
public final class LoginBackendServer implements AutoCloseable {

  /** The scripted answer of {@code /api/auth/login}. */
  public record Answer(int status, String body, String retryAfter, boolean hanging,
                       String token) {

    public static Answer status(HttpStatus status, String body) {
      return new Answer(status.code(), body, null, false, null);
    }

    public static Answer code(int status, String body) {
      return new Answer(status, body, null, false, null);
    }

    public static Answer tooManyRequests() {
      return new Answer(HttpStatus.TOO_MANY_REQUESTS.code(),
          "{\"error\":\"too many requests\"}", "30", false, null);
    }

    /** A successful login handing out {@code token}; the token is live from then on. */
    public static Answer token(String token) {
      return new Answer(HttpStatus.OK.code(),
          "{\"token\":\"" + token + "\",\"user\":\"alice\"}", null, false, token);
    }

    /** Never answers until the server is closed. */
    public static Answer noAnswer() {
      return new Answer(HttpStatus.OK.code(), "", null, true, null);
    }
  }

  /** Subject id of the user {@link #WHOAMI_ALICE} describes. */
  public static final String ALICE_ID = "5";

  /** Whoami payload of a plain user. */
  public static final String WHOAMI_ALICE =
      "{\"id\":\"5\",\"displayName\":\"Alice\",\"roles\":[\"USER\"],\"permissions\":[]}";

  /**
   * Whoami payload of an administrator with the session permission, as the {@code jcustos-rest}
   * backend answers it for an account allowed to manage sessions (SC092).
   */
  public static final String WHOAMI_ADMIN = "{\"id\":\"1\",\"displayName\":\"Admin\","
      + "\"roles\":[\"ADMIN\",\"USER\"],\"permissions\":[\"admin:sessions\"]}";

  private final HttpServer server;
  private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
  private final AtomicReference<Answer> loginAnswer =
      new AtomicReference<>(Answer.status(HttpStatus.UNAUTHORIZED, "{\"error\":\"denied\"}"));
  private final AtomicInteger loginCalls = new AtomicInteger();
  private final AtomicReference<String> lastLoginBody = new AtomicReference<>();
  private final AtomicInteger logoutCalls = new AtomicInteger();
  private final Set<String> liveTokens = ConcurrentHashMap.newKeySet();
  private final Set<String> adminTokens = ConcurrentHashMap.newKeySet();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final CountDownLatch release = new CountDownLatch(1);
  private final AtomicBoolean closed = new AtomicBoolean();

  private LoginBackendServer(HttpServer server) {
    this.server = server;
  }

  /** Starts a server on an ephemeral loopback port. */
  public static LoginBackendServer start() throws IOException {
    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    LoginBackendServer backend = new LoginBackendServer(server);
    server.createContext("/api/auth/login", backend::login);
    server.createContext("/api/whoami", backend::whoami);
    server.createContext("/api/auth/logout", backend::logout);
    server.setExecutor(backend.executor);
    server.start();
    return backend;
  }

  public URI baseUri() {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
  }

  public void answerLoginWith(Answer answer) {
    loginAnswer.set(answer);
  }

  public int loginCalls() {
    return loginCalls.get();
  }

  /** The body of the last request to {@code /api/auth/login}, decoded as UTF-8; null before any. */
  public String lastLoginBody() {
    return lastLoginBody.get();
  }

  /** How many requests reached {@code /api/auth/logout}. */
  public int logoutCalls() {
    return logoutCalls.get();
  }

  /**
   * Issues a live token whose {@code /api/whoami} answers {@link #WHOAMI_ADMIN}, for a test that
   * acts as the signed-in administrator (SC092: the session view checks the permission the
   * backend reports).
   *
   * @return the token
   */
  public String issueAdminToken() {
    String token = "admin-" + java.util.UUID.randomUUID();
    adminTokens.add(token);
    liveTokens.add(token);
    return token;
  }

  /** Whether {@code token} is still accepted by this backend. */
  public boolean isLive(String token) {
    return liveTokens.contains(token);
  }

  /** The backend's own audit trail: one {@code LogoutPerformed} per revoked live token. */
  public RecordingAuditSink audit() {
    return audit;
  }

  /**
   * Asks {@code /api/whoami} with {@code token} over real HTTP, as a client holding a copy of
   * the token would.
   *
   * @return the status code of the answer
   */
  public int whoamiStatusFor(String token) throws IOException, InterruptedException {
    try (HttpClient client = HttpClient.newHttpClient()) {
      return client.send(HttpRequest.newBuilder(baseUri().resolve("/api/whoami"))
              .header("Authorization", "Bearer " + token)
              .GET()
              .build(), HttpResponse.BodyHandlers.discarding())
          .statusCode();
    }
  }

  private void whoami(HttpExchange exchange) throws IOException {
    exchange.getRequestBody().readAllBytes();
    if (bearerOf(exchange).filter(liveTokens::contains).isEmpty()) {
      respond(exchange, Answer.status(HttpStatus.UNAUTHORIZED, "{\"error\":\"unauthenticated\"}"));
      return;
    }
    boolean admin = bearerOf(exchange).filter(adminTokens::contains).isPresent();
    respond(exchange, Answer.status(HttpStatus.OK, admin ? WHOAMI_ADMIN : WHOAMI_ALICE));
  }

  private void logout(HttpExchange exchange) throws IOException {
    logoutCalls.incrementAndGet();
    exchange.getRequestBody().readAllBytes();
    bearerOf(exchange).filter(liveTokens::remove).ifPresent(token ->
        audit.publish(new LogoutPerformed(Instant.now(), ALICE_ID, SessionRef.of(token),
            LogoutScope.CurrentSession)));
    respond(exchange, Answer.status(HttpStatus.OK, "{\"ok\":true}"));
  }

  private static Optional<String> bearerOf(HttpExchange exchange) {
    String header = exchange.getRequestHeaders().getFirst("Authorization");
    if (header == null || !header.startsWith("Bearer ")) {
      return Optional.empty();
    }
    return Optional.of(header.substring("Bearer ".length()));
  }

  private void login(HttpExchange exchange) throws IOException {
    loginCalls.incrementAndGet();
    lastLoginBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
    Answer answer = loginAnswer.get();
    if (answer.hanging()) {
      try {
        release.await(30, TimeUnit.SECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
      exchange.close();
      return;
    }
    if (answer.token() != null) {
      liveTokens.add(answer.token());
    }
    respond(exchange, answer);
  }

  private static void respond(HttpExchange exchange, Answer answer) throws IOException {
    byte[] bytes = answer.body().getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", MediaType.APPLICATION_JSON.mime());
    if (answer.retryAfter() != null) {
      exchange.getResponseHeaders().set("Retry-After", answer.retryAfter());
    }
    exchange.sendResponseHeaders(answer.status(), bytes.length == 0 ? -1 : bytes.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }

  /** Stops the server; a second call does nothing. */
  @Override
  public void close() {
    if (!closed.compareAndSet(false, true)) {
      return;
    }
    release.countDown();
    server.stop(0);
    executor.shutdownNow();
  }
}
