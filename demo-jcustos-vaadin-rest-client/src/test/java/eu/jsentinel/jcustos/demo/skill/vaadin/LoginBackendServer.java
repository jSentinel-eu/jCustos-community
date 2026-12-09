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

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A real HTTP backend for the demo's login path: a JDK {@link HttpServer} on
 * {@code 127.0.0.1:0} that answers {@code /api/auth/login} with whatever the test has
 * scripted and {@code /api/whoami} with a fixed user. No mocking framework - the client
 * under test speaks real HTTP to it.
 */
public final class LoginBackendServer implements AutoCloseable {

  /** The scripted answer of {@code /api/auth/login}. */
  public record Answer(int status, String body, String retryAfter, boolean hanging) {

    public static Answer status(HttpStatus status, String body) {
      return new Answer(status.code(), body, null, false);
    }

    public static Answer code(int status, String body) {
      return new Answer(status, body, null, false);
    }

    public static Answer tooManyRequests() {
      return new Answer(HttpStatus.TOO_MANY_REQUESTS.code(),
          "{\"error\":\"too many requests\"}", "30", false);
    }

    public static Answer token(String token) {
      return status(HttpStatus.OK, "{\"token\":\"" + token + "\",\"user\":\"alice\"}");
    }

    /** Never answers until the server is closed. */
    public static Answer noAnswer() {
      return new Answer(HttpStatus.OK.code(), "", null, true);
    }
  }

  /** Whoami payload of a plain user. */
  public static final String WHOAMI_ALICE =
      "{\"id\":\"5\",\"displayName\":\"Alice\",\"roles\":[\"USER\"],\"permissions\":[]}";

  private final HttpServer server;
  private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
  private final AtomicReference<Answer> loginAnswer =
      new AtomicReference<>(Answer.status(HttpStatus.UNAUTHORIZED, "{\"error\":\"denied\"}"));
  private final AtomicInteger loginCalls = new AtomicInteger();
  private final CountDownLatch release = new CountDownLatch(1);

  private LoginBackendServer(HttpServer server) {
    this.server = server;
  }

  /** Starts a server on an ephemeral loopback port. */
  public static LoginBackendServer start() throws IOException {
    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    LoginBackendServer backend = new LoginBackendServer(server);
    server.createContext("/api/auth/login", backend::login);
    server.createContext("/api/whoami", exchange -> respond(exchange,
        new Answer(HttpStatus.OK.code(), WHOAMI_ALICE, null, false)));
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

  private void login(HttpExchange exchange) throws IOException {
    loginCalls.incrementAndGet();
    exchange.getRequestBody().readAllBytes();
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

  @Override
  public void close() {
    release.countDown();
    server.stop(0);
    executor.shutdownNow();
  }
}
