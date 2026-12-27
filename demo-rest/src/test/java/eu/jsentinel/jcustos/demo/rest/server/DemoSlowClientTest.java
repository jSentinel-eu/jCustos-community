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
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.UsernameRule;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.cli.CliOperationClient;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CONTENT_TOO_LARGE;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.NOT_FOUND;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB74 (CWE-400, CWE-770): one slow or oversized request no longer stops demo-rest. Until
 * 00.84.30 the server ran every handler on the JDK's single dispatcher thread without a time
 * limit and read every body - for any route, before authentication - so one anonymous
 * connection that announced a body and trickled it held up every other request.
 * <ul>
 *   <li>A trickling client is answered and cut off after the step budget, although bytes keep
 *       arriving; meanwhile a second client is served at once.</li>
 *   <li>A declared {@code Content-Length} above 64 KiB is answered with {@code 413} before
 *       the body is sent; a chunked body above 64 KiB gets {@code 413} too.</li>
 *   <li>An unknown route answers {@code 404} without waiting for the body.</li>
 *   <li>Over-long user names, display names and titles are {@code 400} - a refused login
 *       name leaves no attempt counter and no {@code LoginFailed} event.</li>
 * </ul>
 * Real {@link DemoRestServer} on the loopback interface, port 0, raw sockets and the JDK
 * {@code HttpClient}; the login-attempt policy is the real in-memory policy behind a JDK
 * dynamic proxy that records the user names it is asked about. No mocks.
 */
@DisplayName("SB74 — one slow or oversized request does not stop the demo REST server")
class DemoSlowClientTest {

  /** A short step budget, so the cut-off is observable within the test. */
  private static final Duration BUDGET = Duration.ofSeconds(2);
  private static final int ONE_MIB = 1024 * 1024;

  private DemoRestServer server;
  private final List<String> attemptedNames = new CopyOnWriteArrayList<>();

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop();
      assertTrue(server.requestThreadsStopped(), "stop() ends the handler threads and the timer");
    }
  }

  @Test
  @DisplayName("a trickling body: a second client is served within 1 s, the slow connection is cut off after the budget")
  void tricklingClientStopsNobody() throws Exception {
    start();
    try (Socket stalled = connect()) {
      OutputStream out = stalled.getOutputStream();
      out.write(head("POST", "/api/no-such-route", "Content-Length: 1000000"));
      out.write('x');
      out.flush();
      long stalledAt = System.nanoTime();
      AtomicInteger trickled = new AtomicInteger();
      Thread trickler = Thread.ofPlatform().daemon().start(() -> {
        try {
          while (!Thread.currentThread().isInterrupted()) {
            Thread.sleep(500);
            out.write('x');
            out.flush();
            trickled.incrementAndGet();
          }
        } catch (IOException | InterruptedException closed) {
          // the server cut the connection, or the test is over
        }
      });

      HttpResponse<String> status = HttpClient.newHttpClient().send(
          HttpRequest.newBuilder(uri(DemoEndpoints.BOOTSTRAP_STATUS))
              .timeout(Duration.ofSeconds(1)).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      assertEquals(OK.code(), status.statusCode(),
          "the second client is answered while the first one trickles its body");

      InputStream in = stalled.getInputStream();
      assertTrue(readHead(in).startsWith("HTTP/1.1 " + NOT_FOUND.code()),
          "the unknown route is answered without waiting for the body");
      awaitClosed(in);
      long closedAfterMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - stalledAt);
      trickler.interrupt();
      assertTrue(closedAfterMillis >= BUDGET.toMillis() - 500,
          "cut off by the budget, not earlier: " + closedAfterMillis + " ms");
      assertTrue(closedAfterMillis <= BUDGET.toMillis() + 3000,
          "cut off within the budget although bytes kept arriving: " + closedAfterMillis + " ms");
      assertTrue(trickled.get() >= 2, "bytes kept arriving: " + trickled.get());
    }
  }

  @Test
  @DisplayName("Content-Length of 1 MiB at /api/login: 413 with Connection: close before the body is sent")
  void declaredOversizedBodyIsRefusedUnread() throws Exception {
    start();
    try (Socket socket = connect()) {
      socket.getOutputStream().write(head("POST", DemoEndpoints.LOGIN,
          "Content-Length: " + ONE_MIB));
      socket.getOutputStream().flush();
      String answer = readHead(socket.getInputStream());
      assertTrue(answer.startsWith("HTTP/1.1 " + CONTENT_TOO_LARGE.code()), answer);
      assertTrue(answer.toLowerCase(Locale.ROOT).contains("connection: close"), answer);
    }
  }

  @Test
  @DisplayName("a chunked body of 1 MiB at /api/login: 413")
  void chunkedOversizedBodyIsRefused() throws Exception {
    start();
    try (Socket socket = connect()) {
      OutputStream out = socket.getOutputStream();
      CountDownLatch answered = new CountDownLatch(1);
      Thread writer = Thread.ofPlatform().daemon().start(() -> {
        byte[] chunk = "x".repeat(8192).getBytes(StandardCharsets.US_ASCII);
        try {
          out.write(head("POST", DemoEndpoints.LOGIN, "Transfer-Encoding: chunked"));
          for (int sent = 0; sent < ONE_MIB; sent += chunk.length) {
            out.write("2000\r\n".getBytes(StandardCharsets.US_ASCII));
            out.write(chunk);
            out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            if (sent == 9 * chunk.length) {
              // past the limit: wait for the answer before sending the rest
              answered.await(5, TimeUnit.SECONDS);
            }
          }
          out.write("0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
          out.flush();
        } catch (IOException | InterruptedException closed) {
          // the server closes the connection after its answer
        }
      });
      String answer = readHead(socket.getInputStream());
      answered.countDown();
      assertTrue(answer.startsWith("HTTP/1.1 " + CONTENT_TOO_LARGE.code()), answer);
      writer.join(TimeUnit.SECONDS.toMillis(10));
    }
  }

  @Test
  @DisplayName("an unknown route with a 1 MiB body: 404 without the body being read")
  void unknownRouteReadsNoBody() throws Exception {
    start();
    try (Socket socket = connect()) {
      socket.getOutputStream().write(head("POST", "/api/no-such-route",
          "Content-Length: " + ONE_MIB));
      socket.getOutputStream().flush();
      String answer = readHead(socket.getInputStream());
      assertTrue(answer.startsWith("HTTP/1.1 " + NOT_FOUND.code()), answer);
    }
  }

  @Test
  @DisplayName("a 10 000 character login name: 400, no attempt counter, no LoginFailed event")
  void overlongLoginNameLeavesNoTrace() throws Exception {
    start();
    CliOperationClient client = client();
    String longName = "a".repeat(10_000);

    assertEquals(BAD_REQUEST.code(), client.login(longName, "whatever").statusCode());
    assertFalse(attemptedNames.contains(longName), "no attempt counter for the refused name");
    assertTrue(JCustosServiceResolver.securityAuditService().query(AuditQuery.all()).stream()
            .noneMatch(e -> e instanceof LoginFailed failed
                && failed.username() != null && failed.username().length() > 256),
        "no LoginFailed event carries the refused name");

    assertEquals(UNAUTHORIZED.code(), client.login("viewer", "wrong").statusCode());
    assertTrue(attemptedNames.contains("viewer"), "a regular failed login is counted");
    String atLimit = "b".repeat(DemoHandlers.MAX_FIELD_LENGTH);
    assertEquals(UNAUTHORIZED.code(), client.login(atLimit, "wrong").statusCode(),
        "the limit itself is accepted");
    assertEquals(BAD_REQUEST.code(), client.login("viewer\u0007", "viewer").statusCode(),
        "a control character in the login name is a 400");
  }

  @Test
  @DisplayName("user name, display name and title over 256 characters: 400; the limit itself is accepted")
  void overlongFieldsAreRefused() throws Exception {
    start();
    CliOperationClient client = client();
    String admin = token(client.login("admin", "admin"));
    String tooLong = "n".repeat(DemoHandlers.MAX_FIELD_LENGTH + 1);
    String atLimit = "m".repeat(DemoHandlers.MAX_FIELD_LENGTH);

    assertEquals(BAD_REQUEST.code(), client.call("POST", DemoEndpoints.ADMIN_USERS, admin,
        userJson(tooLong, "Long Name")).statusCode());
    assertEquals(BAD_REQUEST.code(), client.call("POST", DemoEndpoints.ADMIN_USERS, admin,
        userJson("long-display", tooLong)).statusCode());
    // SL097: a user name of 256 characters passes SB74's bound but not the 64 of UsernameRule
    assertEquals(BAD_REQUEST.code(), client.call("POST", DemoEndpoints.ADMIN_USERS, admin,
        userJson(atLimit, "Long Name")).statusCode());
    assertEquals(CREATED.code(), client.call("POST", DemoEndpoints.ADMIN_USERS, admin,
        userJson("m".repeat(UsernameRule.MAX_LENGTH), atLimit)).statusCode());

    assertEquals(BAD_REQUEST.code(), client.call("POST", DemoEndpoints.DOCUMENTS, admin,
        DemoJson.encode(Map.of("title", tooLong))).statusCode());
    assertEquals(CREATED.code(), client.call("POST", DemoEndpoints.DOCUMENTS, admin,
        DemoJson.encode(Map.of("title", atLimit))).statusCode());
  }

  @Test
  @DisplayName("main() bounds the JDK request time unless the operator set it")
  void jdkRequestTimeDefault() {
    Properties unset = new Properties();
    assertTrue(DemoRestServer.defaultJdkRequestTimeLimit(unset));
    assertEquals(Long.toString(DemoRestServer.REQUEST_DEADLINE.toSeconds()),
        unset.getProperty(DemoRestServer.JDK_MAX_REQUEST_TIME_PROPERTY));

    Properties chosen = new Properties();
    chosen.setProperty(DemoRestServer.JDK_MAX_REQUEST_TIME_PROPERTY, "30");
    assertFalse(DemoRestServer.defaultJdkRequestTimeLimit(chosen));
    assertEquals("30", chosen.getProperty(DemoRestServer.JDK_MAX_REQUEST_TIME_PROPERTY));
  }

  private void start() throws IOException {
    InMemoryLoginAttemptPolicy policy = new InMemoryLoginAttemptPolicy();
    LoginAttemptPolicy recording = (LoginAttemptPolicy) Proxy.newProxyInstance(
        LoginAttemptPolicy.class.getClassLoader(), new Class<?>[]{LoginAttemptPolicy.class},
        (proxy, method, args) -> {
          if (args != null && args.length > 0 && args[0] instanceof LoginAttemptContext context) {
            attemptedNames.add(context.username());
          }
          try {
            return method.invoke(policy, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), recording,
        DemoRestServer.defaultBootstrapAttemptPolicy(), true, BUDGET);
  }

  private CliOperationClient client() {
    return new CliOperationClient("http://127.0.0.1:" + server.port());
  }

  private URI uri(String path) {
    return URI.create("http://127.0.0.1:" + server.port() + path);
  }

  private Socket connect() throws IOException {
    Socket socket = new Socket(InetAddress.getLoopbackAddress(), server.port());
    socket.setSoTimeout((int) BUDGET.plusSeconds(8).toMillis());
    return socket;
  }

  /** SL077: {@code Host} names the bound port, as an HTTP client sends it. */
  private byte[] head(String method, String path, String bodyHeader) {
    return (method + " " + path + " HTTP/1.1\r\n"
        + "Host: 127.0.0.1:" + server.port() + "\r\n"
        + "Content-Type: " + MediaType.APPLICATION_JSON.mime() + "\r\n"
        + bodyHeader + "\r\n"
        + "\r\n").getBytes(StandardCharsets.US_ASCII);
  }

  /** The status line and headers of the answer; fails on a read timeout. */
  private static String readHead(InputStream in) throws IOException {
    ByteArrayOutputStream head = new ByteArrayOutputStream();
    int matched = 0;
    byte[] end = {'\r', '\n', '\r', '\n'};
    while (matched < end.length) {
      int next = in.read();
      if (next < 0) {
        break;
      }
      head.write(next);
      matched = next == end[matched] ? matched + 1 : (next == '\r' ? 1 : 0);
    }
    return head.toString(StandardCharsets.US_ASCII);
  }

  /** Reads until the server closes the connection; a read timeout fails the test. */
  private static void awaitClosed(InputStream in) throws IOException {
    byte[] buffer = new byte[1024];
    try {
      while (in.read(buffer) >= 0) {
        // the rest of the answer
      }
    } catch (SocketTimeoutException stillOpen) {
      throw new AssertionError("the server did not close the trickling connection", stillOpen);
    } catch (IOException reset) {
      // closed with a reset - also closed
    }
  }

  private static String token(HttpResponse<String> login) {
    assertEquals(OK.code(), login.statusCode(), login.body());
    return String.valueOf(DemoJson.decodeObject(login.body()).get("token"));
  }

  private static String userJson(String username, String displayName) {
    return DemoJson.encode(Map.of("username", username, "password",
        "a-long-enough-password-74", "displayName", displayName, "role", "ROLE_VIEWER"));
  }
}
