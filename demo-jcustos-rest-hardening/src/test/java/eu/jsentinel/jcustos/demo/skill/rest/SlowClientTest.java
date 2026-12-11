package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bootstrap.BootstrapMode;
import eu.jsentinel.jcustos.bootstrap.InMemoryBootstrapTokenStore;
import eu.jsentinel.jcustos.credential.compromised.NoOpCompromisedPasswordChecker;
import eu.jsentinel.jcustos.demo.skill.rest.handlers.AuthHandler;
import eu.jsentinel.jcustos.demo.skill.rest.security.TokenStore;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.skill.rest.security.bootstrap.JCustosStorageProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.InMemoryUserDirectoryPersistence;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.PersistentUserDirectory;
import eu.jsentinel.jcustos.demo.skill.rest.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.rest.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.rest.security.services.PasswordPreflight;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStorageFactory;
import eu.jsentinel.jcustos.persistence.eclipsestore.JCustosStoragePair;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.svenruppert.dependencies.core.net.HttpStatus.BAD_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.CONFLICT;
import static com.svenruppert.dependencies.core.net.HttpStatus.CONTENT_TOO_LARGE;
import static com.svenruppert.dependencies.core.net.HttpStatus.CREATED;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB78 (CWE-400, CWE-770): one slow or oversized request no longer stops the
 * skill demo. Until 00.84.30 the JDK {@code HttpServer} ran every handler on
 * its single dispatcher thread without a time limit, and
 * {@code Router.readBody} read with {@code readAllBytes()} - one anonymous
 * login that announced a body and held it back blocked every other request.
 * <ul>
 *   <li>While a login holds back its body, a second client is answered
 *       within one second; the held-back connection is cut off after the step
 *       budget, also when bytes keep trickling in.</li>
 *   <li>Many held-back connections do not exhaust the server; parallel logins
 *       all succeed meanwhile.</li>
 *   <li>A declared {@code Content-Length} above 64 KiB is answered with
 *       {@code 413} before the body is sent, a chunked body above it as
 *       well.</li>
 *   <li>Parallel handlers keep the directory rules (SB38): distinct ids, one
 *       account per name.</li>
 * </ul>
 * Real {@link RestServer} on the loopback interface, port 0, after the real
 * first-administrator bootstrap, with the real {@link PersistentUserDirectory}
 * and an Eclipse-Store storage in a temporary directory, raw sockets and the
 * JDK {@code HttpClient}. No mocks.
 * HaveIBeenPwned is not called; the local blocklist stays active.
 */
@DisplayName("SB78 — one slow or oversized request does not stop the REST hardening demo")
class SlowClientTest {

  /** A short step budget, so the cut-off is observable within the test. */
  private static final Duration BUDGET = Duration.ofSeconds(2);
  private static final Duration ANSWER_WITHIN = Duration.ofSeconds(1);
  private static final Pattern TOKEN = Pattern.compile("\"token\":\"([^\"]+)\"");
  private static final Pattern ID = Pattern.compile("\"id\":(\\d+)");
  private static final String PASSWORD = "Parallel-pass-2026";
  private static final String ADMIN = "root-admin";
  private static final String ADMIN_PASSWORD = "Root-admin-pass-2026";

  @TempDir
  static Path serverStorage;

  private static RestServer server;
  private static PersistentUserDirectory directory;
  private static JCustosStoragePair storage;
  private static DemoHttp http;
  private static final HttpClient CLIENT = HttpClient.newHttpClient();

  @BeforeAll
  static void startServer() throws Exception {
    TokenStore.INSTANCE.clear();
    AuthHandler.useLoginRateLimit(null);
    PasswordPreflight.useOnlineChecker(NoOpCompromisedPasswordChecker.INSTANCE);
    storage = JCustosStorageFactory.openAt(serverStorage);
    JCustosStorageProvider.setPair(storage);
    directory = new PersistentUserDirectory(new InMemoryUserDirectoryPersistence());
    UserDirectoryProvider.setDirectory(directory);
    AtomicReference<String> bootstrapToken = new AtomicReference<>();
    BootstrapWiring.setInstance(BootstrapWiring.create(
        new BootstrapConfiguration(BootstrapMode.TRANSIENT_CONSOLE, null,
            BootstrapConfiguration.DEFAULT_VALIDITY),
        new InMemoryBootstrapTokenStore(),
        (token, configuration) -> bootstrapToken.set(token.value())));
    server = RestServer.start(0, BUDGET);
    http = new DemoHttp(server.port());
    DemoHttp.Response setup = http.post("/api/setup", "{\"token\":\"" + bootstrapToken.get()
        + "\",\"username\":\"" + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\"}", null);
    assertEquals(CREATED.code(), setup.status(), setup.body());
  }

  @AfterAll
  static void stopServer() {
    server.stop();
    assertTrue(server.requestThreadsStopped(), "stop() ends the handler threads and the timer");
    TokenStore.INSTANCE.clear();
    UserDirectoryProvider.reset();
    BootstrapWiring.setInstance(null);
    JCustosStorageProvider.setPair(null);
    PasswordPreflight.useOnlineChecker(null);
    AuthHandler.useLoginRateLimit(null);
    storage.close();
  }

  @Test
  @DisplayName("a login that holds back its body: GET /api/whoami is answered within 1 s, the login is cut off after the budget")
  void heldBackLoginBlocksNobody() throws Exception {
    try (Socket stalled = connect()) {
      OutputStream out = stalled.getOutputStream();
      out.write(head("POST", "/api/auth/login", "Content-Length: 100"));
      out.write('{');
      out.flush();
      long stalledAt = System.nanoTime();

      assertEquals(UNAUTHORIZED.code(), whoamiStatus(),
          "the second client is answered while the login holds back its body");

      awaitClosed(stalled.getInputStream());
      long closedAfter = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - stalledAt);
      assertTrue(closedAfter >= BUDGET.toMillis() - 500,
          "cut off by the budget, not earlier: " + closedAfter + " ms");
      assertTrue(closedAfter <= BUDGET.toMillis() + 3000,
          "cut off within the budget: " + closedAfter + " ms");
    }
  }

  @Test
  @DisplayName("a trickling login body is cut off after the budget although bytes keep arriving")
  void tricklingBodyIsCutOff() throws Exception {
    try (Socket stalled = connect()) {
      OutputStream out = stalled.getOutputStream();
      out.write(head("POST", "/api/auth/login", "Content-Length: 1000"));
      out.flush();
      long stalledAt = System.nanoTime();
      AtomicInteger trickled = new AtomicInteger();
      Thread trickler = Thread.ofPlatform().daemon().start(() -> {
        try {
          while (!Thread.currentThread().isInterrupted()) {
            out.write(' ');
            out.flush();
            trickled.incrementAndGet();
            Thread.sleep(300);
          }
        } catch (IOException | InterruptedException closed) {
          // the server cut the connection, or the test is over
        }
      });

      awaitClosed(stalled.getInputStream());
      long closedAfter = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - stalledAt);
      trickler.interrupt();
      assertTrue(closedAfter <= BUDGET.toMillis() + 3000,
          "cut off within the budget although bytes kept arriving: " + closedAfter + " ms");
      assertTrue(trickled.get() >= 3, "bytes kept arriving: " + trickled.get());
    }
  }

  @Test
  @DisplayName("32 held-back logins: a regular request is still answered within 1 s")
  void manyHeldBackLoginsExhaustNothing() throws Exception {
    List<Socket> stalled = new ArrayList<>();
    try {
      for (int i = 0; i < 32; i++) {
        Socket socket = connect();
        stalled.add(socket);
        socket.getOutputStream().write(head("POST", "/api/auth/login", "Content-Length: 100"));
        socket.getOutputStream().flush();
      }
      assertEquals(UNAUTHORIZED.code(), whoamiStatus());
    } finally {
      for (Socket socket : stalled) {
        socket.close();
      }
    }
  }

  @Test
  @DisplayName("eight parallel logins all get 200 and a token while a ninth connection holds back its body")
  void parallelLoginsWhileOneStalls() throws Exception {
    for (int i = 0; i < 8; i++) {
      directory.createUser("parallel-login-" + i, PASSWORD, "P" + i,
          EnumSet.of(AuthorizationRole.USER)).getOrThrow();
    }
    try (Socket stalled = connect()) {
      stalled.getOutputStream().write(head("POST", "/api/auth/login", "Content-Length: 100"));
      stalled.getOutputStream().flush();

      List<Callable<HttpResponse<String>>> logins = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        String body = "{\"username\":\"parallel-login-" + i + "\",\"password\":\"" + PASSWORD + "\"}";
        logins.add(() -> CLIENT.send(HttpRequest.newBuilder(uri("/api/auth/login"))
                .timeout(BUDGET.plusSeconds(8))
                .header("Content-Type", MediaType.APPLICATION_JSON.mime())
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(),
            HttpResponse.BodyHandlers.ofString()));
      }
      for (HttpResponse<String> login : invokeAll(logins)) {
        assertEquals(OK.code(), login.statusCode(), login.body());
        assertTrue(TOKEN.matcher(login.body()).find(), login.body());
      }
    }
  }

  @Test
  @DisplayName("32 parallel POST /api/users get 32 different ids; eight on the same name create one account")
  void parallelCreationsKeepTheDirectoryRules() throws Exception {
    String admin = http.login(ADMIN, ADMIN_PASSWORD);
    List<Callable<DemoHttp.Response>> creations = new ArrayList<>();
    for (int i = 0; i < 32; i++) {
      creations.add(createCall(admin, "parallel-create-" + i));
    }
    Set<Long> ids = new TreeSet<>();
    for (DemoHttp.Response created : invokeAll(creations)) {
      assertEquals(CREATED.code(), created.status(), created.body());
      Matcher id = ID.matcher(created.body());
      assertTrue(id.find(), created.body());
      ids.add(Long.parseLong(id.group(1)));
    }
    assertEquals(32, ids.size(), ids.toString());

    List<Callable<DemoHttp.Response>> sameName = new ArrayList<>();
    for (int i = 0; i < 8; i++) {
      sameName.add(createCall(admin, "parallel-same-name"));
    }
    int created = 0;
    for (DemoHttp.Response answer : invokeAll(sameName)) {
      if (answer.status() == CREATED.code()) {
        created++;
      } else {
        assertEquals(CONFLICT.code(), answer.status(), answer.body());
      }
    }
    assertEquals(1, created, "exactly one account for the name");
    assertEquals(1L, directory.all().filter(u -> u.name().equals("parallel-same-name")).count());
  }

  @Test
  @DisplayName("Content-Length above 64 KiB at /api/auth/login: 413 with Connection: close before the body is sent")
  void declaredOversizedBodyIsRefusedUnread() throws Exception {
    try (Socket socket = connect()) {
      socket.getOutputStream().write(head("POST", "/api/auth/login",
          "Content-Length: " + (Router.MAX_BODY_BYTES + 1)));
      socket.getOutputStream().flush();
      String answer = readHead(socket.getInputStream());
      assertTrue(answer.startsWith("HTTP/1.1 " + CONTENT_TOO_LARGE.code()), answer);
      assertTrue(answer.toLowerCase(Locale.ROOT).contains("connection: close"), answer);
    }
  }

  @Test
  @DisplayName("a chunked body above 64 KiB at /api/auth/login: 413")
  void chunkedOversizedBodyIsRefused() throws Exception {
    try (Socket socket = connect()) {
      OutputStream out = socket.getOutputStream();
      CountDownLatch answered = new CountDownLatch(1);
      Thread writer = Thread.ofPlatform().daemon().start(() -> {
        byte[] chunk = "x".repeat(8192).getBytes(StandardCharsets.US_ASCII);
        try {
          out.write(head("POST", "/api/auth/login", "Transfer-Encoding: chunked"));
          for (int sent = 0; sent < 4 * Router.MAX_BODY_BYTES; sent += chunk.length) {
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
  @DisplayName("two Content-Length lines that disagree: 400")
  void contradictoryContentLengthIsRefused() throws Exception {
    try (Socket socket = connect()) {
      socket.getOutputStream().write(head("POST", "/api/auth/login",
          "Content-Length: 5\r\nContent-Length: 6"));
      socket.getOutputStream().flush();
      String answer = readHead(socket.getInputStream());
      assertTrue(answer.startsWith("HTTP/1.1 " + BAD_REQUEST.code()), answer);
    }
  }

  @Test
  @DisplayName("a body at the limit is read: a login of exactly 64 KiB signs in")
  void bodyAtTheLimitIsRead() throws Exception {
    String fields = "{\"username\":\"" + ADMIN + "\",\"password\":\"" + ADMIN_PASSWORD + "\"";
    String body = fields + " ".repeat(Router.MAX_BODY_BYTES - fields.length() - 1) + "}";
    assertEquals(Router.MAX_BODY_BYTES, body.getBytes(StandardCharsets.UTF_8).length);
    DemoHttp.Response login = http.post("/api/auth/login", body, null);
    assertEquals(OK.code(), login.status(), login.body());
  }

  @Test
  @DisplayName("main() bounds the JDK request time unless the operator set it")
  void jdkRequestTimeDefault() {
    Properties unset = new Properties();
    assertTrue(RestServer.defaultJdkRequestTimeLimit(unset));
    assertEquals(Long.toString(RestServer.REQUEST_DEADLINE.toSeconds()),
        unset.getProperty(RestServer.JDK_MAX_REQUEST_TIME_PROPERTY));

    Properties chosen = new Properties();
    chosen.setProperty(RestServer.JDK_MAX_REQUEST_TIME_PROPERTY, "30");
    assertFalse(RestServer.defaultJdkRequestTimeLimit(chosen));
    assertEquals("30", chosen.getProperty(RestServer.JDK_MAX_REQUEST_TIME_PROPERTY));
  }

  @Test
  @DisplayName("exchange attributes shared across requests (-Djdk.httpserver.attributes=context) refuse the start")
  void contextScopedAttributesAreRefused() {
    Properties context = new Properties();
    context.setProperty(RestServer.JDK_ATTRIBUTE_SCOPE_PROPERTY, "context");
    assertThrows(IllegalStateException.class,
        () -> RestServer.requirePerExchangeAttributes(context));
    RestServer.requirePerExchangeAttributes(new Properties());
  }

  private static Callable<DemoHttp.Response> createCall(String admin, String name) {
    return () -> http.post("/api/users", "{\"username\":\"" + name + "\",\"password\":\""
        + PASSWORD + "\",\"name\":\"" + name + "\",\"role\":\"USER\"}", admin);
  }

  private static <T> List<T> invokeAll(List<Callable<T>> tasks) throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(tasks.size());
    try {
      List<T> results = new ArrayList<>();
      for (Future<T> result : pool.invokeAll(tasks, 60, TimeUnit.SECONDS)) {
        results.add(result.get());
      }
      return results;
    } finally {
      pool.shutdownNow();
    }
  }

  private static int whoamiStatus() throws IOException, InterruptedException {
    return CLIENT.send(HttpRequest.newBuilder(uri("/api/whoami")).timeout(ANSWER_WITHIN).GET().build(),
        HttpResponse.BodyHandlers.ofString()).statusCode();
  }

  private static URI uri(String path) {
    return URI.create("http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.port() + path);
  }

  private static Socket connect() throws IOException {
    Socket socket = new Socket(InetAddress.getLoopbackAddress(), server.port());
    socket.setSoTimeout((int) BUDGET.plusSeconds(8).toMillis());
    return socket;
  }

  private static byte[] head(String method, String path, String bodyHeader) {
    return (method + " " + path + " HTTP/1.1\r\n"
        + "Host: 127.0.0.1\r\n"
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
        // whatever the server still sends
      }
    } catch (SocketTimeoutException stillOpen) {
      throw new AssertionError("the server did not close the held-back connection", stillOpen);
    } catch (IOException reset) {
      // closed with a reset - also closed
    }
  }
}
