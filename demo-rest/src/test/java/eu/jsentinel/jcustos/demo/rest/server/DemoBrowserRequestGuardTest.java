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
import com.sun.net.httpserver.Headers;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.demo.rest.shared.DemoJson;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestRefusalAudit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.svenruppert.dependencies.core.net.HttpStatus.FORBIDDEN;
import static com.svenruppert.dependencies.core.net.HttpStatus.MISDIRECTED_REQUEST;
import static com.svenruppert.dependencies.core.net.HttpStatus.OK;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static com.svenruppert.dependencies.core.net.HttpStatus.UNSUPPORTED_MEDIA_TYPE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL077 (CWE-346, CWE-350, CWE-352): the loopback binding is no protection against a page in
 * the developer's browser, so the router checks {@code Host}, the origin and the content type
 * before a route runs - for the public routes as well. Real {@link DemoRestServer} on the
 * loopback interface, port 0, real login and bootstrap throttles behind a JDK proxy that
 * records their calls, a real audit store, raw sockets to set {@code Host} and {@code Origin}
 * freely. No mocks.
 */
@DisplayName("SL077 - demo-rest refuses requests a foreign page in the browser sends")
class DemoBrowserRequestGuardTest {

  private static final String ATTACKER_HOST = "attacker.example";
  private static final String ATTACKER_ORIGIN = "http://attacker.example";
  private static final String WRONG_LOGIN =
      DemoJson.encode(Map.of("username", "admin", "password", "wrong-password"));
  private static final String RIGHT_LOGIN =
      DemoJson.encode(Map.of("username", "admin", "password", "admin"));

  /** Names of the throttle methods the public routes called - empty when no handler ran. */
  private final List<String> throttleCalls = new CopyOnWriteArrayList<>();
  private DemoRestServer server;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(
        new StoreBackedJCustosAuditService(new InMemoryAuditEventStore()));
    server = DemoRestServer.start(0, BootstrapConfiguration.disabled(),
        recording(new InMemoryLoginAttemptPolicy()),
        recording(DemoRestServer.defaultBootstrapAttemptPolicy()), true);
  }

  @AfterEach
  void stop() {
    server.stop();
    RestOriginGuard.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("acceptance 1: GET bootstrap status with Host attacker.example - 421, no bootstrap data")
  void foreignHostIsMisdirected() throws IOException {
    String answer = exchange("GET", DemoEndpoints.BOOTSTRAP_STATUS, ATTACKER_HOST, null, null, null);
    assertEquals(MISDIRECTED_REQUEST.code(), status(answer), answer);
    assertFalse(answer.contains("bootstrapRequired"), answer);
  }

  @Test
  @DisplayName("acceptance 2: login from a foreign Origin - 403, AccessDenied audited, no attempt counted")
  void foreignOriginIsForbidden() throws IOException {
    RestRefusalAudit.flushAll();
    int before = originRefusals();
    String answer = exchange("POST", DemoEndpoints.LOGIN, ownHost(), ATTACKER_ORIGIN,
        MediaType.APPLICATION_JSON.mime(), WRONG_LOGIN);
    assertEquals(FORBIDDEN.code(), status(answer), answer);
    assertEquals(List.of(), throttleCalls, "the login handler never ran");
    RestRefusalAudit.flushAll();
    assertTrue(originRefusals() > before, "an AccessDenied with reason "
        + RestOriginGuard.REASON_ORIGIN_MISMATCH + " is in the event store");
  }

  @Test
  @DisplayName("acceptance 3: login as text/plain - 415, the body is not evaluated")
  void textPlainIsUnsupported() throws IOException {
    String answer = exchange("POST", DemoEndpoints.LOGIN, ownHost(), null,
        MediaType.TEXT_PLAIN.mime(), WRONG_LOGIN);
    assertEquals(UNSUPPORTED_MEDIA_TYPE.code(), status(answer), answer);
    assertEquals(List.of(), throttleCalls, "the login handler never ran");
  }

  @ParameterizedTest
  @ValueSource(strings = {DemoEndpoints.LOGIN, DemoEndpoints.PASSWORD_RESET_REQUEST,
      DemoEndpoints.AUTH_TOKEN_REFRESH, DemoEndpoints.BOOTSTRAP_ADMIN,
      DemoEndpoints.PASSWORD_RESET_CONSUME, DemoEndpoints.AUTH_TOKEN_REVOKE,
      DemoEndpoints.JWT_DEMO})
  @DisplayName("acceptance 4: every public POST route refuses a foreign Host, Origin and content type")
  void everyPublicRouteIsGuarded(String path) throws IOException {
    String json = DemoJson.encode(Map.of("subjectId", "admin", "username", "admin",
        "password", "wrong-password"));
    assertEquals(MISDIRECTED_REQUEST.code(), status(exchange("POST", path, ATTACKER_HOST, null,
        MediaType.APPLICATION_JSON.mime(), json)), path);
    assertEquals(FORBIDDEN.code(), status(exchange("POST", path, ownHost(), ATTACKER_ORIGIN,
        MediaType.APPLICATION_JSON.mime(), json)), path);
    assertEquals(UNSUPPORTED_MEDIA_TYPE.code(), status(exchange("POST", path, ownHost(), null,
        MediaType.TEXT_PLAIN.mime(), json)), path);
    assertEquals(UNSUPPORTED_MEDIA_TYPE.code(), status(exchange("POST", path, ownHost(), null,
        null, json)), path + ": a body without Content-Type");
    assertEquals(List.of(), throttleCalls, path + ": no handler ran");
  }

  @Test
  @DisplayName("acceptance 5: loopback Host, no Origin, application/json - served as before")
  void ownRequestsAreServed() throws IOException {
    for (String host : List.of("127.0.0.1:" + server.port(), "localhost:" + server.port(),
        "LOCALHOST:" + server.port())) {
      assertEquals(UNAUTHORIZED.code(), status(exchange("POST", DemoEndpoints.LOGIN, host, null,
          MediaType.APPLICATION_JSON.withCharsetUtf8(), WRONG_LOGIN)), host);
    }
    assertEquals(OK.code(), status(exchange("POST", DemoEndpoints.LOGIN, ownHost(), null,
        MediaType.APPLICATION_JSON.mime(), RIGHT_LOGIN)));
    assertEquals(OK.code(), status(exchange("GET", DemoEndpoints.BOOTSTRAP_STATUS, ownHost(),
        null, null, null)));
  }

  @Test
  @DisplayName("a page of the server's own origin passes the guard")
  void ownOriginIsServed() throws IOException {
    String answer = exchange("POST", DemoEndpoints.LOGIN, ownHost(),
        "http://" + ownHost(), MediaType.APPLICATION_JSON.mime(), RIGHT_LOGIN);
    assertEquals(OK.code(), status(answer), answer);
  }

  @Test
  @DisplayName("acceptance 6: twenty cross-site text/plain sign-ins do not lock the administrator out")
  void blindSignInsDoNotLockOut() throws IOException {
    for (int attempt = 0; attempt < 20; attempt++) {
      assertEquals(UNSUPPORTED_MEDIA_TYPE.code(), status(exchange("POST", DemoEndpoints.LOGIN,
          ownHost(), null, MediaType.TEXT_PLAIN.mime(), WRONG_LOGIN)), "attempt " + attempt);
    }
    assertEquals(List.of(), throttleCalls);
    assertEquals(OK.code(), status(exchange("POST", DemoEndpoints.LOGIN, ownHost(), null,
        MediaType.APPLICATION_JSON.mime(), RIGHT_LOGIN)), "the administrator signs in");
  }

  @Test
  @DisplayName("Host rule: loopback names with the arrival port, configured values, nothing else")
  void hostRule() {
    Set<String> none = Set.of();
    assertTrue(DemoHttpRouter.hostAccepted(headers("Host", "127.0.0.1:8080"), 8080, none));
    assertTrue(DemoHttpRouter.hostAccepted(headers("Host", "[::1]:8080"), 8080, none));
    assertTrue(DemoHttpRouter.hostAccepted(headers("Host", "localhost"), 80, none));
    assertFalse(DemoHttpRouter.hostAccepted(headers("Host", "localhost"), 8080, none),
        "without a port the client means 80");
    assertFalse(DemoHttpRouter.hostAccepted(headers("Host", "127.0.0.1:9090"), 8080, none));
    assertFalse(DemoHttpRouter.hostAccepted(headers("Host", "localhost.attacker.example:8080"),
        8080, none));
    assertFalse(DemoHttpRouter.hostAccepted(headers("Host", "127.0.0.1:80x"), 80, none));
    assertFalse(DemoHttpRouter.hostAccepted(new Headers(), 8080, none), "no Host");
    Headers twice = headers("Host", "127.0.0.1:8080");
    twice.add("Host", "127.0.0.1:8080");
    assertFalse(DemoHttpRouter.hostAccepted(twice, 8080, none), "two Host lines");
    Set<String> proxy = DemoRestServer.allowedHosts(" Demo.Example:8443 , ,").stream()
        .map(host -> host.toLowerCase(java.util.Locale.ROOT)).collect(
            java.util.stream.Collectors.toUnmodifiableSet());
    assertTrue(DemoHttpRouter.hostAccepted(headers("Host", "demo.example:8443"), 8080, proxy));
    assertFalse(DemoHttpRouter.hostAccepted(headers("Host", "demo.example"), 8080, proxy));
  }

  @Test
  @DisplayName("content-type rule: JSON with parameters, or no body at all")
  void contentTypeRule() {
    assertTrue(DemoHttpRouter.jsonOrNoBody(headers("Content-Type",
        "Application/JSON; charset=utf-8")));
    assertTrue(DemoHttpRouter.jsonOrNoBody(new Headers()), "POST without a body");
    assertTrue(DemoHttpRouter.jsonOrNoBody(headers("Content-Length", "0")));
    assertFalse(DemoHttpRouter.jsonOrNoBody(headers("Content-Length", "12")));
    assertFalse(DemoHttpRouter.jsonOrNoBody(headers("Transfer-Encoding", "chunked")));
    assertFalse(DemoHttpRouter.jsonOrNoBody(headers("Content-Type", MediaType.TEXT_PLAIN.mime())));
    assertFalse(DemoHttpRouter.jsonOrNoBody(headers("Content-Type",
        MediaType.APPLICATION_FORM_URLENCODED.mime())));
    assertFalse(DemoHttpRouter.jsonOrNoBody(headers("Content-Type", MediaType.MULTIPART_FORM_DATA.mime())));
  }

  private String ownHost() {
    return "127.0.0.1:" + server.port();
  }

  private static Headers headers(String name, String value) {
    Headers headers = new Headers();
    headers.add(name, value);
    return headers;
  }

  private int originRefusals() {
    return JCustosServiceResolver.securityAuditService()
        .query(AuditQuery.ofType(AccessDenied.class)).stream()
        .map(AccessDenied.class::cast)
        .filter(event -> RestOriginGuard.REASON_ORIGIN_MISMATCH.equals(event.reason()))
        .mapToInt(AccessDenied::refusalCount)
        .sum();
  }

  private LoginAttemptPolicy recording(LoginAttemptPolicy policy) {
    return (LoginAttemptPolicy) Proxy.newProxyInstance(
        LoginAttemptPolicy.class.getClassLoader(), new Class<?>[]{LoginAttemptPolicy.class},
        (proxy, method, args) -> {
          if (method.getDeclaringClass() != Object.class) {
            throttleCalls.add(method.getName());
          }
          try {
            return method.invoke(policy, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }

  /** One request on its own connection; the answer as it came. */
  private String exchange(String method, String path, String host, String origin,
                          String contentType, String body) throws IOException {
    byte[] payload = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
    StringBuilder head = new StringBuilder()
        .append(method).append(' ').append(path).append(" HTTP/1.1\r\n")
        .append("Host: ").append(host).append("\r\n");
    if (origin != null) {
      head.append("Origin: ").append(origin).append("\r\n");
    }
    if (contentType != null) {
      head.append("Content-Type: ").append(contentType).append("\r\n");
    }
    if (body != null) {
      head.append("Content-Length: ").append(payload.length).append("\r\n");
    }
    head.append("Connection: close\r\n\r\n");
    try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), server.port())) {
      socket.setSoTimeout(10_000);
      OutputStream out = socket.getOutputStream();
      out.write(head.toString().getBytes(StandardCharsets.US_ASCII));
      out.write(payload);
      out.flush();
      InputStream in = socket.getInputStream();
      ByteArrayOutputStream answer = new ByteArrayOutputStream();
      in.transferTo(answer);
      return answer.toString(StandardCharsets.UTF_8);
    }
  }

  private static int status(String answer) {
    String[] statusLine = answer.split("\r\n", 2)[0].split(" ");
    return statusLine.length < 2 ? -1 : Integer.parseInt(statusLine[1]);
  }
}
