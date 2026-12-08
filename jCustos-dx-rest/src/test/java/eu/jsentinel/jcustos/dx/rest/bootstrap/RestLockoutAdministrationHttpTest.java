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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestLockoutAdministrationHandler;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.rest.RestThrottleResponses;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB07 (CWE-645), acceptance criterion 5, end to end: an application bootstrapped with
 * {@code RestSecurity.bootstrap()} - and therefore the resolver default
 * {@link InMemoryLoginAttemptPolicy} - on a real JDK {@link HttpServer} on loopback, the JDK
 * {@link HttpClient} as the client. Five failed logins from five attacker addresses lock
 * {@code admin}; the owner is refused from an address of their own. The shipped
 * {@link RestLockoutAdministrationHandler}, mounted through
 * {@link RestLockoutAdministrationHandler#guardedBy(RestAuthorizationFilter)}, answers
 * {@link HttpStatus#FORBIDDEN} to a caller without {@code admin:lockouts} and lifts the lockout
 * for an operator who holds it; the owner then logs in with the correct password.
 */
@DisplayName("SB07 - a REST operator lifts a targeted lockout over HTTP; without admin:lockouts it is 403")
class RestLockoutAdministrationHttpTest {

  private static final String USER_HEADER = "X-Test-User";
  /** The client address as a trusted proxy would report it; stands in for the resolver. */
  private static final String CLIENT_HEADER = "X-Test-Client";
  private static final String PASSWORD_HEADER = "X-Test-Password";
  private static final String LOGIN = "/api/login";
  private static final String LOCKOUTS = "/admin/lockouts";
  private static final String OWNER_ADDRESS = "192.0.2.10";
  private static final Map<String, String> PASSWORDS = Map.of("admin", "correct horse");

  private final RecordingAuditSink recording = new RecordingAuditSink();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RestSubjectResolver subjects = RestLockoutAdministrationHttpTest::resolve;
  private HttpServer server;
  private String base;
  private RestHandler lockouts;

  @BeforeEach
  void start() throws IOException {
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
    RestSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(subjects)
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .audit(a -> a.securityAuditService(recording))
        .install();
    // what the application writes: the shipped handler over the resolved policy, behind the filter
    lockouts = new RestLockoutAdministrationHandler(
        LoginAttemptAdministration.of(JCustosServiceResolver.loginAttemptPolicy()).orElseThrow(),
        subjects)
        .guardedBy(new RestAuthorizationFilter(subjects));

    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(LOGIN, this::serveLogin);
    server.createContext(LOCKOUTS, this::serveLockouts);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("lock admin over HTTP, 403 without the permission, unlock with it, then the owner logs in")
  void operatorLiftsTheLockoutAndTheOwnerLogsIn() throws Exception {
    assertInstanceOf(InMemoryLoginAttemptPolicy.class, JCustosServiceResolver.loginAttemptPolicy(),
        "the bootstrap leaves the resolver default in place");
    for (int i = 1; i <= 5; i++) {
      assertEquals(HttpStatus.UNAUTHORIZED.code(),
          login("admin", "guess-" + i, "198.51.100." + i).statusCode(), "guess " + i);
    }
    assertEquals(HttpStatus.TOO_MANY_REQUESTS.code(),
        login("admin", "correct horse", OWNER_ADDRESS).statusCode(),
        "the owner is locked out from an address of their own");

    // without admin:lockouts: 403 for listing and for the unlock, nothing is lifted
    recording.clear();
    assertEquals(HttpStatus.FORBIDDEN.code(), send("GET", "", "user").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(), send("POST", "?user=admin", "user").statusCode());
    assertEquals(HttpStatus.UNAUTHORIZED.code(), send("POST", "?user=admin", null).statusCode(),
        "anonymous");
    assertTrue(recording.all(RoleRevoked.class).isEmpty(), "nothing was unlocked");
    assertFalse(recording.all(AccessDenied.class).isEmpty(), "the refusals are audited");
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, peek("admin", OWNER_ADDRESS));

    // with admin:lockouts: the listing shows admin, the unlock lifts it
    HttpResponse<String> listing = send("GET", "", "operator");
    assertEquals(HttpStatus.OK.code(), listing.statusCode());
    assertEquals(MediaType.APPLICATION_JSON.withCharsetUtf8(),
        listing.headers().firstValue("Content-Type").orElseThrow());
    assertEquals("no-store", listing.headers().firstValue("Cache-Control").orElseThrow());
    assertTrue(listing.body().contains("\"scope\":\"ACCOUNT\",\"tenant\":\"default\","
        + "\"userName\":\"admin\""), listing.body());

    HttpResponse<String> unlock = send("POST", "?user=Admin", "operator");
    assertEquals(HttpStatus.OK.code(), unlock.statusCode(), unlock.body());
    assertTrue(unlock.body().startsWith("{\"tenant\":\"default\",\"userName\":\"admin\","
        + "\"address\":\"\",\"keysReset\":"), unlock.body());
    RoleRevoked event = recording.single(RoleRevoked.class);
    assertEquals("admin", event.subjectId());
    assertEquals("operator", event.revokedBy(), "attributed to the caller");
    assertEquals(LoginAttemptAdministration.AUDIT_ROLE_ACCOUNT_LOCKOUT, event.role());

    assertEquals(HttpStatus.OK.code(), login("admin", "correct horse", OWNER_ADDRESS).statusCode(),
        "the owner logs in with the correct password");
    assertEquals("[]", send("GET", "?user=admin", "operator").body(), "nothing locked any more");
  }

  @Test
  @DisplayName("malformed requests: neither or both targets, a repeated parameter, a bad limit, another method")
  void malformedRequestsAreRefused() throws Exception {
    HttpResponse<String> neither = send("POST", "", "operator");
    assertEquals(HttpStatus.BAD_REQUEST.code(), neither.statusCode());
    assertTrue(neither.body().contains("\"code\":\"lockout/invalid-request\""), neither.body());
    assertEquals(HttpStatus.BAD_REQUEST.code(),
        send("POST", "?user=admin&address=10.0.0.1", "operator").statusCode());
    assertEquals(HttpStatus.BAD_REQUEST.code(),
        send("POST", "?user=admin&user=bob", "operator").statusCode(), "a repeated parameter");
    assertEquals(HttpStatus.BAD_REQUEST.code(), send("GET", "?limit=0", "operator").statusCode());
    assertEquals(HttpStatus.BAD_REQUEST.code(), send("GET", "?limit=x", "operator").statusCode());
    HttpResponse<String> blank = send("POST", "?user=%20", "operator");
    assertEquals(HttpStatus.BAD_REQUEST.code(), blank.statusCode());
    assertTrue(blank.body().contains("\"code\":\"lockout/invalid-target\""), blank.body());
    HttpResponse<String> delete = send("DELETE", "?user=admin", "operator");
    assertEquals(HttpStatus.METHOD_NOT_ALLOWED.code(), delete.statusCode());
    assertEquals("GET, POST", delete.headers().firstValue("Allow").orElseThrow());
    assertTrue(recording.all(RoleRevoked.class).isEmpty());
  }

  @Test
  @DisplayName("user names chosen by an attacker are escaped in the JSON listing")
  void attackerChosenNamesAreEscaped() throws Exception {
    String name = "<script>\"x\"</script>";
    for (int i = 1; i <= 5; i++) {
      login(name, "guess", "198.51.100." + i);
    }

    String body = send("GET", "", "operator").body();

    assertFalse(body.contains("<script>"), body);
    assertTrue(body.contains("\\u003cscript\\u003e\\\"x\\\"\\u003c/script\\u003e"), body);
  }

  // ── the application side ──

  private HttpResponse<String> login(String user, String password, String clientAddress)
      throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(URI.create(base + LOGIN + "?user="
            + URLEncoder.encode(user, StandardCharsets.UTF_8)))
        .header(PASSWORD_HEADER, password)
        .header(CLIENT_HEADER, clientAddress)
        .POST(HttpRequest.BodyPublishers.noBody())
        .build();
    return client.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private HttpResponse<String> send(String method, String query, String user)
      throws IOException, InterruptedException {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + LOCKOUTS + query))
        .method(method, HttpRequest.BodyPublishers.noBody());
    if (user != null) {
      request.header(USER_HEADER, user);
    }
    return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private static LoginAttemptDecision peek(String user, String address) {
    return JCustosServiceResolver.loginAttemptPolicy()
        .peek(new LoginAttemptContext(user, address, null, Instant.now()));
  }

  /** The application's login route: password check through the resolved attempt policy. */
  private void serveLogin(HttpExchange exchange) throws IOException {
    try (exchange) {
      LoginAttemptPolicy policy = JCustosServiceResolver.loginAttemptPolicy();
      String user = query(exchange).getOrDefault("user", List.of("")).getFirst();
      LoginAttemptContext attempt = new LoginAttemptContext(user,
          exchange.getRequestHeaders().getFirst(CLIENT_HEADER), null, Instant.now());
      Captured response = new Captured();
      if (policy.beforeAttempt(attempt) instanceof LoginAttemptDecision.LockedOut locked) {
        RestThrottleResponses.tooManyRequests(response, locked.remaining());
      } else if (PASSWORDS.getOrDefault(user, "\u0000").equals(
          exchange.getRequestHeaders().getFirst(PASSWORD_HEADER))) {
        if (policy.confirmSuccess(attempt) instanceof LoginAttemptDecision.LockedOut locked) {
          RestThrottleResponses.tooManyRequests(response, locked.remaining());
        } else {
          response.status(HttpStatus.OK.code());
        }
      } else {
        policy.recordFailure(attempt);
        response.status(HttpStatus.UNAUTHORIZED.code());
      }
      response.writeTo(exchange);
    }
  }

  private void serveLockouts(HttpExchange exchange) throws IOException {
    try (exchange) {
      Map<String, String> headers = new LinkedHashMap<>();
      Optional.ofNullable(exchange.getRequestHeaders().getFirst(USER_HEADER))
          .ifPresent(user -> headers.put(USER_HEADER, user));
      Map<String, List<String>> values = query(exchange);
      RestRequest request = new MultiValuedRequest(exchange.getRequestMethod(),
          exchange.getRequestURI().getPath(), headers, values);
      Captured response = new Captured();
      lockouts.handle(request, response);
      response.writeTo(exchange);
    }
  }

  private static Map<String, List<String>> query(HttpExchange exchange) {
    Map<String, List<String>> values = new LinkedHashMap<>();
    String raw = exchange.getRequestURI().getRawQuery();
    if (raw == null || raw.isEmpty()) {
      return values;
    }
    for (String pair : raw.split("&")) {
      int eq = pair.indexOf('=');
      String name = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
      String value = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      values.computeIfAbsent(name, ignored -> new ArrayList<>()).add(value);
    }
    return values;
  }

  private static Optional<JCustosSubject> resolve(RestRequest request) {
    String user = request.headers().get(USER_HEADER);
    if ("operator".equals(user)) {
      return Optional.of(new JCustosSubject("operator", "Operator", Set.of(new RoleName("ADMIN")),
          Set.of(new PermissionName(LoginAttemptAdministration.PERMISSION))));
    }
    if ("user".equals(user)) {
      return Optional.of(new JCustosSubject("user", "User", Set.of(new RoleName("ADMIN")),
          Set.of(new PermissionName("admin:roles"))));
    }
    return Optional.empty();
  }

  /** A request whose adapter keeps every value of a query parameter. */
  private record MultiValuedRequest(String method, String path, Map<String, String> headers,
                                    Map<String, List<String>> values) implements RestRequest {
    @Override
    public Map<String, String> queryParameters() {
      Map<String, String> single = new LinkedHashMap<>();
      values.forEach((name, list) -> single.put(name, list.getFirst()));
      return single;
    }

    @Override
    public Map<String, List<String>> queryParameterValues() {
      return values;
    }
  }

  private static final class Captured implements RestResponse {
    private int status = HttpStatus.OK.code();
    private String body = "";
    private final Map<String, String> headers = new LinkedHashMap<>();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String value) {
      this.body = value == null ? "" : value;
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
      if (bytes.length > 0) {
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(bytes);
        }
      }
    }
  }
}
