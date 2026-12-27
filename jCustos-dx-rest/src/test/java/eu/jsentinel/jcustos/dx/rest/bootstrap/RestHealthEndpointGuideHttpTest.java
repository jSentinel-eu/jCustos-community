package eu.jsentinel.jcustos.dx.rest.bootstrap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL123 (CWE-497, CWE-200): the health endpoints of {@code docs/dx/5-minute-setup-rest.md},
 * end to end. {@code /health} carries {@code @PublicRoute} and writes only
 * {@link JCustosRuntime#toStatusJson()}; {@code /health/details} carries
 * {@code @RequiresPermission("ops:health")} and writes the full report of
 * {@link JCustosRuntime#toJson()}. A real {@code RestSecurity.bootstrap()} whose report contains
 * {@code bruteforce/noop-policy}, the real {@link RestAuthorizationFilter} and a JDK
 * {@link HttpServer} on loopback; with deny-by-default and with allow-by-omission. No mocks.
 */
@DisplayName("SL123 - the public /health probe carries the status only, the report needs a permission")
class RestHealthEndpointGuideHttpTest {

  private static final String USER_HEADER = "X-User";
  private static final String HEADER_CONTENT_TYPE = "Content-Type";
  private static final String HEALTH = "/health";
  private static final String DETAILS = "/health/details";
  private static final String OPS_HEALTH = "ops:health";
  private static final String OPERATOR = "olga";
  private static final String MEMBER = "max";

  private final HttpClient client = HttpClient.newHttpClient();
  private final Map<String, RestHandlerWithElement> mounts = new LinkedHashMap<>();
  private HttpServer server;
  private String base;
  private JCustosRuntime runtime;

  @BeforeEach
  void reset() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop(0);
    }
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @ParameterizedTest(name = "denyByDefault={0}")
  @ValueSource(booleans = {true, false})
  @DisplayName("anonymous /health gets the status only; /health/details: 401 anonymous, 403 without, 200 with the permission")
  void healthEndpoints(boolean denyByDefault) throws Exception {
    start(denyByDefault);
    assertTrue(runtime.toJson().contains("bruteforce/noop-policy"),
        "precondition: the report names a switched-off protection");

    HttpResponse<String> probe = get(HEALTH, null);
    assertEquals(HttpStatus.SERVICE_UNAVAILABLE.code(), probe.statusCode(),
        "the probe still reports the FAILED classification through the status code");
    assertEquals("{\"status\":\"FAILED\"}", probe.body());
    assertEquals(MediaType.APPLICATION_JSON.withCharsetUtf8(),
        probe.headers().firstValue(HEADER_CONTENT_TYPE).orElse(""));
    for (JCustosBootstrapWarning warning : runtime.warnings()) {
      assertFalse(probe.body().contains(warning.code()), probe.body());
    }
    for (RegisteredJCustosService service : runtime.services()) {
      assertFalse(probe.body().contains(service.impl().getName()), probe.body());
    }

    assertEquals(HttpStatus.UNAUTHORIZED.code(), get(DETAILS, null).statusCode());
    HttpResponse<String> member = get(DETAILS, MEMBER);
    assertEquals(HttpStatus.FORBIDDEN.code(), member.statusCode());
    assertFalse(member.body().contains("bruteforce/noop-policy"), member.body());

    HttpResponse<String> operator = get(DETAILS, OPERATOR);
    assertEquals(HttpStatus.OK.code(), operator.statusCode());
    assertEquals(runtime.toJson(), operator.body());
  }

  // ---- the application side, as in the guide ------------------------------------------

  /** The public probe of the guide. */
  @PublicRoute
  public static final class HealthHandler {
    private final JCustosRuntime runtime;

    HealthHandler(JCustosRuntime runtime) {
      this.runtime = runtime;
    }

    void handle(RestRequest request, RestResponse response) {
      response.status(runtime.healthCheck().hasErrors()
          ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.OK);
      response.header(HEADER_CONTENT_TYPE, MediaType.APPLICATION_JSON.withCharsetUtf8());
      response.body(runtime.toStatusJson());
    }
  }

  /** The operator report of the guide. */
  @RequiresPermission(OPS_HEALTH)
  public static final class HealthDetailsHandler {
    private final JCustosRuntime runtime;

    HealthDetailsHandler(JCustosRuntime runtime) {
      this.runtime = runtime;
    }

    void handle(RestRequest request, RestResponse response) {
      response.status(HttpStatus.OK);
      response.header(HEADER_CONTENT_TYPE, MediaType.APPLICATION_JSON.withCharsetUtf8());
      response.body(runtime.toJson());
    }
  }

  private void start(boolean denyByDefault) throws IOException {
    RestSubjectResolver resolver = RestHealthEndpointGuideHttpTest::resolve;
    runtime = RestSecurity.bootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .denyByDefault(denyByDefault)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(resolver)
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .audit(a -> a.logging())
        .bruteForce(new NoopLoginAttemptPolicy())
        .install();
    RestAuthorizationFilter filter = new RestAuthorizationFilter(resolver);
    HealthHandler health = new HealthHandler(runtime);
    HealthDetailsHandler details = new HealthDetailsHandler(runtime);
    mounts.put(HEALTH, (request, response) ->
        filter.authorizeAndHandle(request, response, health::handle, HealthHandler.class));
    mounts.put(DETAILS, (request, response) ->
        filter.authorizeAndHandle(request, response, details::handle,
            HealthDetailsHandler.class));
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/", this::serve);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  private static Optional<JCustosSubject> resolve(RestRequest request) {
    String user = request.headers().get(USER_HEADER);
    if (OPERATOR.equals(user)) {
      return Optional.of(new JCustosSubject(user, "Olga", Set.of(new RoleName("ops")),
          Set.of(new PermissionName(OPS_HEALTH))));
    }
    if (MEMBER.equals(user)) {
      return Optional.of(new JCustosSubject(user, "Max", Set.of(new RoleName("member")),
          Set.of()));
    }
    return Optional.empty();
  }

  private HttpResponse<String> get(String path, String user)
      throws IOException, InterruptedException {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).GET();
    if (user != null) {
      request.header(USER_HEADER, user);
    }
    return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private void serve(HttpExchange exchange) throws IOException {
    try (exchange) {
      Map<String, String> headers = new LinkedHashMap<>();
      Optional.ofNullable(exchange.getRequestHeaders().getFirst(USER_HEADER))
          .ifPresent(value -> headers.put(USER_HEADER, value));
      String path = exchange.getRequestURI().getPath();
      Captured response = new Captured();
      RestHandlerWithElement mount = mounts.get(path);
      if (mount == null) {
        response.status(HttpStatus.NOT_FOUND);
      } else {
        mount.handle(new Request(exchange.getRequestMethod(), path, headers), response);
      }
      response.writeTo(exchange);
    }
  }

  @FunctionalInterface
  private interface RestHandlerWithElement {
    void handle(RestRequest request, RestResponse response);
  }

  private record Request(String method, String path, Map<String, String> headers)
      implements RestRequest {
    @Override
    public Map<String, String> queryParameters() {
      return Map.of();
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
