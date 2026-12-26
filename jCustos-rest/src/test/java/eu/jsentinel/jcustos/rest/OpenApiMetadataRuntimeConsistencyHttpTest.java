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
package eu.jsentinel.jcustos.rest;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.annotations.ProtectedBy;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.rest.openapi.HandlerJCustosMetadata;
import eu.jsentinel.jcustos.rest.openapi.JCustosRequirement;
import eu.jsentinel.jcustos.rest.openapi.OpenApiJCustosMetadataGenerator;
import eu.jsentinel.jcustos.rest.openapi.OperationSecurity;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL205 (CWE-1068, CWE-684): what {@link OpenApiJCustosMetadataGenerator} says about an operation
 * is what {@link RestAuthorizationFilter} does with a request for it. A real JDK
 * {@link HttpServer} on loopback (port 0) serves every operation of the fixture handlers through
 * the real filter and the real annotation scanner; for each operation an anonymous caller and
 * three synthetic subjects - only the role {@code ADMIN}, only the permission
 * {@code report:read}, both - are sent, and the status and the handler counter are held against
 * the access rule the generator exported. No mocks.
 *
 * <p>Before the fix the generator documented {@code report()} as "ADMIN and report:read" (the
 * runtime admits report:read alone), {@code ping()} with {@code @PublicRoute} as ADMIN-protected
 * (the runtime serves anonymous callers), an overriding {@code purge()} and an inherited
 * {@code list()} as open (the runtime answers 401/403), and overloads under one name.</p>
 */
@DisplayName("OpenAPI metadata and the runtime decide alike (SL205)")
class OpenApiMetadataRuntimeConsistencyHttpTest {

  private static final Map<String, JCustosSubject> SUBJECTS = Map.of(
      "admin", new JCustosSubject("admin", "Admin", Set.of(new RoleName("ADMIN")), Set.of()),
      "reader", new JCustosSubject("reader", "Reader", Set.of(),
          Set.of(new PermissionName("report:read"))),
      "both", new JCustosSubject("both", "Both", Set.of(new RoleName("ADMIN")),
          Set.of(new PermissionName("report:read"))));

  private static final OpenApiJCustosMetadataGenerator GENERATOR = new OpenApiJCustosMetadataGenerator();

  private final Map<String, Method> operations = new ConcurrentHashMap<>();
  private final Map<String, Class<?>> handlerClasses = new ConcurrentHashMap<>();
  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new RecordingAuditSink());
    RestAuthorizationFilter filter = new RestAuthorizationFilter(request ->
        new BearerTokenExtractor().extract(request).map(SUBJECTS::get));
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/op", exchange -> {
      try (exchange) {
        String key = exchange.getRequestURI().getPath().substring("/op/".length());
        Captured response = new Captured();
        filter.authorizeAndHandle(new ExchangeRequest(exchange.getRequestMethod(),
                exchange.getRequestURI().getPath(), exchange.getRequestHeaders()),
            response, (rq, rs) -> handled.incrementAndGet(), operations.get(key), handlerClasses.get(key));
        response.writeTo(exchange);
      }
    });
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/op/";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    JCustosServiceResolver.resetAll();
  }

  static Stream<Arguments> servableOperations() {
    List<Arguments> arguments = new ArrayList<>();
    for (Class<?> handlerClass : List.of(AdminHandlers.class, AdminCrud.class, TenantOpsImpl.class,
        OpenHandlers.class, CustomHandlers.class)) {
      for (OperationSecurity operation : GENERATOR.generate(handlerClass).operations().values()) {
        arguments.add(Arguments.of(handlerClass.getSimpleName() + "#" + operation.signature(),
            handlerClass, operation));
      }
    }
    return arguments.stream();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("servableOperations")
  @DisplayName("for every operation the exported rule admits exactly the callers the filter admits")
  void exportedRule_matchesTheFilter(String name, Class<?> handlerClass, OperationSecurity operation)
      throws Exception {
    String key = Integer.toHexString(name.hashCode());
    operations.put(key, methodOf(handlerClass, operation.signature()));
    handlerClasses.put(key, handlerClass);

    for (String caller : List.of("", "admin", "reader", "both")) {
      int before = handled.get();
      int status = send(key, caller);
      boolean served = handled.get() > before;
      assertEquals(served, status == HttpStatus.OK.code(), name + " " + caller);
      switch (operation.access()) {
        case RESTRICTED -> {
          boolean admitted = !caller.isEmpty() && satisfies(operation.requirement(), SUBJECTS.get(caller));
          assertEquals(admitted, served, name + " for '" + caller + "', exported " + operation);
          if (!admitted) {
            assertEquals(caller.isEmpty() ? HttpStatus.UNAUTHORIZED.code() : HttpStatus.FORBIDDEN.code(),
                status, name + " " + caller);
          }
        }
        case RESTRICTED_NOT_EXPORTABLE -> {
          if (caller.isEmpty()) {
            assertNotEquals(HttpStatus.OK.code(), status, "a restricted operation is not open: " + name);
          }
        }
        case PUBLIC, UNRESTRICTED -> assertTrue(served, name + " is served to '" + caller + "'");
        case INVALID -> throw new AssertionError("no fixture of this source is invalid: " + name);
      }
    }
  }

  @Test
  @DisplayName("the four findings of the analysis are exported as the runtime decides them")
  void theFindingsCases() {
    HandlerJCustosMetadata admin = GENERATOR.generate(AdminHandlers.class);
    OperationSecurity report = admin.operations().get("report()");
    assertEquals(OperationSecurity.Access.RESTRICTED, report.access());
    assertEquals(new JCustosRequirement(JCustosRequirement.Scheme.PERMISSION,
        JCustosRequirement.Operator.ALL, List.of("report:read")), report.requirement(),
        "the method restriction replaces the class restriction");
    assertEquals(OperationSecurity.Access.PUBLIC, admin.operations().get("ping()").access());
    assertEquals(JCustosRequirement.Scheme.ROLE,
        admin.operations().get("dashboard()").requirement().scheme());
    assertEquals(JCustosRequirement.Scheme.ROLE,
        admin.operations().get("find(java.lang.String)").requirement().scheme(), "overload 1");
    assertEquals(JCustosRequirement.Scheme.PERMISSION,
        admin.operations().get("find(int)").requirement().scheme(), "overload 2");

    assertEquals(OperationSecurity.Access.RESTRICTED,
        GENERATOR.generate(AdminCrud.class).operations().get("list()").access(),
        "an inherited method carries the restriction of the handler class");
    assertEquals(OperationSecurity.Access.RESTRICTED,
        GENERATOR.generate(TenantOpsImpl.class).operations().get("purge()").access(),
        "an override carries the restriction of the declaration it implements");
    OperationSecurity custom = GENERATOR.generate(CustomHandlers.class).operations().get("run()");
    assertEquals(OperationSecurity.Access.RESTRICTED_NOT_EXPORTABLE, custom.access());
    assertEquals(ProtectedBy.class.getName(), custom.restriction());
  }

  @Test
  @DisplayName("an element with two restrictions is exported as INVALID, never as an AND list; the filter refuses to serve it")
  void twoRestrictions_areInvalid() throws Exception {
    OperationSecurity both = GENERATOR.generate(InvalidHandlers.class).operations().get("both()");
    assertEquals(OperationSecurity.Access.INVALID, both.access());

    Method method = InvalidHandlers.class.getMethod("both");
    assertThrows(IllegalStateException.class, () -> new RestAuthorizationFilter(request ->
        Optional.of(SUBJECTS.get("both"))).authorizeAndHandle(
        new ExchangeRequest("GET", "/op/both", Map.of()), new Captured(),
        (rq, rs) -> handled.incrementAndGet(), method, InvalidHandlers.class));
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("deny-by-default: an UNRESTRICTED operation is refused, a PUBLIC one served")
  void denyByDefault_refusesUnrestricted() throws Exception {
    JCustosServiceResolver.setDenyByDefault(true);
    HandlerJCustosMetadata open = GENERATOR.generate(OpenHandlers.class);
    assertEquals(OperationSecurity.Access.UNRESTRICTED, open.operations().get("free()").access());
    assertEquals(OperationSecurity.Access.PUBLIC, open.operations().get("health()").access());
    operations.put("free", OpenHandlers.class.getMethod("free"));
    handlerClasses.put("free", OpenHandlers.class);
    operations.put("health", OpenHandlers.class.getMethod("health"));
    handlerClasses.put("health", OpenHandlers.class);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), send("free", ""));
    assertEquals(HttpStatus.FORBIDDEN.code(), send("free", "admin"));
    assertEquals(HttpStatus.OK.code(), send("health", ""));
  }

  // ── the rule a test applies to an exported requirement ──

  private static boolean satisfies(JCustosRequirement requirement, JCustosSubject subject) {
    Set<String> held = new java.util.HashSet<>();
    switch (requirement.scheme()) {
      case ROLE -> subject.roles().forEach(role -> held.add(role.roleName()));
      case PERMISSION -> subject.permissions().forEach(permission -> held.add(permission.permissionName()));
      case POLICY -> throw new AssertionError("no policy fixture");
    }
    return requirement.operator() == JCustosRequirement.Operator.ALL
        ? held.containsAll(requirement.values())
        : requirement.values().stream().anyMatch(held::contains);
  }

  private static Method methodOf(Class<?> handlerClass, String signature) {
    for (Method method : handlerClass.getMethods()) {
      if (OperationSecurity.signatureOf(method).equals(signature)) {
        return method;
      }
    }
    throw new AssertionError("no method " + signature);
  }

  private int send(String key, String caller) throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(base + key));
    if (!caller.isEmpty()) {
      builder.header("Authorization", "Bearer " + caller);
    }
    return client.send(builder.GET().build(), HttpResponse.BodyHandlers.ofString()).statusCode();
  }

  // ── fixtures ──

  /** Class restriction, a method restriction that replaces it, a public method, overloads. */
  @RequiresRole("ADMIN")
  public static class AdminHandlers {
    @RequiresPermission("report:read")
    public void report() {
    }

    @PublicRoute
    public void ping() {
    }

    public void dashboard() {
    }

    public void find(String id) {
    }

    @RequiresPermission("report:read")
    public void find(int id) {
    }
  }

  /** An unrestricted base class. */
  public static class CrudHandlers {
    public void list() {
    }
  }

  /** Inherits {@code list()} and restricts it with its own class restriction. */
  @RequiresRole("ADMIN")
  public static class AdminCrud extends CrudHandlers {
  }

  /** A restricted declaration. */
  public interface TenantOps {
    @RequiresRole("ADMIN")
    void purge();
  }

  /** Implements the restricted declaration without an annotation of its own. */
  public static class TenantOpsImpl implements TenantOps {
    @Override
    public void purge() {
    }
  }

  /** Neither restricted nor marked, and a public health probe. */
  public static class OpenHandlers {
    public void free() {
    }

    @PublicRoute
    public void health() {
    }
  }

  /** A restriction the generator cannot translate. */
  @ProtectedBy(AdminOnlyEvaluator.class)
  public static class CustomHandlers {
    public void run() {
    }
  }

  /** Two restrictions on one element. */
  public static class InvalidHandlers {
    @RequiresRole("ADMIN")
    @RequiresPermission("report:read")
    public void both() {
    }
  }

  /** The evaluator of {@link CustomHandlers}: the role ADMIN. */
  public static final class AdminOnlyEvaluator implements AuthorizationEvaluator<ProtectedBy> {
    @Override
    public AuthorizationDecision evaluate(AccessContext context, ProtectedBy annotation) {
      if (context.subject().isEmpty()) {
        return AuthorizationDecision.unauthenticated("no-subject");
      }
      return context.subject().get().roles().contains(new RoleName("ADMIN"))
          ? AuthorizationDecision.granted()
          : AuthorizationDecision.forbidden("not-admin");
    }
  }

  /** The adapter: the decoded path and every header line. */
  private record ExchangeRequest(String method, String path, Map<String, List<String>> lines)
      implements RestRequest {

    @Override
    public Map<String, String> headers() {
      return RestHeaderLines.joined(lines);
    }

    @Override
    public List<String> headerValues(String name) {
      return RestHeaderLines.values(lines, name);
    }

    @Override
    public Map<String, String> queryParameters() {
      return Map.of();
    }
  }

  private static final class Captured implements RestResponse {
    private int status = HttpStatus.OK.code();
    private String body = "";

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
      // the status is what this test compares
    }

    void writeTo(HttpExchange exchange) throws IOException {
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
      if (bytes.length > 0) {
        exchange.getResponseBody().write(bytes);
      }
    }
  }
}
