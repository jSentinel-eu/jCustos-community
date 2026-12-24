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
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.impl.JCustosAnnotationScanner;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.PolicyDecision;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB86 (CWE-863, CWE-636): the decision mapper renders a refusal, it does not decide it - also
 * for the annotation decision of {@link RestAuthorizationFilter}. Until 00.85.00 the handler
 * ran whenever the mapper returned {@code true}, so a mapper that wrote its 401/403 and then
 * answered {@code true} opened every role, permission, policy and step-up restriction. Real
 * filter, real evaluators through the {@link JCustosAnnotationScanner}, a real policy registry,
 * a hand-written SLF4J logger and a JDK {@link HttpServer} on loopback; no mocks.
 */
@DisplayName("RestAuthorizationFilter - the mapper renders a refusal, it does not decide it (SB86)")
class RestAuthorizationFilterMapperRendersTest {

  /** Writes the standard refusal and then claims the request may pass - the trap of SB86. */
  private static final RestDecisionMapping ADMITTING_MAPPER = (decision, response) -> {
    new HttpStatusDecisionMapper().apply(decision, response);
    return true;
  };

  private final AtomicInteger handlerRuns = new AtomicInteger();
  private RecordingAuditSink audit;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    audit = new RecordingAuditSink();
    JCustosServiceResolver.setJCustosAuditService(audit);
    InMemoryPolicyRegistry registry = new InMemoryPolicyRegistry();
    registry.register(Policy.named("sb86.step-up")
        .stepUpRequiredIf(c -> true, PolicyDecision.StepUpMethod.MFA, "needs mfa")
        .build());
    JCustosServiceResolver.setPolicyRegistry(registry);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("Forbidden + mapper true: 403 and the handler does not run")
  void forbidden_mapperTrue_handlerDoesNotRun() throws NoSuchMethodException {
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    RestAuthorizationFilter filter = new RestAuthorizationFilter(
        request -> Optional.of(subject(Set.of(), Set.of(new PermissionName("document:read")))),
        (decision, target) -> {
          target.status(HttpStatus.FORBIDDEN.code());
          return true;
        });

    filter.authorizeAndHandle(request(), response, countingHandler(), method("delete"));

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertEquals(0, handlerRuns.get(), "the mapper renders the refusal, it does not decide it");
    assertTrue(audit.events().stream().anyMatch(AccessDenied.class::isInstance),
        "the refusal is audited as before");
  }

  @Test
  @DisplayName("Unauthenticated + mapper true: 401 and the handler does not run")
  void unauthenticated_mapperTrue_handlerDoesNotRun() throws NoSuchMethodException {
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    RestAuthorizationFilter filter =
        new RestAuthorizationFilter(request -> Optional.empty(), ADMITTING_MAPPER);

    filter.authorizeAndHandle(request(), response, countingHandler(), method("delete"));

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    assertEquals(0, handlerRuns.get());
  }

  @Test
  @DisplayName("StepUpRequired + mapper true: 401 and the handler does not run")
  void stepUpRequired_mapperTrue_handlerDoesNotRun() throws NoSuchMethodException {
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    RestAuthorizationFilter filter = new RestAuthorizationFilter(
        request -> Optional.of(subject(Set.of(new RoleName("USER")), Set.of())), ADMITTING_MAPPER);

    filter.authorizeAndHandle(request(), response, countingHandler(), method("sensitive"));

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.status);
    assertEquals(0, handlerRuns.get(), "a step-up challenge must not reach the handler");
  }

  @Test
  @DisplayName("Granted + mapper true: the handler runs once")
  void granted_mapperTrue_handlerRuns() throws NoSuchMethodException {
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    RecordingWarning warning = new RecordingWarning();
    RestAuthorizationFilter filter = warning.filter(
        request -> Optional.of(subject(Set.of(), Set.of(new PermissionName("document:delete")))),
        ADMITTING_MAPPER);

    filter.authorizeAndHandle(request(), response, countingHandler(), method("delete"));

    assertEquals(1, handlerRuns.get());
    assertEquals(0, warning.logger.lines.size(), "a granted request is no misbehaving mapper");
  }

  @Test
  @DisplayName("Granted + mapper false: the mapper still vetoes, the handler does not run")
  void granted_mapperFalse_vetoes() throws NoSuchMethodException {
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    RestAuthorizationFilter filter = new RestAuthorizationFilter(
        request -> Optional.of(subject(Set.of(), Set.of(new PermissionName("document:delete")))),
        (decision, target) -> {
          target.status(HttpStatus.SERVICE_UNAVAILABLE.code());
          return false;
        });

    filter.authorizeAndHandle(request(), response, countingHandler(), method("delete"));

    assertEquals(HttpStatus.SERVICE_UNAVAILABLE.code(), response.status);
    assertEquals(0, handlerRuns.get(), "false keeps its meaning as a veto");
  }

  @Test
  @DisplayName("a mapper that admits a refusal twice is reported in exactly one WARN line")
  void admittingMapper_isReportedOncePerInterval() throws NoSuchMethodException {
    RecordingWarning warning = new RecordingWarning();
    RestAuthorizationFilter filter = warning.filter(
        request -> Optional.of(subject(Set.of(), Set.of(new PermissionName("document:read")))),
        ADMITTING_MAPPER);

    for (int i = 0; i < 2; i++) {
      RestAuthorizationFilterTest.RecordingResponse response =
          new RestAuthorizationFilterTest.RecordingResponse();
      filter.authorizeAndHandle(request(), response, countingHandler(), method("delete"));
      assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    }

    assertEquals(0, handlerRuns.get());
    assertEquals(1, warning.logger.lines.size(), "one line per interval: " + warning.logger.lines);
    assertEquals(Level.WARN, warning.logger.levels.get(0));
    String line = warning.logger.lines.get(0);
    assertTrue(line.startsWith(RestAuthorizationFilter.CODE_MAPPER_ADMITTED_DENIAL + ": "), line);
    assertTrue(line.contains(ADMITTING_MAPPER.getClass().getName()), line);
    assertTrue(line.contains("Forbidden"), line);
    assertTrue(!line.contains("u1") && !line.contains("/api/documents"),
        "the line names types only, no subject and no request data: " + line);
    assertEquals(1L, warning.warning.suppressedCount());
  }

  @Test
  @DisplayName("a refusal the mapper answers with false is not reported")
  void refusingMapper_isNotReported() throws NoSuchMethodException {
    RecordingWarning warning = new RecordingWarning();
    RestAuthorizationFilter filter = warning.filter(
        request -> Optional.of(subject(Set.of(), Set.of(new PermissionName("document:read")))),
        new HttpStatusDecisionMapper());

    filter.authorizeAndHandle(request(), new RestAuthorizationFilterTest.RecordingResponse(),
        countingHandler(), method("delete"));

    assertEquals(0, handlerRuns.get());
    assertEquals(0, warning.logger.lines.size());
  }

  @Test
  @DisplayName("a published mapper that returns true does not admit a refused request either")
  void publishedAdmittingMapper_doesNotAdmit() throws NoSuchMethodException {
    RestDecisionContext.publish(ADMITTING_MAPPER);
    RestAuthorizationFilterTest.RecordingResponse response =
        new RestAuthorizationFilterTest.RecordingResponse();
    RestAuthorizationFilter filter = new RestAuthorizationFilter(
        request -> Optional.of(subject(Set.of(), Set.of(new PermissionName("document:read")))));

    filter.authorizeAndHandle(request(), response, countingHandler(), method("delete"));

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertEquals(0, handlerRuns.get());
  }

  @Test
  @DisplayName("over HTTP: a USER call to an ADMIN route gets 403 and the handler never runs")
  void overHttp_userCallToAdminRoute_isRefused() throws Exception {
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api/admin", this::route);
    server.start();
    try {
      String base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
          + server.getAddress().getPort() + "/api/admin";
      HttpClient client = HttpClient.newHttpClient();

      HttpResponse<String> asUser = client.send(
          HttpRequest.newBuilder(URI.create(base + "/USER")).DELETE().build(),
          HttpResponse.BodyHandlers.ofString());
      assertEquals(HttpStatus.FORBIDDEN.code(), asUser.statusCode());
      assertEquals(0, handlerRuns.get(), "the protected operation must not run");

      HttpResponse<String> asAdmin = client.send(
          HttpRequest.newBuilder(URI.create(base + "/ADMIN")).DELETE().build(),
          HttpResponse.BodyHandlers.ofString());
      assertEquals(HttpStatus.NO_CONTENT.code(), asAdmin.statusCode());
      assertEquals(1, handlerRuns.get(), "control: the admin call still runs the handler");
    } finally {
      server.stop(0);
    }
  }

  // ── the application side of the HTTP case: one route, a mapper that answers true ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      String path = exchange.getRequestURI().getPath();
      String role = path.substring(path.lastIndexOf('/') + 1);
      Captured response = new Captured();
      RestAuthorizationFilter filter = new RestAuthorizationFilter(
          request -> Optional.of(subject(Set.of(new RoleName(role)), Set.of())), ADMITTING_MAPPER);
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), path, Map.of(), Map.of());
      try {
        Method deleteAll = AdminHandlers.class.getDeclaredMethod("deleteAll");
        filter.authorizeAndHandle(request, response, (req, res) -> {
          handlerRuns.incrementAndGet();
          res.status(HttpStatus.NO_CONTENT.code());
        }, deleteAll, AdminHandlers.class);
      } catch (NoSuchMethodException | RuntimeException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private static final class Captured implements RestResponse {
    private final Map<String, String> headers = new LinkedHashMap<>();
    private int status = HttpStatus.OK.code();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String value) {
      // the status is what this test looks at
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }

  // ── helpers ──

  /** A filter whose SB86 warning writes to a recording logger with a clock that stands still. */
  private static final class RecordingWarning {
    final RateLimitedWarningTest.RecordingLogger logger = new RateLimitedWarningTest.RecordingLogger();
    final RateLimitedWarning warning = new RateLimitedWarning(
        RestAuthorizationFilter.CODE_MAPPER_ADMITTED_DENIAL, Duration.ofMinutes(1), logger,
        new AtomicLong(1_000L)::get);

    RestAuthorizationFilter filter(RestSubjectResolver resolver, RestDecisionMapping mapper) {
      return new RestAuthorizationFilter(resolver, new JCustosAnnotationScanner(),
          new RestAccessContextFactory(), mapper, null, warning);
    }
  }

  private RestHandler countingHandler() {
    return (request, response) -> handlerRuns.incrementAndGet();
  }

  private static Method method(String name) throws NoSuchMethodException {
    return HandlerFixture.class.getDeclaredMethod(name);
  }

  private static RestRequest request() {
    return new RestAuthorizationFilterTest.SimpleRestRequest(
        "DELETE", "/api/documents/42", Map.of(), Map.of());
  }

  private static JCustosSubject subject(Set<RoleName> roles, Set<PermissionName> permissions) {
    return new JCustosSubject("u1", "User", roles, permissions);
  }

  static final class HandlerFixture {
    @RequiresPermission("document:delete")
    void delete() {
    }

    @RequiresPolicy("sb86.step-up")
    void sensitive() {
    }
  }

  @RequiresRole("ADMIN")
  public static final class AdminHandlers {
    public void deleteAll() {
    }
  }
}
