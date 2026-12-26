/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL024 (CWE-694, CWE-284) end to end: a document module protects its handler with
 * {@code @RequiresPolicy("document.owner-or-admin")} from
 * {@code JCustosPolicies.ownerOrAdmin("document", "ownerId")}; a support module registers
 * {@code ownerOrAdmin("document", "ownerId", "ROLE_SUPPORT")} for an endpoint of its own. Both
 * derive the name {@code document.owner-or-admin}. Until 00.87.00 the second silently replaced
 * the first, so {@code ROLE_SUPPORT} passed every document endpoint and {@code ROLE_ADMIN} was
 * refused. Now a PRODUCTION start is refused (SL024-D2), a DEVELOPMENT start keeps the first
 * policy, and {@code namedOwnerOrAdmin(...)} gives the second policy a name of its own. A real
 * {@code RestSecurity.bootstrap()} and a real JDK {@link HttpServer} on loopback.
 */
@DisplayName("SL024 - two ownerOrAdmin policies of one resource type over HTTP")
class RestDuplicatePolicyHttpTest {

  private static final String USER_HEADER = "X-Test-User";
  private static final String DOCUMENTS = "/api/documents/";
  private static final String DOCUMENT_POLICY = "document.owner-or-admin";
  private static final String SUPPORT_POLICY = "document.owner-or-support";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RestSubjectResolver subjects = RestDuplicatePolicyHttpTest::resolve;
  private HttpServer server;
  private String base;

  @BeforeEach
  void reset() {
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop(0);
    }
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("PRODUCTION: the colliding second policy refuses the start; nothing is registered")
  void production_refusesTheStart() throws Exception {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(JCustosBootstrapMode.PRODUCTION,
            JCustosPolicies.ownerOrAdmin("document", "ownerId"),
            JCustosPolicies.ownerOrAdmin("document", "ownerId", "ROLE_SUPPORT")));

    JCustosBootstrapWarning finding = refused.warnings().stream()
        .filter(w -> "policies/duplicate-policy".equals(w.code()))
        .findFirst().orElseThrow(() -> new AssertionError(refused.warnings().toString()));
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.message().contains(DOCUMENT_POLICY), finding.message());
    assertTrue(JCustosServiceResolver.policyRegistry().find(DOCUMENT_POLICY).isEmpty(),
        "a refused start registers neither policy");

    // an application that serves anyway after the refused start grants nobody
    startServer();
    assertEquals(HttpStatus.FORBIDDEN.code(), get("support", "read").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(), get("admin", "read").statusCode());
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("DEVELOPMENT: the first policy stays in force - ROLE_ADMIN 200, ROLE_SUPPORT 403, "
      + "anonymous 401")
  void development_keepsTheFirstPolicy() throws Exception {
    Policy documents = JCustosPolicies.ownerOrAdmin("document", "ownerId");
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT, documents,
        JCustosPolicies.ownerOrAdmin("document", "ownerId", "ROLE_SUPPORT"));

    assertEquals(Severity.WARNING, runtime.warnings().stream()
        .filter(w -> "policies/duplicate-policy".equals(w.code()))
        .findFirst().orElseThrow().severity());
    assertSame(documents, JCustosServiceResolver.policyRegistry().find(DOCUMENT_POLICY)
        .orElseThrow());

    startServer();
    assertEquals(HttpStatus.OK.code(), get("admin", "read").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(), get("support", "read").statusCode(),
        "until 00.87.00 the replacing policy admitted ROLE_SUPPORT here");
    assertEquals(HttpStatus.UNAUTHORIZED.code(), get(null, "read").statusCode());
    assertEquals(1, handled.get());
  }

  @Test
  @DisplayName("namedOwnerOrAdmin: each module gets its own rule, in PRODUCTION too")
  void namedPolicies_keepBothRules() throws Exception {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.PRODUCTION,
        JCustosPolicies.ownerOrAdmin("document", "ownerId"),
        JCustosPolicies.namedOwnerOrAdmin(SUPPORT_POLICY, "document", "ownerId", "ROLE_SUPPORT"));

    assertTrue(runtime.warnings().stream()
        .noneMatch(w -> w.code().startsWith("policies/duplicate")), runtime.warnings()::toString);

    startServer();
    assertEquals(HttpStatus.OK.code(), get("admin", "read").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(), get("support", "read").statusCode());
    assertEquals(HttpStatus.OK.code(), get("support", "support").statusCode());
    assertEquals(HttpStatus.FORBIDDEN.code(), get("admin", "support").statusCode());
    assertEquals(2, handled.get());
  }

  private JCustosRuntime bootstrap(JCustosBootstrapMode mode, Policy... policies) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(subjects)
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .audit(a -> a.securityAuditService(new RecordingAuditSink()))
        .policies(p -> {
          for (Policy policy : policies) {
            p.register(policy);
          }
        })
        .install();
  }

  private void startServer() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(DOCUMENTS, this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + DOCUMENTS;
  }

  private HttpResponse<String> get(String user, String endpoint)
      throws IOException, InterruptedException {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + endpoint)).GET();
    if (user != null) {
      request.header(USER_HEADER, user);
    }
    return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  // ── the application side ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String user = exchange.getRequestHeaders().getFirst(USER_HEADER);
      String path = exchange.getRequestURI().getPath();
      String endpoint = path.substring(DOCUMENTS.length());
      RestRequest request = new ProblemJsonAllFiltersTest.SimpleRestRequest(
          exchange.getRequestMethod(), path,
          user == null ? Map.of() : Map.of(USER_HEADER, user), Map.of());
      try {
        Method method = DocumentHandlers.class.getMethod(endpoint, RestRequest.class,
            RestResponse.class);
        DocumentHandlers handlers = new DocumentHandlers(handled);
        new RestAuthorizationFilter(subjects).authorizeAndHandle(request, response,
            (req, res) -> {
              if ("support".equals(endpoint)) {
                handlers.support(req, res);
              } else {
                handlers.read(req, res);
              }
            }, method, DocumentHandlers.class);
      } catch (RuntimeException | NoSuchMethodException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private static Optional<JCustosSubject> resolve(RestRequest request) {
    String user = request.headers().get(USER_HEADER);
    if (user == null) {
      return Optional.empty();
    }
    String role = switch (user) {
      case "admin" -> "ROLE_ADMIN";
      case "support" -> "ROLE_SUPPORT";
      default -> "ROLE_USER";
    };
    return Optional.of(new JCustosSubject(user, user, Set.of(new RoleName(role)), Set.of()));
  }

  public static final class DocumentHandlers {
    private final AtomicInteger handled;

    DocumentHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    /** The document module's endpoint. */
    @RequiresPolicy(DOCUMENT_POLICY)
    public void read(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }

    /** The support module's endpoint. */
    @RequiresPolicy(SUPPORT_POLICY)
    public void support(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }

  private static final class Captured implements RestResponse {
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
      // the status is what this test looks at
    }
  }
}
