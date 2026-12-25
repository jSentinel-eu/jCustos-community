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
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPolicy;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.policy.api.ContextPredicates;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
import eu.jsentinel.jcustos.policy.api.SubjectPredicates;
import eu.jsentinel.jcustos.policy.impl.RequiresPolicyEvaluator;
import eu.jsentinel.jcustos.policy.spi.ResourceResolver;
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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SC010 (CWE-863, CWE-639, CWE-636) end to end: a multi-tenant REST application bootstrapped
 * with {@code RestSecurity.bootstrap()} lets editors edit documents except archived ones -
 * {@code denyIf(resourceAttributeEquals("status", "ARCHIVED")).allowIf(hasAnyRole("ROLE_EDITOR"))},
 * without {@code sameTenant}. The router builds the {@link ResourceRef} with the tenant the
 * request names (header {@code X-Tenant}); the resolver declares the tenant each document is
 * stored under. Up to 00.86.00 naming another tenant made the reference resolve to nothing, the
 * deny rule did not apply and the role granted. A real JDK {@link HttpServer} on loopback routes
 * every request through the real filter.
 */
@DisplayName("SC010 - a deny rule over resource attributes cannot be bypassed by naming another tenant")
class RestDenyRulePolicyHttpTest {

  private static final String USER_HEADER = "X-Test-User";
  private static final String TENANT_HEADER = "X-Tenant";
  private static final String DOCUMENTS = "/api/documents/";
  private static final String POLICY = "docs.edit";
  private static final String ACME = "acme";

  private final RecordingAuditSink recording = new RecordingAuditSink();
  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RestSubjectResolver subjects = RestDenyRulePolicyHttpTest::resolve;
  private HttpServer server;
  private String base;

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
        .policies(p -> p
            .register(Policy.named(POLICY)
                .denyIf(ContextPredicates.resourceAttributeEquals("status", "ARCHIVED"))
                .allowIf(SubjectPredicates.hasAnyRole("ROLE_EDITOR"))
                .build())
            .resourceResolver(new StoredDocuments()))
        .install();
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(DOCUMENTS, this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + DOCUMENTS;
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("PUT on the archived acme document naming globex: 403, the handler does not run, one audited denial")
  void archivedDocumentClaimedForAnotherTenant_isForbidden() throws Exception {
    recording.clear();

    assertEquals(HttpStatus.FORBIDDEN.code(), put("alice", "globex", "7").statusCode(),
        "up to 00.86.00 the deny rule did not apply and the editor role granted (200)");
    assertEquals(0, handled.get());

    List<PolicyEvaluated> evaluations = recording.all(PolicyEvaluated.class);
    assertEquals(1, evaluations.size(), "one policy evaluation: " + recording.events());
    assertEquals("Denied", evaluations.getFirst().decision());
    assertEquals(POLICY, evaluations.getFirst().policyName());
    assertEquals(RequiresPolicyEvaluator.REASON_RESOURCE_TENANT_MISMATCH,
        evaluations.getFirst().reason());
  }

  @Test
  @DisplayName("an invented tenant is refused the same way")
  void archivedDocumentClaimedForAnInventedTenant_isForbidden() throws Exception {
    assertEquals(HttpStatus.FORBIDDEN.code(), put("alice", "nobody", "7").statusCode());
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("controls: the own tenant meets the deny rule (403), the open acme document is served (200)")
  void ownTenant() throws Exception {
    assertEquals(HttpStatus.FORBIDDEN.code(), put("alice", ACME, "7").statusCode(),
        "document 7 is archived");
    assertEquals(0, handled.get());

    assertEquals(HttpStatus.OK.code(), put("alice", ACME, "8").statusCode(),
        "document 8 is open");
    assertEquals(1, handled.get());
  }

  private HttpResponse<String> put(String user, String tenant, String id)
      throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(URI.create(base + id))
        .header(USER_HEADER, user)
        .header(TENANT_HEADER, tenant)
        .PUT(HttpRequest.BodyPublishers.ofString("{}"))
        .build();
    return client.send(request, HttpResponse.BodyHandlers.ofString());
  }

  // ── the application side ──

  /** The router: the reference carries the tenant the request names. */
  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      exchange.getRequestBody().readAllBytes();
      Captured response = new Captured();
      String user = exchange.getRequestHeaders().getFirst(USER_HEADER);
      String tenant = exchange.getRequestHeaders().getFirst(TENANT_HEADER);
      String id = exchange.getRequestURI().getPath().substring(DOCUMENTS.length());
      RestRequest request = new ProblemJsonAllFiltersTest.SimpleRestRequest(
          exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
          Map.of(USER_HEADER, user, TENANT_HEADER, tenant), Map.of());
      Map<String, Object> attributes = new HashMap<>();
      attributes.put(ResourceRef.ATTRIBUTE_KEY, new ResourceRef("document", id, TenantId.of(tenant)));
      try {
        Method edit = DocumentHandlers.class.getMethod("edit", RestRequest.class, RestResponse.class);
        new RestAuthorizationFilter(subjects).authorizeAndHandle(request, response,
            new DocumentHandlers(handled)::edit, edit, DocumentHandlers.class, "put", attributes);
      } catch (RuntimeException | NoSuchMethodException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private static Optional<JCustosSubject> resolve(RestRequest request) {
    if ("alice".equals(request.headers().get(USER_HEADER))) {
      return Optional.of(new JCustosSubject("alice", "Alice",
          Set.of(new RoleName("ROLE_EDITOR")), Set.of()));
    }
    return Optional.empty();
  }

  public static final class DocumentHandlers {
    private final AtomicInteger handled;

    DocumentHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @RequiresPolicy(POLICY)
    public void edit(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }

  private record StoredDocument(TenantId tenant, String status) {
  }

  /** Document 7 (archived) and document 8 (open) are stored under acme. */
  private static final class StoredDocuments implements ResourceResolver<StoredDocument> {
    private final Map<String, StoredDocument> documents = Map.of(
        "7", new StoredDocument(TenantId.of(ACME), "ARCHIVED"),
        "8", new StoredDocument(TenantId.of(ACME), "OPEN"));

    @Override
    public String resourceType() {
      return "document";
    }

    @Override
    public Optional<StoredDocument> resolve(String id) {
      return Optional.ofNullable(documents.get(id));
    }

    @Override
    public Optional<TenantId> tenantOf(StoredDocument resource) {
      return Optional.of(resource.tenant());
    }

    @Override
    public Map<String, Object> attributes(StoredDocument resource) {
      return Map.of("status", resource.status());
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
