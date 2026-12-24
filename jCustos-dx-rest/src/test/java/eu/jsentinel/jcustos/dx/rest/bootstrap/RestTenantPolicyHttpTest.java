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
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.api.ResourceRef;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SB16 (CWE-639, CWE-863) end to end: a multi-tenant REST application bootstrapped with
 * {@code RestSecurity.bootstrap()} isolates tenants with
 * {@code allOf(sameTenant, ownerOrAdmin)}. The router builds the {@link ResourceRef} with the
 * tenant the request names (header {@code X-Tenant}, standing in for a subdomain) - a claim. The
 * registered resolver knows the tenant each document is stored under. A real JDK
 * {@link HttpServer} on loopback routes every request through the real filter.
 */
@DisplayName("SB16 - @RequiresPolicy with sameTenant over HTTP checks the stored tenant")
class RestTenantPolicyHttpTest {

  private static final String USER_HEADER = "X-Test-User";
  private static final String TENANT_HEADER = "X-Tenant";
  private static final String DOCUMENTS = "/api/documents/";
  private static final String POLICY = "docs.tenant-and-owner";

  /** The application's user directory: alice administrates acme, bob is a plain globex user. */
  private static final Map<String, TenantId> USER_TENANTS =
      Map.of("alice", TenantId.of("acme"), "bob", TenantId.of("globex"));

  private final RecordingAuditSink recording = new RecordingAuditSink();
  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RestSubjectResolver subjects = RestTenantPolicyHttpTest::resolve;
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
            .register(JCustosPolicies.allOf(POLICY,
                JCustosPolicies.sameTenant("docs.same-tenant"),
                JCustosPolicies.ownerOrAdmin("document", "ownerId")))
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
  @DisplayName("the acme administrator naming her own tenant for the globex document gets 403, the handler does not run")
  void foreignDocumentClaimedAsOwnTenant_isForbidden() throws Exception {
    recording.clear();

    assertEquals(HttpStatus.FORBIDDEN.code(), get("alice", "acme", "42").statusCode(),
        "document 42 is stored under globex; up to 00.84.20 the claimed acme tenant admitted her");
    assertEquals(0, handled.get());

    List<PolicyEvaluated> denials = recording.all(PolicyEvaluated.class).stream()
        .filter(event -> "Denied".equals(event.decision()))
        .toList();
    assertEquals(1, denials.size(), "one audited denial: " + recording.events());
    assertEquals(POLICY, denials.getFirst().policyName());
    assertEquals("alice", denials.getFirst().subjectId());
  }

  @Test
  @DisplayName("the globex owner of the document gets 200")
  void ownerInStoredTenant_isServed() throws Exception {
    assertEquals(HttpStatus.OK.code(), get("bob", "globex", "42").statusCode());
    assertEquals(1, handled.get());
  }

  @Test
  @DisplayName("naming the foreign tenant does not help either, and an own document is still served")
  void otherCombinations() throws Exception {
    assertEquals(HttpStatus.FORBIDDEN.code(), get("alice", "globex", "42").statusCode(),
        "the subject's tenant acme differs from the stored globex");
    assertEquals(HttpStatus.FORBIDDEN.code(), get("alice", "acme", "99").statusCode(),
        "an unknown document is denied");
    assertEquals(0, handled.get());

    assertEquals(HttpStatus.OK.code(), get("alice", "acme", "7").statusCode(),
        "document 7 is stored under acme");
    assertEquals(1, handled.get());
  }

  private HttpResponse<String> get(String user, String tenant, String id)
      throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(URI.create(base + id))
        .header(USER_HEADER, user)
        .header(TENANT_HEADER, tenant)
        .GET()
        .build();
    return client.send(request, HttpResponse.BodyHandlers.ofString());
  }

  // ── the application side ──

  /**
   * The router: the reference carries the tenant the request names; the subject's tenant comes
   * from the application's user directory.
   */
  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String user = exchange.getRequestHeaders().getFirst(USER_HEADER);
      String tenant = exchange.getRequestHeaders().getFirst(TENANT_HEADER);
      String id = exchange.getRequestURI().getPath().substring(DOCUMENTS.length());
      RestRequest request = new ProblemJsonAllFiltersTest.SimpleRestRequest(
          exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
          Map.of(USER_HEADER, user, TENANT_HEADER, tenant), Map.of());
      Map<String, Object> attributes = new HashMap<>();
      attributes.put(ResourceRef.ATTRIBUTE_KEY, new ResourceRef("document", id, TenantId.of(tenant)));
      Optional.ofNullable(USER_TENANTS.get(user))
          .ifPresent(t -> attributes.put(JCustosPolicies.SUBJECT_TENANT_KEY, t));
      try {
        Method read = DocumentHandlers.class.getMethod("read", RestRequest.class, RestResponse.class);
        new RestAuthorizationFilter(subjects).authorizeAndHandle(request, response,
            new DocumentHandlers(handled)::read, read, DocumentHandlers.class, "get", attributes);
      } catch (RuntimeException | NoSuchMethodException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private static Optional<JCustosSubject> resolve(RestRequest request) {
    String user = request.headers().get(USER_HEADER);
    if ("alice".equals(user)) {
      return Optional.of(new JCustosSubject("alice", "Alice", Set.of(new RoleName("ROLE_ADMIN")), Set.of()));
    }
    if ("bob".equals(user)) {
      return Optional.of(new JCustosSubject("bob", "Bob", Set.of(new RoleName("ROLE_USER")), Set.of()));
    }
    return Optional.empty();
  }

  public static final class DocumentHandlers {
    private final AtomicInteger handled;

    DocumentHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @RequiresPolicy(POLICY)
    public void read(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }

  private record StoredDocument(TenantId tenant, String ownerId) {
  }

  /** Document 42 is stored under globex (owner bob), document 7 under acme (owner alice). */
  private static final class StoredDocuments implements ResourceResolver<StoredDocument> {
    private final Map<String, StoredDocument> documents = Map.of(
        "42", new StoredDocument(TenantId.of("globex"), "bob"),
        "7", new StoredDocument(TenantId.of("acme"), "alice"));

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
      return Map.of("ownerId", resource.ownerId());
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
}
