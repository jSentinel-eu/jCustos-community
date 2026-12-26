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
import eu.jsentinel.jcustos.audit.AuditFieldLimits;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL207 (CWE-117, CWE-116): every REST producer records the request path in one spelling,
 * scrubbed and bounded. A real JDK {@link HttpServer} on loopback (port 0) with an adapter that
 * hands the filters {@code getRequestURI().getPath()} - the decoded path -, the real
 * {@link RestAuthorizationFilter}, {@link RestAuthenticationFilter}, an installed
 * {@link RestOriginGuard} and the {@link RestJCustosVersionFilter} with a real
 * {@link JCustosVersionEnforcer} and a drifted security version, all publishing to a real
 * {@link RingBufferAuditSink}. No mocks.
 *
 * <p>Before the fix only {@link RestAuthorizationFilter} scrubbed the path (JS-SEC-031); the
 * authentication filter, the origin guard and the version filter recorded CR, LF, spaces and
 * U+2028 as the client sent them, so a sink without its own masking showed a forged line.</p>
 */
@DisplayName("REST audit: every producer records the request path scrubbed and bounded (SL207)")
class RestAuditRouteScrubHttpTest {

  private static final String PRODUCER_HEADER = "X-Test-Producer";
  private static final String PEER_HEADER = "X-Test-Peer";
  private static final List<String> PRODUCERS =
      List.of("authorization", "authentication", "origin-guard", "version");
  private static final SubjectId ALICE = new SubjectId("alice");

  private final RingBufferAuditSink ring = new RingBufferAuditSink(256);
  private final HttpClient client = HttpClient.newHttpClient();
  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  private RestRefusalAudit previous;
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    CompositeAuditService audit = new CompositeAuditService(ring);
    JCustosServiceResolver.setJCustosAuditService(audit);
    previous = RestRefusalAudit.use(new RestRefusalAudit(
        java.time.Clock.systemUTC(), RestRefusalAudit.MAX_TRACKED_KEYS));
    // alice's security version moved on since her session started: the version filter refuses
    versions.increment(new JCustosVersionKey(TenantId.DEFAULT, ALICE));
    RestSubjectResolver anonymous = request -> Optional.empty();
    RestSubjectResolver stale = new RestSubjectResolver() {
      @Override
      public Optional<JCustosSubject> resolveSubject(RestRequest request) {
        return Optional.empty();
      }

      @Override
      public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
        return Optional.of(new RestJCustosVersionContext(
            ALICE, TenantId.DEFAULT, JCustosVersion.INITIAL, "sid-alice"));
      }
    };
    RestAuthorizationFilter authorization = new RestAuthorizationFilter(anonymous);
    RestAuthenticationFilter authentication = new RestAuthenticationFilter(anonymous);
    RestJCustosVersionFilter version = new RestJCustosVersionFilter(
        stale, new JCustosVersionEnforcer(versions, audit));
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/", exchange -> {
      try (exchange) {
        Captured response = new Captured();
        RestRequest request = new ExchangeRequest(exchange.getRequestMethod(),
            exchange.getRequestURI().getPath(), exchange.getRequestHeaders());
        switch (request.headerValues(PRODUCER_HEADER).getFirst()) {
          case "authorization" -> authorization.authorizeAndHandle(request, response,
              (rq, rs) -> { }, AdminHandlers.class.getMethod("report"), AdminHandlers.class);
          case "authentication", "origin-guard" ->
              authentication.requireAuthenticated(request, response, (rq, rs) -> { });
          case "version" -> version.allow(request, response);
          default -> throw new IllegalArgumentException("unknown producer");
        }
        response.writeTo(exchange);
      } catch (NoSuchMethodException wiring) {
        throw new IllegalStateException(wiring);
      }
    });
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestRefusalAudit.use(previous);
    RestOriginGuard.reset();
    JCustosServiceResolver.resetAll();
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {
      "/api/x%0d%0a2026-12-02T10:00:00Z%20AccessGranted%20subject=admin%20route=/api/admin",
      "/api/orders%20and%20more",
      "/api/line%E2%80%A8separator%E2%80%A9paragraph",
      "LONG"})
  @DisplayName("an attacker-chosen path reaches every audit event scrubbed, bounded and in one spelling")
  void attackerPath_isScrubbedByEveryProducer(String encoded) throws Exception {
    String path = "LONG".equals(encoded) ? "/api/" + "a".repeat(5_000) : encoded;
    String decoded = URLDecoder.decode(path.replace("+", "%2B"), StandardCharsets.UTF_8);

    List<String> routes = routesOfEveryProducer(path);

    for (String route : routes) {
      assertFalse(route.contains("\r") || route.contains("\n"), route);
      assertFalse(route.contains(" "), route);
      assertFalse(route.contains(" ") || route.contains(" "), route);
      assertTrue(route.length() <= AuditFieldLimits.MAX_FIELD_LENGTH, "length " + route.length());
    }
    assertEquals(1, Set.copyOf(routes).size(), "one spelling for every producer: " + routes);
    assertEquals(RestAuditRoutes.of(decoded), routes.getFirst());
  }

  @Test
  @DisplayName("counter-check: an ordinary path appears unchanged in all four events")
  void ordinaryPath_isKept() throws Exception {
    assertEquals(List.of("/api/orders/42", "/api/orders/42", "/api/orders/42", "/api/orders/42"),
        routesOfEveryProducer("/api/orders/42"));
  }

  /** The route of the event each producer publishes for {@code path}, in {@link #PRODUCERS} order. */
  private List<String> routesOfEveryProducer(String path) throws Exception {
    RestOriginGuard.reset();
    assertEquals(HttpStatus.UNAUTHORIZED.code(), send(path, "authorization", "GET"));
    assertEquals(HttpStatus.UNAUTHORIZED.code(), send(path, "authentication", "GET"));
    assertEquals(HttpStatus.UNAUTHORIZED.code(), send(path, "version", "GET"));
    RestOriginGuard.install(RestOriginGuard.sameOrigin());
    assertEquals(HttpStatus.FORBIDDEN.code(), send(path, "origin-guard", "POST"));
    RestOriginGuard.reset();

    List<AccessDenied> denied = ring.query(AuditQuery.all()).stream()
        .filter(AccessDenied.class::isInstance).map(AccessDenied.class::cast).toList();
    List<SessionStale> stale = ring.query(AuditQuery.all()).stream()
        .filter(SessionStale.class::isInstance).map(SessionStale.class::cast).toList();
    assertEquals(3, denied.size(), denied.toString());
    assertEquals(1, stale.size(), stale.toString());
    String guard = denied.stream()
        .filter(event -> RestOriginGuard.REASON_ORIGIN_MISMATCH.equals(event.reason()))
        .findFirst().orElseThrow().route();
    List<AccessDenied> unauthenticated = denied.stream()
        .filter(event -> !RestOriginGuard.REASON_ORIGIN_MISMATCH.equals(event.reason()))
        .toList();
    return List.of(unauthenticated.get(0).route(), unauthenticated.get(1).route(), guard,
        stale.getFirst().route());
  }

  private int send(String path, String producer, String method)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(base + path))
        .header(PRODUCER_HEADER, producer)
        // one synthetic client per producer, so no refusal is bundled with another's (SL206)
        .header(PEER_HEADER, "192.0.2." + (PRODUCERS.indexOf(producer) + 1));
    if ("POST".equals(method)) {
      builder.header("Origin", "https://attacker.example")
          .header("Sec-Fetch-Site", "cross-site")
          .POST(HttpRequest.BodyPublishers.ofString("{}"));
    } else {
      builder.GET();
    }
    return client.send(builder.build(), HttpResponse.BodyHandlers.ofString()).statusCode();
  }

  /** A handler class that requires the role ADMIN. */
  @RequiresRole("ADMIN")
  public static class AdminHandlers {
    public void report() {
    }
  }

  /** The adapter: the decoded path, every header line, the peer of the synthetic client. */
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

    @Override
    public Optional<String> remoteAddress() {
      return RestHeaderLines.values(lines, PEER_HEADER).stream().findFirst();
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
        exchange.getResponseBody().write(bytes);
      }
    }
  }
}
