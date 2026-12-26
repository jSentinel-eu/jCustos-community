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
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.RefusalAuditThrottle;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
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
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL206 (CWE-779, CWE-770): a client without credentials no longer sets the audit volume of the
 * REST filters. A real JDK {@link HttpServer} on loopback (port 0) serves the real
 * {@link RestAuthenticationFilter}, {@link RestAuthorizationFilter} and an installed
 * {@link RestOriginGuard}; the events reach a real {@link RingBufferAuditSink} behind a real
 * {@link CompositeAuditService}, and {@link RestRefusalAudit} counts on a clock the test moves.
 * The client address is the one this adapter reports for the peer, taken from a test header,
 * so that several synthetic clients can be played over one loopback connection. No mocks.
 *
 * <p>Before the fix every anonymous request added one {@link AccessDenied} and every request of a
 * revoked session one {@link SessionInvalidated}: 1 000 requests gave 1 000 events, and an earlier
 * event in a ring buffer of 256 was gone.</p>
 */
@DisplayName("REST filters bundle the audit of refusals a client causes without credentials (SL206)")
class RestRefusalAuditHttpTest {

  private static final int FLOOD = 1_000;
  private static final String PEER_HEADER = "X-Test-Peer";
  private static final String ATTACKER = "203.0.113.7";
  private static final String REVOKED_TOKEN = "synthetic-revoked-token-0123456789";
  private static final String FOREIGN_ORIGIN = "https://attacker.example";

  private final MovableClock clock = new MovableClock(Instant.parse("2026-12-26T10:00:00Z"));
  private final RingBufferAuditSink ring = new RingBufferAuditSink(256);
  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final InMemorySessionStore sessions = new InMemorySessionStore();
  private RestRefusalAudit previous;
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    RestSessionRevocation.reset();
    JCustosServiceResolver.setJCustosAuditService(new CompositeAuditService(ring));
    previous = RestRefusalAudit.use(new RestRefusalAudit(clock, RestRefusalAudit.MAX_TRACKED_KEYS));
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    TokenResolver resolver = new TokenResolver();
    RestAuthenticationFilter authentication = new RestAuthenticationFilter(resolver);
    RestAuthorizationFilter authorization = new RestAuthorizationFilter(resolver);
    server.createContext("/auth", exchange -> serve(exchange, (request, response) ->
        authentication.requireAuthenticated(request, response, counting())));
    server.createContext("/authz", exchange -> serve(exchange, (request, response) -> {
      try {
        authorization.authorizeAndHandle(request, response, counting(),
            AdminHandlers.class.getMethod("report"), AdminHandlers.class);
      } catch (NoSuchMethodException wiring) {
        throw new IllegalStateException(wiring);
      }
    }));
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestRefusalAudit.use(previous);
    RestOriginGuard.reset();
    RestSessionRevocation.reset();
    JCustosServiceResolver.resetAll();
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"/auth/orders", "/authz/orders"})
  @DisplayName("1 000 anonymous requests of one client: a constant number of AccessDenied whose counts add up to 1 000")
  void anonymousFlood_isBundled(String path) throws Exception {
    for (int i = 0; i < FLOOD; i++) {
      assertEquals(HttpStatus.UNAUTHORIZED.code(), get(path + "/" + i, ATTACKER, null).statusCode());
    }

    List<AccessDenied> atOnce = denied();
    assertEquals(1, atOnce.size(), "only the first refusal is published within the second: " + atOnce);
    assertEquals(path + "/0", atOnce.getFirst().route(), "the event published at once keeps its route");
    assertEquals(0, handled.get());

    // the interval ends: the held-back count is published, no refusal is lost
    clock.advance(RefusalAuditThrottle.INTERVAL);
    assertEquals(1, RestRefusalAudit.publishDue());
    List<AccessDenied> all = denied();
    assertEquals(2, all.size(), all.toString());
    assertEquals(FLOOD, all.stream().mapToInt(AccessDenied::refusalCount).sum());
    AccessDenied bundle = all.get(1);
    assertEquals(FLOOD - 1, bundle.refusalCount());
    assertNull(bundle.route(), "a bundle names no route: its requests named different paths");
    assertNull(bundle.subjectId());
    assertTrue(bundle.reason().startsWith("Unauthenticated:"), bundle.reason());
  }

  @Test
  @DisplayName("1 000 forged cross-origin POSTs against the installed RestOriginGuard are bundled the same way")
  void crossOriginFlood_isBundled() throws Exception {
    RestOriginGuard.install(RestOriginGuard.sameOrigin());
    for (int i = 0; i < FLOOD; i++) {
      assertEquals(HttpStatus.FORBIDDEN.code(),
          post("/auth/orders/" + i, ATTACKER, FOREIGN_ORIGIN).statusCode());
    }

    assertEquals(1, denied().size(), denied().toString());
    RestRefusalAudit.flushAll();
    List<AccessDenied> all = denied();
    assertEquals(2, all.size(), all.toString());
    assertEquals(FLOOD, all.stream().mapToInt(AccessDenied::refusalCount).sum());
    assertTrue(all.stream().allMatch(event -> RestOriginGuard.REASON_ORIGIN_MISMATCH.equals(event.reason())));
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("a refusal of a resolved subject keeps its own event with the subject id, also after a flood")
  void forbiddenOfASubject_staysPerRequest() throws Exception {
    for (int i = 0; i < FLOOD; i++) {
      get("/authz/orders", ATTACKER, null);
    }
    for (int i = 0; i < 3; i++) {
      assertEquals(HttpStatus.FORBIDDEN.code(), get("/authz/orders", ATTACKER, "support").statusCode());
    }

    List<AccessDenied> ofSupport = denied().stream()
        .filter(event -> "support".equals(event.subjectId()))
        .toList();
    assertEquals(3, ofSupport.size(), "one event per refused request of the subject: " + ofSupport);
    assertTrue(ofSupport.stream().allMatch(event -> event.reason().startsWith("Forbidden:")
        && event.refusalCount() == 1 && "/authz/orders".equals(event.route())));
  }

  @Test
  @DisplayName("an earlier event stays in a ring buffer of 256 after 1 000 anonymous requests")
  void earlierEvidence_survivesTheFlood() throws Exception {
    JCustosServiceResolver.securityAuditService().publish(
        new AccessDenied(clock.instant(), "mallory", "/api/admin", "Forbidden:evidence"));

    for (int i = 0; i < FLOOD; i++) {
      get("/auth/orders/" + i, ATTACKER, null);
    }
    RestRefusalAudit.flushAll();

    assertTrue(denied().stream().anyMatch(event -> "Forbidden:evidence".equals(event.reason())),
        "the earlier event is still in the ring buffer: " + ring.size() + " events");
    assertEquals(0, ring.evictedCount(), "nothing was evicted");
  }

  @Test
  @DisplayName("1 000 requests of one revoked session: one SessionInvalidated at once and one bundle")
  void revokedSessionFlood_isBundled() throws Exception {
    RestSessionRevocation.useSessionStore(sessions);
    Instant login = clock.instant().minusSeconds(60);
    sessions.save(new SessionRecord(SessionId.of(SessionRef.of(REVOKED_TOKEN)), new SubjectId("alice"),
        TenantId.DEFAULT, login, login, JCustosVersion.INITIAL, SessionStatus.REVOKED));

    for (int i = 0; i < FLOOD; i++) {
      assertEquals(HttpStatus.UNAUTHORIZED.code(),
          get(i % 2 == 0 ? "/auth/orders" : "/authz/orders", ATTACKER, REVOKED_TOKEN).statusCode());
    }

    assertEquals(1, invalidated().size(), "the first refusal is published at once: " + invalidated());
    RestRefusalAudit.flushAll();
    List<SessionInvalidated> all = invalidated();
    assertEquals(2, all.size(), all.toString());
    assertEquals(FLOOD, all.stream().mapToInt(SessionInvalidated::refusalCount).sum());
    for (SessionInvalidated event : all) {
      assertEquals("alice", event.subjectId());
      assertEquals(SessionRef.of(REVOKED_TOKEN), event.sessionId());
      assertEquals(RestSessionRevocation.REASON_REVOKED, event.reason());
    }
    assertTrue(denied().isEmpty(), "a revoked session adds no AccessDenied");
  }

  @Test
  @DisplayName("more client addresses than the bound: the tracked keys stay bounded, the rest lands in the aggregate")
  void moreAddressesThanTheBound_landInTheAggregate() throws Exception {
    RestRefusalAudit bounded = new RestRefusalAudit(clock, 8);
    RestRefusalAudit.use(bounded);
    int addresses = 100;
    for (int i = 0; i < addresses; i++) {
      get("/auth/orders", "198.51.100." + i, null);
      get("/auth/orders", "198.51.100." + i, null);
    }

    assertTrue(denied().size() <= 9, "at most one event per tracked key and one aggregate: " + denied());
    assertTrue(bounded.trackedKeyCount() <= 8, "tracked keys: " + bounded.trackedKeyCount());
    RestRefusalAudit.flushAll();
    assertEquals(2 * addresses, denied().stream().mapToInt(AccessDenied::refusalCount).sum(),
        "no refusal is lost: " + denied());
    assertEquals(0, bounded.pendingRefusals());
  }

  // ── fixture ──

  private List<AccessDenied> denied() {
    return events(AccessDenied.class);
  }

  private List<SessionInvalidated> invalidated() {
    return events(SessionInvalidated.class);
  }

  private <T extends AuditEvent> List<T> events(Class<T> type) {
    return ring.query(AuditQuery.all()).stream().filter(type::isInstance).map(type::cast).toList();
  }

  private RestHandler counting() {
    return (request, response) -> handled.incrementAndGet();
  }

  private HttpResponse<String> get(String path, String peer, String token)
      throws IOException, InterruptedException {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(base + path))
        .header(PEER_HEADER, peer);
    if (token != null) {
      builder.header("Authorization", "Bearer " + token);
    }
    return client.send(builder.GET().build(), HttpResponse.BodyHandlers.ofString());
  }

  private HttpResponse<String> post(String path, String peer, String origin)
      throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(URI.create(base + path))
        .header(PEER_HEADER, peer)
        .header("Origin", origin)
        .header("Sec-Fetch-Site", "cross-site")
        .POST(HttpRequest.BodyPublishers.ofString("{}"))
        .build();
    return client.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private void serve(HttpExchange exchange, RestHandler chain) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      chain.handle(new ExchangeRequest(exchange.getRequestMethod(),
          exchange.getRequestURI().getPath(), exchange.getRequestHeaders()), response);
      response.writeTo(exchange);
    }
  }

  /** A handler class that requires the role ADMIN for every operation. */
  @RequiresRole("ADMIN")
  public static class AdminHandlers {
    public void report() {
    }
  }

  /** Bearer tokens name the subject; the revoked token names alice's session. */
  private static final class TokenResolver implements RestSubjectResolver {
    private final BearerTokenExtractor extractor = new BearerTokenExtractor();

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return extractor.extract(request).map(token -> REVOKED_TOKEN.equals(token)
          ? new JCustosSubject("alice", "Alice", Set.of(new RoleName("ADMIN")), Set.of())
          : new JCustosSubject(token, token, Set.of(), Set.of()));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return extractor.extract(request).map(token -> SessionId.of(SessionRef.of(token)));
    }
  }

  /** The adapter: the decoded path, every header line, and the peer of the synthetic client. */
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

  /** A real clock whose instant the test sets. */
  static final class MovableClock extends Clock {
    private final AtomicReference<Instant> now;

    MovableClock(Instant start) {
      this.now = new AtomicReference<>(start);
    }

    void advance(java.time.Duration by) {
      now.updateAndGet(instant -> instant.plus(by));
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now.get();
    }
  }
}
