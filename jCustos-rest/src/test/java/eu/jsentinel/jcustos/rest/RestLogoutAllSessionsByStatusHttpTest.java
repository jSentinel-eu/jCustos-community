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
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.LogoutScope;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SB29 (CWE-613): a logout of all sessions of a subject through
 * {@link SubjectClearingLogoutService} over a {@link StoreBackedSubjectSessionRegistry} must
 * end the sessions on a node that never saw them, in the default mode
 * {@code requireRecord(false)}. Until 00.84.30 the registry deleted the records - an earlier
 * {@code REVOKED} one included - and such a node served both sessions again. A real JDK
 * {@link HttpServer} on loopback routes every request through the real
 * {@link RestAuthenticationFilter}; the session id comes from a request header.
 */
@DisplayName("SB29: REST - a logout of all sessions is refused on a node without seen-memory")
class RestLogoutAllSessionsByStatusHttpTest {

  private static final String SESSION_HEADER = "X-Session-Id";
  private static final SubjectId CAROL = new SubjectId("carol");
  private static final String STOLEN = "sid-carol-stolen";
  private static final String OTHER = "sid-carol-other";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySessionStore store = new InMemorySessionStore();
  private final StoreBackedSubjectSessionRegistry registry =
      new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, Clock.systemUTC());
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(audit);
    RestSessionRevocation.reset();
    RestSessionRevocation.useSessionStore(store);
    RestSessionRevocation.requireRecord(false);
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api/report";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestSessionRevocation.reset();
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("after logout(carol, AllSessionsOfSubject) a node that never saw the sessions answers 401 for both, one SessionInvalidated(Revoked) each")
  void logoutAllSessions_isRefusedOnAFreshNode() {
    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);
    // the administrator revoked the stolen session by status first
    store.save(store.findById(SessionId.of(STOLEN)).orElseThrow().withStatus(SessionStatus.REVOKED));
    assertEquals(HttpStatus.OK.code(), send(OTHER).statusCode(), "control: the other session is served");

    // incident response: the password change ends every session of carol
    new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class, registry, audit)
        .logout(CAROL, LogoutScope.AllSessionsOfSubject);

    // a node that never saw the sessions: a second node, or this one after a restart
    freshNode();
    handled.set(0);
    audit.clear();

    for (String sessionId : List.of(STOLEN, OTHER)) {
      int before = audit.all(SessionInvalidated.class).size();
      assertEquals(HttpStatus.UNAUTHORIZED.code(), send(sessionId).statusCode(),
          sessionId + " must be refused on a node without seen-memory");
      List<SessionInvalidated> events = audit.all(SessionInvalidated.class);
      assertEquals(before + 1, events.size(), "exactly one SessionInvalidated per request: " + events);
      SessionInvalidated event = events.getLast();
      assertEquals(RestSessionRevocation.REASON_REVOKED, event.reason());
      assertEquals(SessionRef.of(sessionId), event.sessionId());
    }
    assertEquals(0, handled.get(), "no handler runs for a revoked session");
  }

  @Test
  @DisplayName("a refresh by register after the logout does not bring either session back on any node")
  void registerAfterLogout_doesNotReviveOnAnyNode() {
    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);
    new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class, registry, audit)
        .logout(CAROL, LogoutScope.AllSessionsOfSubject);

    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);
    freshNode();

    assertEquals(HttpStatus.UNAUTHORIZED.code(), send(STOLEN).statusCode());
    assertEquals(HttpStatus.UNAUTHORIZED.code(), send(OTHER).statusCode());
    assertEquals(0, handled.get());
  }

  private void freshNode() {
    RestSessionRevocation.reset();
    RestSessionRevocation.useSessionStore(store);
    RestSessionRevocation.requireRecord(false);
  }

  // ── the application side ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String sessionId = exchange.getRequestHeaders().getFirst(SESSION_HEADER);
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
          sessionId == null ? Map.of() : Map.of(SESSION_HEADER, sessionId), Map.of());
      RestHandler handler = (req, res) -> {
        handled.incrementAndGet();
        res.status(HttpStatus.OK.code());
      };
      try {
        new RestAuthenticationFilter(new HeaderSessionResolver())
            .requireAuthenticated(request, response, handler);
      } catch (RuntimeException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private HttpResponse<String> send(String sessionId) {
    try {
      return client.send(HttpRequest.newBuilder(URI.create(base))
              .header(SESSION_HEADER, sessionId).GET().build(),
          HttpResponse.BodyHandlers.ofString());
    } catch (IOException failure) {
      throw new IllegalStateException(failure);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(interrupted);
    }
  }

  // ── fixtures ──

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

  /** Reports carol, and the session id the request carries in its header. */
  private static final class HeaderSessionResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.of(new JCustosSubject("carol", "Carol", Set.of(), Set.of()));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return Optional.ofNullable(request.headers().get(SESSION_HEADER)).map(SessionId::of);
    }
  }
}
