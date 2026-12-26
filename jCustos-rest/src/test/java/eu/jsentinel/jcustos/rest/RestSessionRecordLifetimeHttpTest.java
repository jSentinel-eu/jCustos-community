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
import eu.jsentinel.jcustos.audit.SessionExpired;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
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
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB60 (CWE-613): a subject resolver that reports the session id but no
 * {@code SessionMetadata} - a class that keeps the default, as every lambda does - used to
 * switch the lifetime check of the REST filters off: a three-hour-old session passed a policy
 * with a two-hour absolute lifetime. Since 00.84.30 the filters evaluate the policy against
 * the record the revocation check found. A real JDK {@link HttpServer} on loopback routes
 * every request through the real filters, with a real {@link InMemorySessionStore}.
 */
@DisplayName("REST filters over HTTP - the session record bounds the absolute lifetime without metadata (SB60)")
class RestSessionRecordLifetimeHttpTest {

  private static final String SESSION_KEY = "session-row-4711";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySessionStore store = new InMemorySessionStore();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSessionPolicy(new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(2), true, "/login"),
        Clock.systemUTC(), null));
    RestSessionRevocation.useSessionStore(store);
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestSessionRevocation.reset();
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a session created three hours ago: both filters answer 401, no handler runs, one SessionExpired per request")
  void sessionBeyondAbsoluteLifetime_isRefused() {
    saveSessionCreated(Duration.ofHours(3), Duration.ofHours(3));

    HttpResponse<String> authenticated = send("/authenticated");
    HttpResponse<String> authorized = send("/authorized");

    assertEquals(HttpStatus.UNAUTHORIZED.code(), authenticated.statusCode());
    assertEquals(HttpStatus.UNAUTHORIZED.code(), authorized.statusCode());
    assertEquals(0, handled.get(), "an expired session reaches no handler");
    // SL206: bundled per subject; after the flush the counts add up to the refused requests
    RestRefusalAudit.flushAll();
    assertEquals(2, audit.all(SessionExpired.class).stream()
            .mapToInt(SessionExpired::refusalCount).sum(),
        "every refused request is counted in a SessionExpired: " + audit.events());
    for (SessionExpired expired : audit.all(SessionExpired.class)) {
      assertEquals("alice", expired.subjectId(), "the subject of the record");
      assertEquals(SessionExpired.REASON_ABSOLUTE_LIFETIME, expired.reason());
    }
  }

  @Test
  @DisplayName("control: a session created five minutes ago passes both filters")
  void freshSession_passes() {
    saveSessionCreated(Duration.ofMinutes(5), Duration.ofMinutes(5));

    assertEquals(HttpStatus.OK.code(), send("/authenticated").statusCode());
    assertEquals(HttpStatus.OK.code(), send("/authorized").statusCode());
    assertEquals(2, handled.get());
    assertTrue(audit.all(SessionExpired.class).isEmpty(), audit.events().toString());
  }

  @Test
  @DisplayName("the record's lastActivityAt is not an idle signal: a session idle for an hour by its record still passes")
  void recordedLastActivity_isNotEvaluated() {
    // No adapter advances lastActivityAt; evaluating it would end every session one idle
    // timeout after the login. Only the absolute lifetime is taken from the record.
    saveSessionCreated(Duration.ofMinutes(60), Duration.ofMinutes(60));

    assertEquals(HttpStatus.OK.code(), send("/authenticated").statusCode());
    assertEquals(HttpStatus.OK.code(), send("/authorized").statusCode());
    assertEquals(2, handled.get());
  }

  @Test
  @DisplayName("a request without a record is not affected: the lifetime needs metadata or a record")
  void sessionWithoutRecord_passes() {
    assertEquals(HttpStatus.OK.code(), send("/authenticated").statusCode());
    assertEquals(HttpStatus.OK.code(), send("/authorized").statusCode());
    assertEquals(2, handled.get());
  }

  // ── the application side ──

  private void saveSessionCreated(Duration createdAgo, Duration lastActiveAgo) {
    Instant now = Instant.now();
    store.save(new SessionRecord(SessionId.of(SESSION_KEY), new SubjectId("alice"),
        TenantId.DEFAULT, now.minus(createdAgo), now.minus(lastActiveAgo),
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));
  }

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String path = exchange.getRequestURI().getPath();
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), path, Map.of(), Map.of());
      RestHandler handler = (req, res) -> {
        handled.incrementAndGet();
        res.status(HttpStatus.OK.code());
      };
      try {
        if (path.endsWith("/authenticated")) {
          new RestAuthenticationFilter(new SessionIdOnlyResolver())
              .requireAuthenticated(request, response, handler);
        } else {
          Method method = Handlers.class.getDeclaredMethod("read");
          new RestAuthorizationFilter(new SessionIdOnlyResolver())
              .authorizeAndHandle(request, response, handler, method, Handlers.class);
        }
      } catch (RuntimeException | NoSuchMethodException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  private HttpResponse<String> send(String path) {
    try {
      return client.send(HttpRequest.newBuilder(URI.create(base + path)).GET().build(),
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

  /** Reports alice and the key of her session record, but keeps the default metadata. */
  private static final class SessionIdOnlyResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.of(new JCustosSubject("alice", "Alice", Set.of(),
          Set.of(new PermissionName("report:read"))));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return Optional.of(SessionId.of(SESSION_KEY));
    }
  }

  static final class Handlers {
    @RequiresPermission("report:read")
    void read() {
    }
  }
}
