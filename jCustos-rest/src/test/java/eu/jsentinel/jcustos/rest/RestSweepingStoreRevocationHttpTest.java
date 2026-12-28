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
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.session.SweepingSessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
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
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL058 and SL059 (CWE-613): a session revoked by status in a {@link SweepingSessionStore} is
 * refused by a node that never saw it, in the default mode {@code requireRecord(false)}. Until
 * 00.87.00 a retention of {@code ChronoUnit.FOREVER} made every read of the revoked record throw,
 * so the filter skipped the revocation check (SL058), and a revocation written with
 * {@code withStatus(REVOKED)} two hours after the login was purged at once by a one-hour retention
 * (SL059). A real JDK {@link HttpServer} on loopback routes every request through the real
 * {@link RestAuthenticationFilter}; the session id comes from a request header.
 */
@DisplayName("SL058/SL059/SC080: REST - a revocation in a sweeping store is refused on a fresh node")
class RestSweepingStoreRevocationHttpTest {

  private static final String SESSION_HEADER = "X-Session-Id";
  private static final SubjectId CAROL = new SubjectId("carol");
  private static final String STOLEN = "sid-carol-stolen-sl058";
  private static final String OTHER = "sid-carol-other-sl058";

  private final HttpClient client = HttpClient.newHttpClient();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemorySessionStore raw = new InMemorySessionStore();
  private SweepingSessionStore store;
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(audit);
    RestSessionRevocation.reset();
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api/report";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    client.close();
    RestSessionRevocation.reset();
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("SL058: retention FOREVER - the revoked session is answered with 401, the active one served")
  void endlessRetention_revokedSessionIsRefused() {
    store = new SweepingSessionStore(raw, TimeoutSessionPolicy.secureDefault("/login"),
        ChronoUnit.FOREVER.getDuration(), Clock.systemUTC(), null);
    StoreBackedSubjectSessionRegistry registry =
        new StoreBackedSubjectSessionRegistry(store, TenantId.DEFAULT, Clock.systemUTC());
    registry.register(CAROL, STOLEN);
    registry.register(CAROL, OTHER);
    registry.unregister(CAROL, STOLEN);

    freshNode();

    assertEquals(HttpStatus.UNAUTHORIZED.code(), send(STOLEN).statusCode(),
        "the revocation check must not be skipped for the revoked session");
    assertEquals(HttpStatus.OK.code(), send(OTHER).statusCode());
  }

  @Test
  @DisplayName("SL059: retention 1 h, withStatus(REVOKED) two hours after the login - still 401 on a fresh node")
  void shortRetention_lateRevocationIsRefused() {
    TimeoutSessionPolicy<Object> policy = new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(8), false,
            "/login"), Clock.systemUTC(), null);
    store = new SweepingSessionStore(raw, policy, Duration.ofHours(1), Clock.systemUTC(), null);
    Instant login = Instant.now().minus(Duration.ofHours(2));
    raw.save(new SessionRecord(SessionId.of(STOLEN), CAROL, TenantId.DEFAULT, login, login,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));

    // the session end of the TOTP and WebAuthn handlers until 00.87.00, kept by applications
    store.save(store.findById(SessionId.of(STOLEN)).orElseThrow().withStatus(SessionStatus.REVOKED));
    assertEquals(SessionStatus.REVOKED,
        store.findById(SessionId.of(STOLEN)).orElseThrow().status(), "read through the sweep");

    freshNode();

    assertEquals(HttpStatus.UNAUTHORIZED.code(), send(STOLEN).statusCode(),
        "the REVOKED mark must outlive the first read");
  }

  @Test
  @DisplayName("SC080: retention 1 h, revoked two hours after the login - 401 on a fresh node until the lifetime ends")
  void shortRetention_markOutlivesTheRetention() {
    Instant login = Instant.parse("2026-12-28T08:00:00Z");
    SettableClock clock = new SettableClock(login);
    TimeoutSessionPolicy<Object> policy = new TimeoutSessionPolicy<>(
        new TimeoutSessionPolicy.Config(Duration.ofMinutes(30), Duration.ofHours(8), false,
            "/login"), clock, null);
    store = new SweepingSessionStore(raw, policy, Duration.ofHours(1), clock, null);
    raw.save(new SessionRecord(SessionId.of(STOLEN), CAROL, TenantId.DEFAULT, login, login,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    clock.now = login.plus(Duration.ofHours(2));
    store.save(store.findById(SessionId.of(STOLEN)).orElseThrow().revokedAt(clock.now));

    freshNode();

    for (Duration later : new Duration[] {Duration.ofHours(3).plusSeconds(1),
        Duration.ofHours(7).plusMinutes(59)}) {
      clock.now = login.plus(later);
      assertEquals(HttpStatus.UNAUTHORIZED.code(), send(STOLEN).statusCode(),
          "until 00.86.00 the mark was purged one hour after the revocation: " + later);
    }
  }

  private void freshNode() {
    RestSessionRevocation.reset();
    RestSessionRevocation.useSessionStore(store);
    RestSessionRevocation.requireRecord(false);
  }

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String sessionId = exchange.getRequestHeaders().getFirst(SESSION_HEADER);
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
          sessionId == null ? Map.of() : Map.of(SESSION_HEADER, sessionId), Map.of());
      RestHandler handler = (req, res) -> res.status(HttpStatus.OK.code());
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
      // not needed
    }
  }

  /** A clock the test sets. */
  private static final class SettableClock extends Clock {
    private volatile Instant now;

    SettableClock(Instant now) {
      this.now = now;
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
      return now;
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
