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
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.logout.StoreBackedSubjectSessionRegistry;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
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
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC047 (CWE-613): a REST stack that checks its sessions against the {@code SessionStore}
 * ({@link RestSessionRevocation}) and has no {@link RestJCustosVersionFilter} in its chain ends
 * the session of a compromised account at the next request, once the
 * {@link RevokingCredentialChangeListener} is built with
 * {@code sessions(new StoreBackedSubjectSessionRegistry(store))}: the listener marks the record
 * {@code REVOKED}. A real JDK {@link HttpServer} on loopback, real in-memory stores and
 * {@link HttpClient}; no test doubles.
 */
@DisplayName("SC047 - a compromised account loses its REST session through the session store")
class RestStatusChangeRevokesSessionRecordHttpTest {

  private static final String COOKIE = "SC047_SESSION";
  private static final String ALICE = "alice";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryCredentialStore credentials = new InMemoryCredentialStore();
  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  private final InMemorySessionStore sessionStore = new InMemorySessionStore();
  private final CredentialLifecycleService plainLifecycle =
      new CredentialLifecycleService(credentials, audit, Clock.systemUTC());
  private final SecureRandom random = new SecureRandom();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(audit);
    RestSessionRevocation.reset();
    RestSessionRevocation.useSessionStore(sessionStore);
    Instant now = Instant.now();
    credentials.register(new CredentialRecord(ALICE, "$unused$", CredentialStatus.ACTIVE, 1L,
        now, now));
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestSessionRevocation.reset();
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("200, ACTIVE -> COMPROMISED with the session step: the same cookie gets 401 and a SessionInvalidated")
  void compromisedEndsTheSession() {
    CredentialLifecycleService lifecycle = plainLifecycle.withCredentialChangeListener(
        RevokingCredentialChangeListener.builder().versionStore(versions)
            .sessions(new StoreBackedSubjectSessionRegistry(sessionStore))
            .failClosed().build());
    String cookie = signIn();
    assertEquals(HttpStatus.OK.code(), get(cookie).statusCode());

    assertInstanceOf(CredentialUpdateResult.Updated.class,
        lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED,
            "incident"));

    assertEquals(HttpStatus.UNAUTHORIZED.code(), get(cookie).statusCode());
    assertEquals(1, handled.get(), "only the request before the change reached the handler");
    assertEquals(RestSessionRevocation.REASON_REVOKED,
        audit.all(SessionInvalidated.class).getFirst().reason(), audit.events().toString());
    assertEquals(SessionStatus.REVOKED, sessionStore.findById(new SessionId(sessionIdOf(cookie)))
        .orElseThrow().status());
  }

  @Test
  @DisplayName("control: a listener with the version store only leaves the record ACTIVE - the gap SC047 closes")
  void withoutTheSessionStepTheSessionSurvives() {
    CredentialLifecycleService lifecycle = plainLifecycle.withCredentialChangeListener(
        RevokingCredentialChangeListener.builder().versionStore(versions).failClosed().build());
    String cookie = signIn();

    lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.COMPROMISED,
        "incident");

    assertEquals(HttpStatus.OK.code(), get(cookie).statusCode());
    assertTrue(audit.all(SessionInvalidated.class).isEmpty(), audit.events().toString());
  }

  // -- the application side --

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      String path = exchange.getRequestURI().getPath();
      if (path.equals("/login")) {
        login(exchange);
        return;
      }
      Map<String, String> headers = new LinkedHashMap<>();
      String cookie = exchange.getRequestHeaders().getFirst("Cookie");
      if (cookie != null) {
        headers.put("Cookie", cookie);
      }
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), path, headers, Map.of());
      Captured response = new Captured();
      SessionResolver resolver = new SessionResolver();
      if (RestSessionRevocation.allow(resolver, request, response)) {
        if (resolver.resolveSubject(request).isPresent()) {
          handled.incrementAndGet();
          response.status(HttpStatus.OK.code());
        } else {
          response.status(HttpStatus.UNAUTHORIZED.code());
        }
      }
      response.headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  /** The sign-in itself is not under test: it records an ACTIVE session for alice. */
  private void login(HttpExchange exchange) throws IOException {
    byte[] id = new byte[16];
    random.nextBytes(id);
    String sessionId = HexFormat.of().formatHex(id);
    Instant now = Instant.now();
    sessionStore.save(new SessionRecord(new SessionId(sessionId), SubjectId.of(ALICE),
        TenantId.DEFAULT, now, now, JCustosVersion.INITIAL, SessionStatus.ACTIVE));
    exchange.getResponseHeaders().set("Set-Cookie", COOKIE + "=" + sessionId + "; HttpOnly");
    exchange.sendResponseHeaders(HttpStatus.OK.code(), -1);
  }

  private final class SessionResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return sessionId(request).flatMap(id -> sessionStore.findById(new SessionId(id)))
          .map(record -> new JCustosSubject(record.subjectId().value(), "Alice", Set.of(),
              Set.of()));
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return sessionId(request).map(SessionId::new);
    }

    private Optional<String> sessionId(RestRequest request) {
      String header = request.headers().get("Cookie");
      return header == null ? Optional.empty() : Optional.of(sessionIdOf(header));
    }
  }

  private static String sessionIdOf(String cookie) {
    for (String part : cookie.split(";")) {
      String trimmed = part.trim();
      if (trimmed.startsWith(COOKIE + "=")) {
        return trimmed.substring(COOKIE.length() + 1);
      }
    }
    return "";
  }

  // -- the client side --

  private String signIn() {
    HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create(base + "/login"))
        .POST(HttpRequest.BodyPublishers.noBody()).build());
    assertEquals(HttpStatus.OK.code(), response.statusCode());
    String setCookie = response.headers().firstValue("Set-Cookie").orElseThrow();
    return setCookie.substring(0, setCookie.indexOf(';'));
  }

  private HttpResponse<String> get(String cookie) {
    return send(HttpRequest.newBuilder(URI.create(base + "/api/report")).header("Cookie", cookie)
        .GET().build());
  }

  private HttpResponse<String> send(HttpRequest request) {
    try {
      return client.send(request, HttpResponse.BodyHandlers.ofString());
    } catch (IOException failure) {
      throw new IllegalStateException(failure);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(interrupted);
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
