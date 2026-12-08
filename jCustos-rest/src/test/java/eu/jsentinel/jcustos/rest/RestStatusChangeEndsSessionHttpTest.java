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
import eu.jsentinel.jcustos.audit.SessionStale;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleDecision;
import eu.jsentinel.jcustos.credential.lifecycle.CredentialLifecycleService;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.PasswordHashingServices;
import eu.jsentinel.jcustos.credential.store.CredentialRecord;
import eu.jsentinel.jcustos.credential.store.CredentialStatus;
import eu.jsentinel.jcustos.credential.store.CredentialUpdateResult;
import eu.jsentinel.jcustos.credential.store.InMemoryCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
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
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB20 (CWE-613, CWE-284): disabling an account through
 * {@link CredentialLifecycleService#transition} ends the HTTP session it already
 * holds, once the service is wired with
 * {@link RevokingCredentialChangeListener}. The listener raises the subject's
 * security version; {@link RestJCustosVersionFilter} compares it with the
 * version the session captured at sign-in and answers {@code 401}. A real JDK
 * {@link HttpServer} on loopback, a real password check, real in-memory stores
 * and {@link HttpClient}; no test doubles.
 */
@DisplayName("SB20 — a disabled account loses its REST session at the next request")
class RestStatusChangeEndsSessionHttpTest {

  private static final String COOKIE = "SB20_SESSION";
  private static final String ALICE = "alice";
  private static final String PASSWORD = "correct horse battery staple";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryCredentialStore credentials = new InMemoryCredentialStore();
  private final InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
  private final PasswordHashingService hashing = PasswordHashingServices.defaults();
  private final CredentialLifecycleService plainLifecycle =
      new CredentialLifecycleService(credentials, audit, Clock.systemUTC());
  /** Session id -> what the server captured at sign-in. */
  private final Map<String, LoginSession> sessions = new ConcurrentHashMap<>();
  private final SecureRandom random = new SecureRandom();
  private HttpServer server;
  private String base;

  private record LoginSession(SubjectId subject, JCustosVersion versionAtLogin) {
  }

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(audit);
    Instant now = Instant.now();
    credentials.register(new CredentialRecord(ALICE,
        hashing.hash(PASSWORD.toCharArray()).encodedHash(), CredentialStatus.ACTIVE, 1L, now, now));
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    RestDecisionContext.reset();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("sign in, 200 with the session cookie, ACTIVE -> DISABLED with the listener: the same cookie gets 401")
  void disableEndsTheSession() {
    CredentialLifecycleService lifecycle = plainLifecycle.withCredentialChangeListener(
        RevokingCredentialChangeListener.builder().versionStore(versions).build());
    String cookie = signIn();
    assertEquals(HttpStatus.OK.code(), get("/api/report", cookie).statusCode());

    assertInstanceOf(CredentialUpdateResult.Updated.class,
        lifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED,
            "offboarding"));

    HttpResponse<String> after = get("/api/report", cookie);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), after.statusCode());
    assertEquals(Optional.of(RestJCustosVersionFilter.SESSION_STALE_CHALLENGE),
        after.headers().firstValue("WWW-Authenticate"));
    assertEquals(1, handled.get(), "only the request before the status change reached the handler");
    assertEquals(1, audit.all(SessionStale.class).size(), audit.events().toString());
    assertEquals(HttpStatus.UNAUTHORIZED.code(), signInStatus(),
        "the password sign-in refuses the disabled account as before");
  }

  @Test
  @DisplayName("control: without the listener the session outlives the status change - the gap SB20 closes")
  void withoutListenerTheSessionSurvives() {
    String cookie = signIn();

    assertInstanceOf(CredentialUpdateResult.Updated.class,
        plainLifecycle.transition(ALICE, CredentialStatus.ACTIVE, CredentialStatus.DISABLED,
            "offboarding"));

    assertEquals(HttpStatus.OK.code(), get("/api/report", cookie).statusCode());
    assertTrue(audit.all(SessionStale.class).isEmpty(), audit.events().toString());
  }

  // ── the application side ──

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
      RestJCustosVersionFilter filter = new RestJCustosVersionFilter(new SessionResolver(),
          new JCustosVersionEnforcer(versions, audit));
      if (filter.allow(request, response)) {
        if (new SessionResolver().resolveSubject(request).isPresent()) {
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

  /** A real password check against the credential store and its lifecycle decision. */
  private void login(HttpExchange exchange) throws IOException {
    String[] form = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)
        .split("\n", 2);
    Optional<CredentialRecord> record = credentials.findByUsername(form[0]);
    boolean admitted = record.isPresent()
        && hashing.verify(form[1].toCharArray(), record.get().encodedHash())
            instanceof CredentialVerificationResult.Verified
        && plainLifecycle.decide(record.get().status())
            instanceof CredentialLifecycleDecision.Proceed;
    if (!admitted) {
      exchange.sendResponseHeaders(HttpStatus.UNAUTHORIZED.code(), -1);
      return;
    }
    SubjectId subject = SubjectId.of(record.get().username());
    byte[] id = new byte[16];
    random.nextBytes(id);
    String sessionId = HexFormat.of().formatHex(id);
    sessions.put(sessionId, new LoginSession(subject,
        versions.current(new JCustosVersionKey(TenantId.DEFAULT, subject))));
    exchange.getResponseHeaders().set("Set-Cookie", COOKIE + "=" + sessionId + "; HttpOnly");
    exchange.sendResponseHeaders(HttpStatus.OK.code(), -1);
  }

  private final class SessionResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return session(request).map(s ->
          new JCustosSubject(s.subject().value(), "Alice", Set.of(), Set.of()));
    }

    @Override
    public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
      return sessionId(request).flatMap(id -> Optional.ofNullable(sessions.get(id))
          .map(s -> new RestJCustosVersionContext(s.subject(), TenantId.DEFAULT,
              s.versionAtLogin(), id)));
    }

    private Optional<LoginSession> session(RestRequest request) {
      return sessionId(request).map(sessions::get);
    }

    private Optional<String> sessionId(RestRequest request) {
      String header = request.headers().get("Cookie");
      if (header == null) {
        return Optional.empty();
      }
      for (String part : header.split(";")) {
        String trimmed = part.trim();
        if (trimmed.startsWith(COOKIE + "=")) {
          return Optional.of(trimmed.substring(COOKIE.length() + 1));
        }
      }
      return Optional.empty();
    }
  }

  // ── the client side ──

  private String signIn() {
    HttpResponse<String> response = postLogin();
    assertEquals(HttpStatus.OK.code(), response.statusCode());
    String setCookie = response.headers().firstValue("Set-Cookie").orElseThrow();
    return setCookie.substring(0, setCookie.indexOf(';'));
  }

  private int signInStatus() {
    return postLogin().statusCode();
  }

  private HttpResponse<String> postLogin() {
    return send(HttpRequest.newBuilder(URI.create(base + "/login"))
        .POST(HttpRequest.BodyPublishers.ofString(ALICE + "\n" + PASSWORD)).build());
  }

  private HttpResponse<String> get(String path, String cookie) {
    return send(HttpRequest.newBuilder(URI.create(base + path)).header("Cookie", cookie)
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
      // the status and the challenge are what this test looks at
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }
}
