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
package eu.jsentinel.jcustos.identity.oidc.rest;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticated;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticatedEvaluator;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestHeaders;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB82 (CWE-863): {@code @OidcAuthenticated} on a REST handler, served by a real JDK
 * {@link HttpServer} on loopback through the real {@link RestAuthorizationFilter}. The
 * application keeps its sessions in a token store of its own; a session created by an OIDC
 * login carries {@link FederatedLoginFacts}, which the {@link RestSubjectResolver} reports
 * through {@link RestSubjectResolver#resolveFederatedLoginFacts(RestRequest)}. No mocking
 * framework.
 */
@DisplayName("SB82 — @OidcAuthenticated over REST: only sessions of an OIDC login, acr from the session")
class OidcAuthenticatedRestHttpTest {

  private static final String ISSUER = "https://idp.example";
  private static final String LOCAL_TOKEN = "local-session";
  private static final String OIDC_MFA_TOKEN = "oidc-mfa-session";
  private static final String OIDC_PWD_TOKEN = "oidc-pwd-session";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final List<AuditEvent> audit = new CopyOnWriteArrayList<>();
  private final SessionStore sessions = new SessionStore();
  /** The static attributes the application registers the endpoint with. */
  private volatile Map<String, Object> registrationAttributes = Map.of();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        audit.add(event);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.copyOf(audit);
      }
    });
    JCustosSubject alice = new JCustosSubject("alice", "alice", Set.of(), Set.of());
    // a password / API-key login of the application: no federated facts
    sessions.put(LOCAL_TOKEN, alice, Optional.empty());
    // two OIDC logins, recorded by the TokenSink from the validated ID token
    sessions.put(OIDC_MFA_TOKEN, alice, Optional.of(new FederatedLoginFacts(
        ISSUER, Optional.of("mfa"), List.of("pwd", "otp"), Optional.empty())));
    sessions.put(OIDC_PWD_TOKEN, alice, Optional.of(new FederatedLoginFacts(
        ISSUER, Optional.of("pwd"), List.of("pwd"), Optional.empty())));

    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api/admin", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api/admin";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("a locally bound subject (password / API key) is refused with 401 - with and without acrValues")
  void localSubject_isRefused() throws Exception {
    HttpResponse<String> status = get("status", LOCAL_TOKEN);
    HttpResponse<String> purge = get("purge", LOCAL_TOKEN);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), status.statusCode(),
        "@OidcAuthenticated without acrValues must not admit a local login");
    assertEquals(HttpStatus.UNAUTHORIZED.code(), purge.statusCode());
    assertEquals(0, handled.get(), "the handler must not run");
    assertEquals(2, audit.stream().filter(AccessDenied.class::isInstance).count());
  }

  @Test
  @DisplayName("a session of an OIDC login with acr=mfa is served with 200")
  void oidcMfaSession_isServed() throws Exception {
    assertEquals(HttpStatus.OK.code(), get("status", OIDC_MFA_TOKEN).statusCode());
    assertEquals(HttpStatus.OK.code(), get("purge", OIDC_MFA_TOKEN).statusCode());
    assertEquals(2, handled.get());
  }

  @Test
  @DisplayName("a session of an OIDC login with acr=pwd receives the MFA step-up challenge")
  void oidcPwdSession_requiresStepUp() throws Exception {
    HttpResponse<String> response = get("purge", OIDC_PWD_TOKEN);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertTrue(response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse("")
        .contains("method=\"MFA\""), response.headers().map().toString());
    assertEquals(0, handled.get());
    assertEquals("MFA", audit.stream().filter(StepUpChallenged.class::isInstance)
        .map(StepUpChallenged.class::cast).findFirst().orElseThrow().method());
  }

  @Test
  @DisplayName("injection: static registration attributes oidc.issuer / oidc.acr do not admit a local subject")
  void staticOidcAttributes_doNotAdmitALocalSubject() throws Exception {
    registrationAttributes = Map.of(
        FederatedLoginFacts.ISSUER_ATTRIBUTE, ISSUER,
        OidcAuthenticatedEvaluator.ACR_ATTRIBUTE, "mfa");

    HttpResponse<String> local = get("status", LOCAL_TOKEN);
    HttpResponse<String> pwd = get("purge", OIDC_PWD_TOKEN);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), local.statusCode(),
        "a planted oidc.issuer must not turn a local login into an OIDC login");
    assertEquals(HttpStatus.UNAUTHORIZED.code(), pwd.statusCode(),
        "a planted oidc.acr must not replace the acr of the session's login");
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("a request without a session is refused with 401, and the resolver's facts are not consulted")
  void anonymous_isRefused() throws Exception {
    HttpResponse<String> response = get("status", null);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertEquals(0, handled.get());
    assertFalse(sessions.factsAsked > 0, "no subject, no facts");
  }

  // ── the application side ──────────────────────────────────────────

  private HttpResponse<String> get(String endpoint, String token) throws Exception {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + "/" + endpoint)).GET();
    if (token != null) {
      request.header("Authorization", "Bearer " + token);
    }
    return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      Map<String, String> headers = new ConcurrentHashMap<>();
      exchange.getRequestHeaders().forEach((name, values) -> {
        if (!values.isEmpty()) {
          headers.put(name, values.getFirst());
        }
      });
      String path = exchange.getRequestURI().getPath();
      String name = path.substring(path.lastIndexOf('/') + 1);
      RestRequest request = new LoopbackRequest(exchange.getRequestMethod(), path, Map.copyOf(headers));
      AdminHandlers handlers = new AdminHandlers(handled);
      RestHandler handler = "purge".equals(name) ? handlers::purge : handlers::status;
      try {
        Method method = AdminHandlers.class.getMethod(name, RestRequest.class, RestResponse.class);
        new RestAuthorizationFilter(sessions).authorizeAndHandle(request, response, handler,
            method, AdminHandlers.class, name, registrationAttributes);
      } catch (RuntimeException | NoSuchMethodException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      response.writeTo(exchange);
    }
  }

  /** The application's session store and resolver: bearer token to subject and login facts. */
  private static final class SessionStore implements RestSubjectResolver {
    private final Map<String, Session> byToken = new ConcurrentHashMap<>();
    private volatile int factsAsked;

    void put(String token, JCustosSubject subject, Optional<FederatedLoginFacts> facts) {
      byToken.put(token, new Session(subject, facts));
    }

    private Optional<Session> sessionOf(RestRequest request) {
      return request.headerValues("Authorization").stream()
          .filter(value -> value.startsWith("Bearer "))
          .map(value -> value.substring("Bearer ".length()))
          .map(byToken::get)
          .filter(java.util.Objects::nonNull)
          .findFirst();
    }

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return sessionOf(request).map(Session::subject);
    }

    @Override
    public Optional<FederatedLoginFacts> resolveFederatedLoginFacts(RestRequest request) {
      factsAsked++;
      return sessionOf(request).flatMap(Session::facts);
    }
  }

  private record Session(JCustosSubject subject, Optional<FederatedLoginFacts> facts) {
  }

  private record LoopbackRequest(String method, String path, Map<String, String> headers)
      implements RestRequest {

    @Override
    public Map<String, String> queryParameters() {
      return Map.of();
    }
  }

  private static final class Captured implements RestResponse {
    private int status = HttpStatus.OK.code();
    private final Map<String, String> headers = new ConcurrentHashMap<>();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }

    @Override
    public void body(String value) {
      // the status and the challenge are what this test looks at
    }

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().add(name, value));
      exchange.sendResponseHeaders(status, -1);
    }
  }

  /** The protected endpoints: OIDC login only, administration only with MFA. */
  public static final class AdminHandlers {
    private final AtomicInteger handled;

    AdminHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @OidcAuthenticated
    public void status(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }

    @OidcAuthenticated(acrValues = "mfa")
    public void purge(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }
}
