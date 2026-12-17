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
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticated;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.rest.RestAuthenticationAssurance;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHeaders;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionId;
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
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * B3 (TOTP/bridge concept B.1, items 2, 3 and 5; decision BR-2 a) over REST: the level of a
 * federated login as the registered mapper rates it, with precedence, the freshness of its
 * {@code auth_time}, and a local TOTP proof that raises a federated password login. A real JDK
 * {@link HttpServer} on loopback, the real {@link RestAuthorizationFilter}, the real
 * {@link RestAuthenticationAssurance} over an {@link InMemoryAuthenticationAssuranceStore}. No
 * mocking framework.
 */
@DisplayName("B3 — @OidcAuthenticated minimumLevel and maxAge over REST")
class OidcAssuranceLevelRestHttpTest {

  private static final String ISSUER = "https://idp.example";
  private static final String MFA_FRESH = "mfa-fresh";
  private static final String MFA_STALE = "mfa-stale";
  private static final String PWD = "pwd";
  private static final String PWD_PLUS_TOTP = "pwd-plus-totp";
  private static final String UNKNOWN = "unknown-values";
  private static final String HARDWARE = "hardware";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final Sessions sessions = new Sessions();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private RestAuthenticationAssurance assuranceLookup;
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa1", AssuranceLevel.SINGLE_FACTOR)
        .acr("loa2", AssuranceLevel.MULTI_FACTOR)
        .acr("loa4", AssuranceLevel.HARDWARE_BOUND)
        .amr("pwd", AssuranceLevel.SINGLE_FACTOR)
        .build().getOrThrow());
    assuranceLookup = new RestAuthenticationAssurance(assurances, sessions, TenantId.DEFAULT);
    assuranceLookup.install();

    Instant now = Instant.now();
    sessions.put(MFA_FRESH, facts("loa2", List.of(), now.minusSeconds(30)));
    sessions.put(MFA_STALE, facts("loa2", List.of(), now.minusSeconds(3600)));
    sessions.put(PWD, facts("loa1", List.of("pwd"), now.minusSeconds(30)));
    sessions.put(PWD_PLUS_TOTP, facts(null, List.of("pwd"), now.minusSeconds(30)));
    sessions.put(UNKNOWN, facts("platinum", List.of("retina-x"), now.minusSeconds(30)));
    sessions.put(HARDWARE, facts("loa4", List.of(), now.minusSeconds(30)));

    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    assuranceLookup.uninstall();
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  private static FederatedLoginFacts facts(String acr, List<String> amr, Instant authTime) {
    return new FederatedLoginFacts(ISSUER, Optional.ofNullable(acr), amr, Optional.of(authTime));
  }

  @Test
  @DisplayName("a fresh multi-factor login is served; precedence lets a hardware-bound login in as well")
  void freshMultiFactorIsServed() throws Exception {
    assertEquals(HttpStatus.OK.code(), get("transfer", MFA_FRESH).statusCode());
    assertEquals(HttpStatus.OK.code(), get("transfer", HARDWARE).statusCode());
    assertEquals(2, handled.get());
  }

  @Test
  @DisplayName("a password login receives the MFA challenge")
  void passwordLoginStepsUp() throws Exception {
    HttpResponse<String> response = get("transfer", PWD);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertChallenge(response, "MFA");
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("BR-2: unknown acr/amr values count as SINGLE_FACTOR - the MFA challenge, not a refusal")
  void unknownValuesStepUp() throws Exception {
    HttpResponse<String> response = get("transfer", UNKNOWN);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertChallenge(response, "MFA");
    assertEquals(HttpStatus.OK.code(), get("profile", UNKNOWN).statusCode(),
        "the login itself is valid");
  }

  @Test
  @DisplayName("a stale auth_time receives the STRONG challenge")
  void staleLoginStepsUp() throws Exception {
    HttpResponse<String> response = get("transfer", MFA_STALE);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertChallenge(response, "STRONG");
  }

  @Test
  @DisplayName("a multi-factor login does not meet HARDWARE_BOUND: the HARDWARE challenge")
  void hardwareRequirement() throws Exception {
    HttpResponse<String> response = get("keys", MFA_FRESH);
    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertChallenge(response, "HARDWARE");
    assertEquals(HttpStatus.OK.code(), get("keys", HARDWARE).statusCode());
  }

  @Test
  @DisplayName("concept B.1, item 5: a federated password login plus a local TOTP code is MULTI_FACTOR")
  void localTotpRaisesTheFederatedLogin() throws Exception {
    assertEquals(HttpStatus.UNAUTHORIZED.code(), get("transfer", PWD_PLUS_TOTP).statusCode());

    Instant now = Instant.now();
    Result<AuthenticationAssurance, AssuranceStoreRefusal> recorded =
        assuranceLookup.recordFederatedLogin(SessionId.of(PWD_PLUS_TOTP), SubjectId.of("alice"),
            sessions.facts(PWD_PLUS_TOTP), now);
    assertTrue(recorded.isSuccess(), String.valueOf(recorded));
    AuthenticationProof federated =
        recorded.getOrThrow().proof(ProofMethod.FEDERATED).orElseThrow();
    assertEquals(AssuranceLevel.SINGLE_FACTOR, federated.upstream().orElseThrow().level());
    assertEquals(HttpStatus.UNAUTHORIZED.code(), get("transfer", PWD_PLUS_TOTP).statusCode(),
        "the federated proof alone changes nothing");

    assurances.recordProof(RestAuthenticationAssurance.sessionKey(SessionId.of(PWD_PLUS_TOTP)),
        TenantId.DEFAULT, SubjectId.of("alice"), AuthenticationProof.totp(now), now);

    assertEquals(HttpStatus.OK.code(), get("transfer", PWD_PLUS_TOTP).statusCode());
  }

  @Test
  @DisplayName("B4/RF17: the step-up challenge names max_age and prompt; a table without a way back names no acr_values")
  void challengeCarriesTheHints() throws Exception {
    HttpResponse<String> transfer = get("transfer", PWD);
    assertEquals("StepUp method=\"MFA\", max_age=\"600\", prompt=\"login\"",
        transfer.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(""),
        "the registered table rates loa1/loa2/loa4 but names no acr to request: the jCustos "
            + "values would be unknown to this provider");

    HttpResponse<String> keys = get("keys", MFA_FRESH);
    assertEquals("StepUp method=\"HARDWARE\", prompt=\"login\"",
        keys.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(""));
    assertEquals(0, handled.get(), "a hint is advice, never a grant");
  }

  @Test
  @DisplayName("RF17: with acrForLevel the challenge names the provider's own acr values")
  void challengeNamesTheProvidersValues() throws Exception {
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa1", AssuranceLevel.SINGLE_FACTOR)
        .acr("loa2", AssuranceLevel.MULTI_FACTOR)
        .acr("loa4", AssuranceLevel.HARDWARE_BOUND)
        .amr("pwd", AssuranceLevel.SINGLE_FACTOR)
        .acrForLevel(AssuranceLevel.MULTI_FACTOR, "loa2")
        .acrForLevel(AssuranceLevel.HARDWARE_BOUND, "loa4")
        .build().getOrThrow());

    assertEquals("StepUp method=\"MFA\", acr_values=\"loa2 loa4\", max_age=\"600\", "
            + "prompt=\"login\"",
        get("transfer", PWD).headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(""));
    assertEquals("StepUp method=\"HARDWARE\", acr_values=\"loa4\"",
        get("keys", MFA_FRESH).headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(""));
  }

  @Test
  @DisplayName("B4: a configured mapper that predates the hints renders its own challenge unchanged")
  void legacyMapperKeepsItsChallenge() throws Exception {
    RestDecisionContext.publish((decision, response) -> {
      response.status(HttpStatus.UNAUTHORIZED.code());
      response.header(RestHeaders.WWW_AUTHENTICATE, "Custom");
      return false;
    });

    HttpResponse<String> response = get("transfer", PWD);

    assertEquals("Custom", response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse(""));
  }

  private static void assertChallenge(HttpResponse<String> response, String method) {
    String challenge = response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse("");
    assertTrue(challenge.contains("method=\"" + method + "\""), challenge);
  }

  // ── the application side ──────────────────────────────────────────

  private HttpResponse<String> get(String endpoint, String token) throws Exception {
    return client.send(HttpRequest.newBuilder(URI.create(base + "/" + endpoint)).GET()
            .header("Authorization", "Bearer " + token).build(),
        HttpResponse.BodyHandlers.ofString());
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
      RestRequest request = new LoopbackRequest(exchange.getRequestMethod(), path,
          Map.copyOf(headers));
      Handlers handlers = new Handlers(handled);
      try {
        Method method = Handlers.class.getMethod(name, RestRequest.class, RestResponse.class);
        new RestAuthorizationFilter(sessions).authorizeAndHandle(request, response,
            (req, res) -> invoke(method, handlers, req, res), method, Handlers.class, name,
            Map.of());
      } catch (RuntimeException | NoSuchMethodException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      response.writeTo(exchange);
    }
  }

  private static void invoke(Method method, Handlers handlers, RestRequest request,
                             RestResponse response) {
    try {
      method.invoke(handlers, request, response);
    } catch (ReflectiveOperationException failure) {
      throw new IllegalStateException(failure);
    }
  }

  /** The application's sessions: bearer token to subject, session id and login facts. */
  private static final class Sessions implements RestSubjectResolver {
    private static final JCustosSubject ALICE =
        new JCustosSubject("alice", "alice", Set.of(), Set.of());
    private final Map<String, FederatedLoginFacts> byToken = new ConcurrentHashMap<>();

    void put(String token, FederatedLoginFacts facts) {
      byToken.put(token, facts);
    }

    FederatedLoginFacts facts(String token) {
      return byToken.get(token);
    }

    private Optional<String> tokenOf(RestRequest request) {
      return request.headerValues("Authorization").stream()
          .filter(value -> value.startsWith("Bearer "))
          .map(value -> value.substring("Bearer ".length()))
          .filter(byToken::containsKey)
          .findFirst();
    }

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return tokenOf(request).map(token -> ALICE);
    }

    @Override
    public Optional<FederatedLoginFacts> resolveFederatedLoginFacts(RestRequest request) {
      return tokenOf(request).map(byToken::get).filter(Objects::nonNull);
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return tokenOf(request).map(SessionId::of);
    }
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

  /** The protected endpoints. */
  public static final class Handlers {
    private final AtomicInteger handled;

    Handlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @OidcAuthenticated
    public void profile(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }

    @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR, maxAge = 600)
    public void transfer(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }

    @OidcAuthenticated(minimumLevel = AssuranceLevel.HARDWARE_BOUND)
    public void keys(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }
}
