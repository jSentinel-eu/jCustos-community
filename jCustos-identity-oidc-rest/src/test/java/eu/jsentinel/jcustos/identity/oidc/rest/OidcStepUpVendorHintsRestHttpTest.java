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
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.identity.oidc.DefaultIdTokenValidator;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticated;
import eu.jsentinel.jcustos.identity.vendor.okta.OktaProfile;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.impl.HttpJwksClient;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.JdkInMemoryStateStore;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oauth2.rest.CallbackStateBinding;
import eu.jsentinel.jcustos.oauth2.rest.OAuth2CallbackHandler;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestHeaders;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.oidc.MockClock;
import eu.jsentinel.jcustos.test.oidc.StubIdentityProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF17 (exit review 14.12.2026; TOTP/bridge concept B.1, item 4): the REST step-up challenge of
 * {@code @OidcAuthenticated} names the {@code acr} values of the provider the session came from,
 * as the registered vendor preset names them, and none for an issuer without a mapping. The
 * whole round trip runs for real: a JDK {@link HttpServer} on loopback with the real
 * {@link RestAuthorizationFilter}, the real Okta preset, the real
 * {@link HttpAuthorizationCodeFlow} against the loopback {@link StubIdentityProvider} (which
 * stands in for Okta and answers the honoured {@code acr}), real signed ID tokens validated by
 * the {@link DefaultIdTokenValidator}, and the real step-up callback
 * ({@link OAuth2CallbackHandler#validatingStepUp}). No mocking framework.
 */
@DisplayName("RF17 — REST step-up hints in the provider's own acr vocabulary")
class OidcStepUpVendorHintsRestHttpTest {

  private static final String CLIENT_ID = "rp";
  private static final String NONCE = "n-rf17";
  private static final String PASSWORD_SESSION = "okta-password";
  private static final String UNMAPPED_SESSION = "unmapped-password";
  private static final String UNMAPPED_ISSUER = "https://unmapped.example";
  private static final Pattern AUTH_PARAM = Pattern.compile("([a-z_]+)=\"([^\"]*)\"");

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private final MockClock clock = MockClock.fixed();
  private final Sessions sessions = new Sessions();
  private StubIdentityProvider idp;
  private HttpAuthorizationCodeFlow flow;
  private OAuth2CallbackHandler callback;
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    System.setProperty("jcustos.dev", "true");
    JCustosServiceResolver.resetAll();
    idp = StubIdentityProvider.start(CLIENT_ID, clock);
    UpstreamAssuranceMappers.use(OktaProfile.INSTANCE.assuranceMapper(idp.issuer()).orElseThrow());

    sessions.signIn(PASSWORD_SESSION, "alice", new FederatedLoginFacts(idp.issuer(),
        Optional.of(OktaProfile.ACR_1FA_PWD), List.of("pwd"), Optional.of(clock.get())));
    sessions.signIn(UNMAPPED_SESSION, "bob", new FederatedLoginFacts(UNMAPPED_ISSUER,
        Optional.of("loa1"), List.of("pwd"), Optional.of(clock.get())));

    HttpClient http = HttpClient.newHttpClient();
    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication(CLIENT_ID),
        Optional.of(idp.authorizationEndpoint()), idp.tokenEndpoint(),
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10));
    flow = new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(idp.tokenEndpoint(),
            new ClientAuthentication.NoneAuthentication(CLIENT_ID), http, clock),
        new JdkInMemoryStateStore(100, clock), clock);
    DefaultIdTokenValidator validator = new DefaultIdTokenValidator(new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new HttpJwksClient(idp.jwksUri(), http, clock),
        new ClaimExpectations(Optional.of(idp.issuer()), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        clock), clock);
    callback = OAuth2CallbackHandler.validatingStepUp(flow, validator, idp.issuer(), CLIENT_ID,
        sessions, (result, idToken, request) -> sessions.replaceFacts(request,
            FederatedLoginFacts.from(idToken).getOrThrow()));

    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    idp.close();
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    System.clearProperty("jcustos.dev");
  }

  @Test
  @DisplayName("with the Okta preset registered the challenge names acr_values=\"urn:okta:loa:2fa:any phr phrh\"")
  void oktaPresetNamesOktaValues() throws Exception {
    HttpResponse<String> response = get("transfer", PASSWORD_SESSION);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertEquals("StepUp method=\"MFA\", acr_values=\"urn:okta:loa:2fa:any phr phrh\"",
        challenge(response));
    assertEquals(0, handled.get());
  }

  @Test
  @DisplayName("an issuer without a mapping is asked for prompt=\"login\" and no acr_values")
  void unmappedIssuerGetsPromptLogin() throws Exception {
    HttpResponse<String> response = get("transfer", UNMAPPED_SESSION);

    assertEquals(HttpStatus.UNAUTHORIZED.code(), response.statusCode());
    assertEquals("StepUp method=\"MFA\", prompt=\"login\"", challenge(response));
  }

  @Test
  @DisplayName("a client that follows the hints completes the step-up at the provider, and the endpoint serves it")
  void followingTheHintsCompletesTheStepUp() throws Exception {
    Map<String, String> hints = authParams(challenge(get("transfer", PASSWORD_SESSION)));
    StartRequestParams params = new StartRequestParams(Set.of(), Map.of(), Optional.of(NONCE),
        Optional.of(URI.create("/api/transfer")))
        .withAcrValues(hints.get("acr_values").split(" "));
    if ("login".equals(hints.get("prompt"))) {
      params = params.withPrompt(AuthorizationCodeFlow.Prompt.LOGIN);
    }

    Map<String, String> redirect = authorise(flow.startRequest(params).redirectTo());
    assertEquals("urn:okta:loa:2fa:any phr phrh",
        idp.lastAuthorizationRequest().orElseThrow().get("acr_values"),
        "the provider is asked for its own values");

    // Okta honours the first value it can meet: a second factor
    idp.withIdTokenClaims(claims("alice", OktaProfile.ACR_2FA_ANY));
    CapturingResponse stepUp = callback(PASSWORD_SESSION, redirect);

    assertEquals(HttpStatus.NO_CONTENT.code(), stepUp.status, String.valueOf(stepUp.body));
    HttpResponse<String> served = get("transfer", PASSWORD_SESSION);
    assertEquals(HttpStatus.OK.code(), served.statusCode(), challenge(served));
    assertEquals(1, handled.get());
  }

  @Test
  @DisplayName("evidence: a step-up for the jCustos values, answered with Okta's own acr, is refused with 403")
  void jcustosValuesWouldBeRefused() throws Exception {
    StartRequestParams params = new StartRequestParams(Set.of(), Map.of(), Optional.of(NONCE),
        Optional.empty()).withAcrValues("urn:jcustos:acr:mfa", "phr", "phrh");
    Map<String, String> redirect = authorise(flow.startRequest(params).redirectTo());
    idp.withIdTokenClaims(claims("alice", OktaProfile.ACR_2FA_ANY));

    CapturingResponse stepUp = callback(PASSWORD_SESSION, redirect);

    assertEquals(HttpStatus.FORBIDDEN.code(), stepUp.status,
        "the callback enforces the requested acr_values; the hints before RF17 led here");
    assertEquals(HttpStatus.UNAUTHORIZED.code(), get("transfer", PASSWORD_SESSION).statusCode());
  }

  // ── the client side ───────────────────────────────────────────

  private HttpResponse<String> get(String endpoint, String token) throws Exception {
    return client.send(HttpRequest.newBuilder(URI.create(base + "/" + endpoint)).GET()
            .header("Authorization", "Bearer " + token).build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static String challenge(HttpResponse<String> response) {
    return response.headers().firstValue(RestHeaders.WWW_AUTHENTICATE).orElse("");
  }

  private static Map<String, String> authParams(String challenge) {
    Map<String, String> params = new LinkedHashMap<>();
    Matcher matcher = AUTH_PARAM.matcher(challenge);
    while (matcher.find()) {
      params.put(matcher.group(1), matcher.group(2));
    }
    assertTrue(params.containsKey("acr_values"), challenge);
    return params;
  }

  /** Sends the front-channel request to the provider and returns the query of its redirect. */
  private Map<String, String> authorise(URI redirectTo) throws Exception {
    HttpResponse<Void> response = client.send(HttpRequest.newBuilder(redirectTo).GET().build(),
        HttpResponse.BodyHandlers.discarding());
    assertEquals(HttpStatus.FOUND.code(), response.statusCode());
    URI location = URI.create(response.headers().firstValue("Location").orElseThrow());
    Map<String, String> query = new LinkedHashMap<>();
    Arrays.stream(location.getRawQuery().split("&")).forEach(pair -> {
      int eq = pair.indexOf('=');
      query.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
          URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
    });
    return query;
  }

  private Map<String, Object> claims(String subject, String acr) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    claims.put("nonce", NONCE);
    claims.put("acr", acr);
    claims.put("amr", List.of("pwd", "mfa"));
    claims.put("auth_time", clock.get().getEpochSecond());
    return claims;
  }

  private CapturingResponse callback(String session, Map<String, String> redirect) {
    String state = redirect.get("state");
    Map<String, String> headers = Map.of(
        "Cookie", CallbackStateBinding.DEFAULT_COOKIE_NAME + "=" + state,
        "Authorization", "Bearer " + session);
    Map<String, String> query = Map.copyOf(redirect);
    RestRequest request = new RestRequest() {
      @Override public String method() {
        return "GET";
      }

      @Override public String path() {
        return "/oauth2/callback";
      }

      @Override public Map<String, String> headers() {
        return headers;
      }

      @Override public Map<String, String> queryParameters() {
        return query;
      }
    };
    CapturingResponse response = new CapturingResponse();
    callback.handle(request, response);
    return response;
  }

  // ── the application side ──────────────────────────────────────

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

  /**
   * The application's sessions, keyed by bearer token: subject, federated subject and login facts.
   * Both the protected endpoints and the step-up callback read them.
   */
  private static final class Sessions
      implements RestSubjectResolver, OAuth2CallbackHandler.FederatedSession {
    private final Map<String, String> subjects = new ConcurrentHashMap<>();
    private final Map<String, FederatedLoginFacts> facts = new ConcurrentHashMap<>();

    void signIn(String token, String subject, FederatedLoginFacts login) {
      subjects.put(token, subject);
      facts.put(token, login);
    }

    void replaceFacts(RestRequest request, FederatedLoginFacts login) {
      tokenOf(request).ifPresent(token -> facts.put(token, login));
    }

    private Optional<String> tokenOf(RestRequest request) {
      return request.headerValues("Authorization").stream()
          .filter(value -> value.startsWith("Bearer "))
          .map(value -> value.substring("Bearer ".length()))
          .filter(subjects::containsKey)
          .findFirst();
    }

    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return tokenOf(request).map(subjects::get)
          .map(subject -> new JCustosSubject(subject, subject, Set.of(), Set.of()));
    }

    @Override
    public Optional<FederatedLoginFacts> resolveFederatedLoginFacts(RestRequest request) {
      return tokenOf(request).map(facts::get);
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return tokenOf(request).map(SessionId::of);
    }

    @Override
    public Optional<FederatedSubject> federatedSubject(RestRequest request) {
      return tokenOf(request)
          .map(token -> new FederatedSubject(facts.get(token).issuer(), subjects.get(token)));
    }

    @Override
    public void end(RestRequest request) {
      tokenOf(request).ifPresent(token -> {
        subjects.remove(token);
        facts.remove(token);
      });
    }

    @Override
    public Optional<String> subjectId(RestRequest request) {
      return tokenOf(request).map(subjects::get);
    }

    @Override
    public Optional<String> sessionId(RestRequest request) {
      return tokenOf(request);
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

  private static final class CapturingResponse implements RestResponse {
    int status;
    String body;
    final Map<String, String> headers = new LinkedHashMap<>();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String value) {
      this.body = value;
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }

  /** The protected endpoint. */
  public static final class Handlers {
    private final AtomicInteger handled;

    Handlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR)
    public void transfer(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }
}
