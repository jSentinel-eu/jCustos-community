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
package eu.jsentinel.jcustos.test.oidc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.identity.oidc.DefaultIdTokenValidator;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.impl.HttpJwksClient;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.JdkInMemoryStateStore;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.Prompt;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oauth2.api.OAuth2Error;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;

import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Acceptance of 00.86.00 B2 (bridge concept B.1, G17): a relying party that asks for
 * {@code acr_values} and {@code max_age} refuses an ID token without a requested {@code acr}, with
 * another {@code acr} or with a too old {@code auth_time} - built from the state of the request
 * with {@link IdTokenExpectations#forRequest(String, String, CallbackResult)}.
 *
 * <p>End to end against the loopback {@link StubIdentityProvider}: the real
 * {@link HttpAuthorizationCodeFlow} builds the request, the browser step is a real HTTP request
 * to the provider's authorisation endpoint, whose redirect carries code, state and {@code iss}
 * back to the flow; the code exchange, the JWKS fetch and the ID-token validation run over
 * loopback HTTP. No mocks.
 */
@DisplayName("B2 acceptance — acr/max_age of the request are enforced on the ID token (G17)")
class RequestedAuthenticationAcceptanceTest {

  private static final String CLIENT_ID = "rp";
  private static final URI REDIRECT_URI = URI.create("https://app.example/oauth2/callback");
  private static final Duration MAX_AGE = Duration.ofMinutes(5);

  private final MockClock clock = MockClock.fixed();
  private final HttpClient http = HttpClient.newBuilder()
      .followRedirects(HttpClient.Redirect.NEVER).build();
  private StubIdentityProvider idp;
  private HttpAuthorizationCodeFlow flow;
  private DefaultIdTokenValidator validator;

  @BeforeEach
  void wire() {
    System.setProperty("jcustos.dev", "true");
    idp = StubIdentityProvider.start(CLIENT_ID, clock);
    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication(CLIENT_ID),
        Optional.of(idp.authorizationEndpoint()), idp.tokenEndpoint(),
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(REDIRECT_URI), Set.of("openid"), true, true, Duration.ofMinutes(10))
        .withExpectedIssuer(idp.issuer(), true);
    flow = new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(idp.tokenEndpoint(),
            new ClientAuthentication.NoneAuthentication(CLIENT_ID), http, clock),
        new JdkInMemoryStateStore(100, clock), clock);
    validator = new DefaultIdTokenValidator(new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new HttpJwksClient(idp.jwksUri(), http, clock),
        new ClaimExpectations(Optional.of(idp.issuer()), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        clock), clock);
  }

  @AfterEach
  void stop() {
    idp.close();
    System.clearProperty("jcustos.dev");
  }

  @Test
  @DisplayName("the request carries acr_values, max_age and prompt to the identity provider")
  void requestReachesTheProvider() throws Exception {
    login(StartRequestParams.empty().withAcrValues("phrh", "phr").withMaxAge(MAX_AGE)
        .withPrompt(Prompt.LOGIN), "n-0");

    Map<String, String> seen = idp.lastAuthorizationRequest().orElseThrow();
    assertEquals("phrh phr", seen.get("acr_values"));
    assertEquals("300", seen.get("max_age"));
    assertEquals("login", seen.get("prompt"));
    assertEquals("n-0", seen.get("nonce"));
  }

  @Test
  @DisplayName("a requested acr and a fresh auth_time are accepted")
  void matchingAcrAndFreshAuthTime_accepted() throws Exception {
    idp.withIdTokenClaims(claims("n-1", "phr", clock.get().minus(Duration.ofMinutes(4))));

    Result<ValidatedIdToken, IdTokenValidationError> outcome = validate(
        login(StartRequestParams.empty().withAcrValues("phrh", "phr").withMaxAge(MAX_AGE), "n-1"));

    ValidatedIdToken token = outcome.toOptional().orElseThrow(
        () -> new AssertionError("expected acceptance, got " + outcome));
    assertEquals(Optional.of("phr"), token.acr());
  }

  @Test
  @DisplayName("an ID token without acr is refused when acr_values were requested")
  void missingAcr_refused() throws Exception {
    idp.withIdTokenClaims(claims("n-2", null, clock.get()));
    CallbackResult result = login(StartRequestParams.empty().withAcrValues("phr"), "n-2");

    assertInstanceOf(IdTokenValidationError.AcrUnsatisfied.class, failureOf(validate(result)));
    // G17: the expectations recommended up to 00.85.00 let the same token through
    assertTrue(validator.validate(result.tokens().idToken().orElseThrow(),
        IdTokenExpectations.of(idp.issuer(), CLIENT_ID, result.nonce())).isSuccess());
  }

  @Test
  @DisplayName("an ID token with an acr that was not requested is refused")
  void wrongAcr_refused() throws Exception {
    idp.withIdTokenClaims(claims("n-3", "urn:jcustos:acr:sf", clock.get()));

    assertInstanceOf(IdTokenValidationError.AcrUnsatisfied.class, failureOf(validate(
        login(StartRequestParams.empty().withAcrValues("phrh", "phr"), "n-3"))));
  }

  @Test
  @DisplayName("an auth_time older than the requested max_age is refused")
  void staleAuthTime_refused() throws Exception {
    // older than max_age plus the default clock skew of 60 seconds
    idp.withIdTokenClaims(claims("n-4", "phr",
        clock.get().minus(MAX_AGE).minus(Duration.ofSeconds(61))));

    assertInstanceOf(IdTokenValidationError.AuthTimeStale.class, failureOf(validate(
        login(StartRequestParams.empty().withAcrValues("phr").withMaxAge(MAX_AGE), "n-4"))));
  }

  @Test
  @DisplayName("an ID token without auth_time is refused when max_age was requested")
  void missingAuthTime_refused() throws Exception {
    idp.withIdTokenClaims(claims("n-5", "phr", null));

    assertInstanceOf(IdTokenValidationError.AuthTimeStale.class, failureOf(validate(
        login(StartRequestParams.empty().withMaxAge(MAX_AGE), "n-5"))));
  }

  @Test
  @DisplayName("max_age=0 refuses an auth_time from before the request")
  void maxAgeZero_refusesAnEarlierLogin() throws Exception {
    idp.withIdTokenClaims(claims("n-6", null, clock.get().minus(Duration.ofMinutes(2))));

    assertInstanceOf(IdTokenValidationError.AuthTimeStale.class, failureOf(validate(
        login(StartRequestParams.empty().withMaxAge(Duration.ZERO), "n-6"))));
  }

  @Test
  @DisplayName("the expectations follow the request of the state, not a later one")
  void expectationsFollowTheRequestOfTheState() throws Exception {
    // the first request asks for nothing; a second, stricter request is started meanwhile
    String plainState = start(StartRequestParams.empty(), "n-7");
    start(StartRequestParams.empty().withAcrValues("phrh"), "n-8");
    idp.withIdTokenClaims(claims("n-7", null, clock.get().minus(Duration.ofDays(1))));

    CallbackResult result = callback(plainState);

    assertTrue(result.requestedAuthentication().isEmpty());
    assertTrue(validate(result).isSuccess(), "a request without acr/max_age checks neither");
  }

  // ── helpers ────────────────────────────────────────────────────

  /** Starts the request, follows it to the provider and returns the callback outcome. */
  private CallbackResult login(StartRequestParams params, String nonce) throws Exception {
    return callback(start(params, nonce));
  }

  /** Sends the browser to the provider and returns the query of its redirect to the RP. */
  private String start(StartRequestParams params, String nonce) throws Exception {
    AuthorizationCodeFlow.AuthorizationRequest request = flow.startRequest(new StartRequestParams(
        params.additionalScopes(), params.additionalParams(), Optional.of(nonce),
        params.resumeTarget(), params.acrValues(), params.maxAge(), params.prompt()));
    HttpResponse<Void> redirect = http.send(HttpRequest.newBuilder(request.redirectTo()).GET().build(),
        HttpResponse.BodyHandlers.discarding());
    assertEquals(HttpStatus.FOUND.code(), redirect.statusCode());
    URI location = URI.create(redirect.headers().firstValue("Location").orElseThrow());
    assertTrue(location.toString().startsWith(REDIRECT_URI.toString()), location.toString());
    return location.getRawQuery();
  }

  private CallbackResult callback(String rawQuery) {
    Map<String, List<String>> query = new LinkedHashMap<>();
    for (String pair : rawQuery.split("&")) {
      int eq = pair.indexOf('=');
      query.computeIfAbsent(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
              k -> new ArrayList<>())
          .add(URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
    }
    Result<CallbackResult, OAuth2Error> result = AuthorizationCodeFlow.CallbackParams.fromMultiValued(query)
        .flatMap(flow::handleCallback);
    return result.toOptional().orElseThrow(() -> new AssertionError("callback failed: " + result));
  }

  private Result<ValidatedIdToken, IdTokenValidationError> validate(CallbackResult result) {
    return validator.validate(result.tokens().idToken().orElseThrow(),
        IdTokenExpectations.forRequest(idp.issuer(), CLIENT_ID, result));
  }

  private static IdTokenValidationError failureOf(Result<ValidatedIdToken, IdTokenValidationError> r) {
    assertTrue(r.isFailure(), "expected a refusal, got " + r);
    return r.fold(ok -> null, e -> e);
  }

  private static Map<String, Object> claims(String nonce, String acr, Instant authTime) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", "alice");
    claims.put("nonce", nonce);
    if (acr != null) {
      claims.put("acr", acr);
    }
    if (authTime != null) {
      claims.put("auth_time", authTime.getEpochSecond());
    }
    return claims;
  }
}
