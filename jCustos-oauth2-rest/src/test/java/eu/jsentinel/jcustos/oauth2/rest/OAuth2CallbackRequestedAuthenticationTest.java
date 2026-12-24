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
package eu.jsentinel.jcustos.oauth2.rest;

/*-
 * #%L
 * jCustos OAuth2 — REST callback adapter
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.identity.oidc.DefaultIdTokenValidator;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.impl.HttpJwksClient;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.JdkInMemoryStateStore;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.test.oidc.MockClock;
import eu.jsentinel.jcustos.test.oidc.StubIdentityProvider;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * 00.86.00 B2 (bridge concept B.1, G17): a handler built with
 * {@link OAuth2CallbackHandler#validatingIdToken} validates the ID token against the expectations
 * of the request recorded with the state, and refuses a missing or wrong {@code acr} and a too old
 * {@code auth_time} - and a token response without an ID token - with {@code 403} before the sink
 * sees anything. Real flow, real state store,
 * real signed ID tokens from the loopback {@link StubIdentityProvider}, real validator. No mocks.
 */
@DisplayName("B2 — the REST callback enforces acr_values/max_age of the request")
class OAuth2CallbackRequestedAuthenticationTest {

  private static final String CLIENT_ID = "rp";
  private static final String NONCE = "n-rest";

  private final MockClock clock = MockClock.fixed();
  private StubIdentityProvider idp;
  private HttpAuthorizationCodeFlow flow;
  private OAuth2CallbackHandler handler;
  private final Map<String, ValidatedIdToken> delivered = new LinkedHashMap<>();

  @BeforeEach
  void wire() {
    System.setProperty("jcustos.dev", "true");
    idp = StubIdentityProvider.start(CLIENT_ID, clock);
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
    handler = OAuth2CallbackHandler.validatingIdToken(flow, validator, idp.issuer(), CLIENT_ID,
        (CallbackResult result, ValidatedIdToken idToken, RestRequest request) ->
            delivered.put(request.path(), idToken));
  }

  @AfterEach
  void stop() {
    idp.close();
    System.clearProperty("jcustos.dev");
  }

  @Test
  @DisplayName("a requested acr and a fresh auth_time reach the sink with 204")
  void requestMet_delivered() {
    idp.withIdTokenClaims(claims("phr", clock.get().minusSeconds(60)));

    CapturingResponse response = callback(
        StartRequestParams.empty().withAcrValues("phrh", "phr").withMaxAge(Duration.ofMinutes(5)));

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    assertEquals(Optional.of("phr"), delivered.get("/oauth2/callback").acr());
  }

  @Test
  @DisplayName("an ID token without the requested acr is refused with 403")
  void missingAcr_refused() {
    idp.withIdTokenClaims(claims(null, clock.get()));

    assertRefused(callback(StartRequestParams.empty().withAcrValues("phr")));
  }

  @Test
  @DisplayName("an ID token with another acr is refused with 403")
  void wrongAcr_refused() {
    idp.withIdTokenClaims(claims("urn:jcustos:acr:sf", clock.get()));

    assertRefused(callback(StartRequestParams.empty().withAcrValues("phrh", "phr")));
  }

  @Test
  @DisplayName("an auth_time older than the requested max_age is refused with 403")
  void staleAuthTime_refused() {
    idp.withIdTokenClaims(claims("phr", clock.get().minus(Duration.ofHours(2))));

    assertRefused(callback(StartRequestParams.empty().withMaxAge(Duration.ofMinutes(15))));
  }

  @Test
  @DisplayName("a token response without an ID token is refused with 403 and never reaches the sink")
  void missingIdToken_refused() {
    idp.withIdTokenOmitted(true);

    assertRefused(callback(StartRequestParams.empty()));
  }

  @Test
  @DisplayName("a request without acr_values/max_age checks neither")
  void plainRequest_noAcrOrAgeCheck() {
    idp.withIdTokenClaims(claims(null, clock.get().minus(Duration.ofDays(3))));

    CapturingResponse response = callback(StartRequestParams.empty());

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    assertEquals(1, delivered.size());
  }

  // ── helpers ────────────────────────────────────────────────────

  private void assertRefused(CapturingResponse response) {
    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertEquals(OAuth2CallbackHandler.LOGIN_REFUSED_BODY, response.body,
        "the body names no reason");
    assertTrue(delivered.isEmpty(), "a refused token never reaches the sink");
  }

  private CapturingResponse callback(StartRequestParams params) {
    String state = flow.startRequest(new StartRequestParams(params.additionalScopes(),
        params.additionalParams(), Optional.of(NONCE), params.resumeTarget(), params.acrValues(),
        params.maxAge(), params.prompt())).stateKey();
    Map<String, String> headers = bindingCookie(state);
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
        return Map.of("code", "auth-code", "state", state);
      }
    };
    CapturingResponse response = new CapturingResponse();
    handler.handle(request, response);
    return response;
  }

  /** The {@code Cookie} request header a browser sends back for the binding cookie of {@code state}. */
  private static Map<String, String> bindingCookie(String state) {
    String setCookie = CallbackStateBinding.hostCookieHeader(state);
    return Map.of("Cookie", setCookie.substring(0, setCookie.indexOf(';')));
  }

  private static Map<String, Object> claims(String acr, Instant authTime) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", "alice");
    claims.put("nonce", NONCE);
    if (acr != null) {
      claims.put("acr", acr);
    }
    claims.put("auth_time", authTime.getEpochSecond());
    return claims;
  }

  private static final class CapturingResponse implements RestResponse {
    int status;
    String body;
    final Map<String, String> headers = new LinkedHashMap<>();


    @Override public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override public void body(String value) {
      this.body = value;
    }

    @Override public void header(String name, String value) {
      headers.put(name, value);
    }
  }
}
