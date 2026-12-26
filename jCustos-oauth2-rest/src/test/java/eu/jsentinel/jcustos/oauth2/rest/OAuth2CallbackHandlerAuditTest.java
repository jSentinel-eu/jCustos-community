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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.RateLimitExceeded;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.identity.oidc.DefaultIdTokenValidator;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.impl.HttpJwksClient;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.oauth2.FederatedLoginAudit;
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
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SL183: the REST callback audits every refused callback as {@code LoginFailed} with a fixed
 * reason and the client address, throttled per reason and address, and a completed login as
 * {@code LoginSucceeded}. Real {@link HttpAuthorizationCodeFlow} with a real
 * {@link JdkInMemoryStateStore}, real ID tokens of the loopback {@link StubIdentityProvider}, a
 * loopback JDK {@code HttpServer} as a failing token endpoint; no mocking framework.
 */
@DisplayName("SL183 — the REST callback leaves an audit trail for every outcome")
class OAuth2CallbackHandlerAuditTest {

  private static final String CLIENT_ID = "rp";
  private static final String NONCE = "n-audit";
  private static final String ACCOUNT = "acct-alice";
  private static final String RAW_SESSION = "raw-session-id-42";
  private static final AtomicInteger ADDRESSES = new AtomicInteger(1);

  private final MockClock clock = MockClock.fixed();
  private final List<AuditEvent> audit = new ArrayList<>();
  private final List<ValidatedIdToken> delivered = new ArrayList<>();
  private StubIdentityProvider idp;
  private HttpAuthorizationCodeFlow flow;
  private DefaultIdTokenValidator validator;
  private String issuer;
  /** Unique per test: the shared throttle must not hold back a refusal of an earlier test. */
  private String clientAddress;

  /** A sink that names the account and the session it opened. */
  private final OAuth2CallbackHandler.ValidatedTokenSink sink =
      new OAuth2CallbackHandler.ValidatedTokenSink() {
        @Override
        public void accept(CallbackResult result, ValidatedIdToken idToken, RestRequest request) {
          delivered.add(idToken);
        }

        @Override
        public Optional<String> subjectId(RestRequest request) {
          return Optional.of(ACCOUNT);
        }

        @Override
        public Optional<String> sessionId(RestRequest request) {
          return Optional.of(RAW_SESSION);
        }
      };

  @BeforeEach
  void wire() {
    System.setProperty("jcustos.dev", "true");
    JCustosServiceResolver.resetAll();
    FederatedLoginAudit.shared().flushRefusalAudit();
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override public void publish(AuditEvent event) {
        synchronized (audit) {
          audit.add(event);
        }
      }

      @Override public List<AuditEvent> query(AuditQuery query) {
        synchronized (audit) {
          return List.copyOf(audit);
        }
      }
    });
    clientAddress = "203.0.113." + ADDRESSES.getAndIncrement();
    idp = StubIdentityProvider.start(CLIENT_ID, clock);
    issuer = idp.issuer();
    flow = flowWithTokenEndpoint(idp.tokenEndpoint());
    HttpClient http = HttpClient.newHttpClient();
    validator = new DefaultIdTokenValidator(new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new HttpJwksClient(idp.jwksUri(), http, clock),
        new ClaimExpectations(Optional.of(issuer), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        clock), clock);
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", "alice");
    claims.put("nonce", NONCE);
    idp.withIdTokenClaims(claims);
  }

  @AfterEach
  void stop() {
    idp.close();
    FederatedLoginAudit.shared().flushRefusalAudit();
    System.clearProperty("jcustos.dev");
    JCustosServiceResolver.resetAll();
  }

  private HttpAuthorizationCodeFlow flowWithTokenEndpoint(URI tokenEndpoint) {
    HttpClient http = HttpClient.newHttpClient();
    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication(CLIENT_ID),
        Optional.of(idp.authorizationEndpoint()), tokenEndpoint,
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10),
        Optional.of(idp.issuer()), false);
    return new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(tokenEndpoint,
            new ClientAuthentication.NoneAuthentication(CLIENT_ID), http, clock),
        new JdkInMemoryStateStore(100, clock), clock);
  }

  private OAuth2CallbackHandler handler() {
    return OAuth2CallbackHandler.validatingIdToken(flow, validator, issuer, CLIENT_ID, sink);
  }

  private String start() {
    return start(flow);
  }

  private static String start(HttpAuthorizationCodeFlow target) {
    return target.startRequest(new StartRequestParams(Set.of(), Map.of(), Optional.of(NONCE),
        Optional.empty())).stateKey();
  }

  private static String cookieFor(String state) {
    String setCookie = CallbackStateBinding.hostCookieHeader(state);
    return setCookie.substring(0, setCookie.indexOf(';'));
  }

  private RestRequest request(Map<String, List<String>> query, Optional<String> cookie) {
    Map<String, String> headers = cookie.map(c -> Map.of("Cookie", c)).orElse(Map.of());
    String address = clientAddress;
    return new RestRequest() {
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
        Map<String, String> single = new LinkedHashMap<>();
        query.forEach((name, values) -> single.put(name, values.getFirst()));
        return single;
      }

      @Override public Map<String, List<String>> queryParameterValues() {
        return query;
      }

      @Override public Optional<String> remoteAddress() {
        return Optional.of(address);
      }
    };
  }

  private CapturingResponse call(OAuth2CallbackHandler target, Map<String, List<String>> query,
                                 Optional<String> cookie) {
    CapturingResponse response = new CapturingResponse();
    target.handle(request(query, cookie), response);
    return response;
  }

  private CapturingResponse validCallback(OAuth2CallbackHandler target, String state) {
    return call(target, Map.of("code", List.of("auth-code"), "state", List.of(state)),
        Optional.of(cookieFor(state)));
  }

  private List<AuditEvent> events() {
    synchronized (audit) {
      return List.copyOf(audit);
    }
  }

  private List<LoginFailed> failures() {
    return events().stream().filter(LoginFailed.class::isInstance)
        .map(LoginFailed.class::cast).toList();
  }

  private LoginFailed onlyFailure(String reason) {
    List<LoginFailed> failures = failures();
    assertEquals(1, failures.size(), events().toString());
    LoginFailed failure = failures.getFirst();
    assertEquals(reason, failure.reason());
    assertEquals(clientAddress, failure.clientAddress());
    assertEquals("", failure.username(), "a refused callback names no account");
    return failure;
  }

  @Test
  @DisplayName("no binding cookie: 400, one LoginFailed oauth2/binding-mismatch, the state stays usable")
  void missingBindingCookie() {
    String state = start();
    CapturingResponse refused = call(handler(),
        Map.of("code", List.of("auth-code"), "state", List.of(state)), Optional.empty());

    assertEquals(HttpStatus.BAD_REQUEST.code(), refused.status);
    onlyFailure(FederatedLoginAudit.REASON_BINDING_MISMATCH);
    assertEquals(HttpStatus.NO_CONTENT.code(), validCallback(handler(), state).status,
        "the state was not consumed by the refused callback");
  }

  @Test
  @DisplayName("a repeated state: 400 and LoginFailed oauth2/callback-refused")
  void repeatedState() {
    String state = start();
    CapturingResponse refused = call(handler(),
        Map.of("code", List.of("auth-code"), "state", List.of(state, state)),
        Optional.of(cookieFor(state)));

    assertEquals(HttpStatus.BAD_REQUEST.code(), refused.status);
    onlyFailure(FederatedLoginAudit.REASON_CALLBACK_REFUSED);
  }

  @Test
  @DisplayName("a consumed state (the same callback twice): LoginFailed oauth2/state-invalid")
  void consumedState() {
    String state = start();
    assertEquals(HttpStatus.NO_CONTENT.code(), validCallback(handler(), state).status);
    CapturingResponse replay = validCallback(handler(), state);

    assertEquals(HttpStatus.BAD_REQUEST.code(), replay.status);
    onlyFailure(FederatedLoginAudit.REASON_STATE_INVALID);
  }

  @Test
  @DisplayName("a foreign iss: LoginFailed oauth2/issuer-mismatch")
  void foreignIssuer() {
    String state = start();
    CapturingResponse refused = call(handler(), Map.of("code", List.of("auth-code"),
        "state", List.of(state), "iss", List.of("https://evil.example")),
        Optional.of(cookieFor(state)));

    assertEquals(HttpStatus.BAD_REQUEST.code(), refused.status);
    onlyFailure(FederatedLoginAudit.REASON_ISSUER_MISMATCH);
  }

  @Test
  @DisplayName("error=access_denied: 403 and LoginFailed oauth2/authorization-denied")
  void accessDenied() {
    String state = start();
    CapturingResponse refused = call(handler(),
        Map.of("error", List.of("access_denied"), "state", List.of(state)),
        Optional.of(cookieFor(state)));

    assertEquals(HttpStatus.FORBIDDEN.code(), refused.status);
    onlyFailure(FederatedLoginAudit.REASON_AUTHORIZATION_DENIED);
  }

  @Test
  @DisplayName("the token endpoint answers 500: 502 and LoginFailed oauth2/token-endpoint")
  void tokenEndpointFails() throws Exception {
    HttpServer failing = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    failing.createContext("/token", exchange -> {
      exchange.sendResponseHeaders(HttpStatus.INTERNAL_SERVER_ERROR.code(), -1);
      exchange.close();
    });
    failing.start();
    try {
      flow = flowWithTokenEndpoint(
          URI.create("http://127.0.0.1:" + failing.getAddress().getPort() + "/token"));
      String state = start();
      CapturingResponse refused = validCallback(handler(), state);

      assertEquals(HttpStatus.BAD_GATEWAY.code(), refused.status);
      onlyFailure(FederatedLoginAudit.REASON_TOKEN_ENDPOINT);
    } finally {
      failing.stop(0);
    }
  }

  @Test
  @DisplayName("an ID token for another audience: 403 and LoginFailed oauth2/id-token-...")
  void idTokenForAnotherAudience() {
    OAuth2CallbackHandler otherAudience =
        OAuth2CallbackHandler.validatingIdToken(flow, validator, issuer, "another-client", sink);
    String state = start();
    CapturingResponse refused = validCallback(otherAudience, state);

    assertEquals(HttpStatus.FORBIDDEN.code(), refused.status);
    List<LoginFailed> failures = failures();
    assertEquals(1, failures.size(), events().toString());
    assertTrue(failures.getFirst().reason().startsWith(FederatedLoginAudit.REASON_ID_TOKEN_PREFIX),
        failures.getFirst().reason());
    assertTrue(delivered.isEmpty());
  }

  @Test
  @DisplayName("a valid callback: 204 and exactly one LoginSucceeded with account and session reference")
  void validCallbackAuditsLogin() {
    String state = start();
    CapturingResponse ok = validCallback(handler(), state);

    assertEquals(HttpStatus.NO_CONTENT.code(), ok.status);
    List<LoginSucceeded> logins = events().stream().filter(LoginSucceeded.class::isInstance)
        .map(LoginSucceeded.class::cast).toList();
    assertEquals(1, logins.size(), events().toString());
    assertEquals(ACCOUNT, logins.getFirst().username());
    assertEquals(clientAddress, logins.getFirst().clientAddress());
    assertEquals(SessionRef.of(RAW_SESSION), logins.getFirst().sessionId());
    assertTrue(failures().isEmpty());
  }

  @Test
  @DisplayName("a plain TokenSink without an account: 204, no LoginSucceeded")
  void plainSinkWithoutAccount() {
    OAuth2CallbackHandler plain = new OAuth2CallbackHandler(flow, (result, request) -> { });
    String state = start();

    assertEquals(HttpStatus.NO_CONTENT.code(), validCallback(plain, state).status);
    assertTrue(events().stream().noneMatch(LoginSucceeded.class::isInstance), events().toString());
  }

  @Test
  @DisplayName("no event carries state, code, cookie or token")
  void noSecretsInEvents() {
    String refusedState = start();
    call(handler(), Map.of("code", List.of("secret-code-1"), "state", List.of(refusedState)),
        Optional.empty());
    String acceptedState = start();
    validCallback(handler(), acceptedState);
    String replayed = acceptedState;
    validCallback(handler(), replayed);

    String all = events().toString();
    assertFalse(events().isEmpty());
    for (String secret : List.of(refusedState, acceptedState, "secret-code-1", "auth-code",
        cookieFor(acceptedState), RAW_SESSION)) {
      assertFalse(all.contains(secret), "an event carries " + secret + ": " + all);
    }
    for (ValidatedIdToken token : delivered) {
      assertFalse(all.contains(token.toString()));
    }
  }

  @Test
  @DisplayName("1 000 refused callbacks of one address give at most two events until the flush; no refusal is lost")
  void floodIsThrottled() {
    OAuth2CallbackHandler target = handler();
    for (int i = 0; i < 1_000; i++) {
      call(target, Map.of("code", List.of("c"), "state", List.of("s-" + i)), Optional.empty());
    }
    List<AuditEvent> beforeFlush = events();
    assertTrue(beforeFlush.size() <= 2, "events before the flush: " + beforeFlush.size());

    FederatedLoginAudit.shared().flushRefusalAudit();
    long single = failures().size();
    long bundled = events().stream().filter(RateLimitExceeded.class::isInstance)
        .map(RateLimitExceeded.class::cast)
        .filter(e -> e.scope().equals("oauth2:binding-mismatch"))
        .filter(e -> e.subjectId().equals(clientAddress))
        .mapToLong(RateLimitExceeded::eventsInWindow).sum();
    assertEquals(1_000, single + bundled);
  }

  private static final class CapturingResponse implements RestResponse {
    int status;
    String body;

    @Override public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override public void body(String value) {
      this.body = value;
    }

    @Override public void header(String name, String value) {
      // not needed
    }
  }
}
