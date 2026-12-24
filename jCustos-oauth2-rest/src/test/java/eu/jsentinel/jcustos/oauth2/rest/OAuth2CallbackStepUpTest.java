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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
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
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.test.oidc.MockClock;
import eu.jsentinel.jcustos.test.oidc.StubIdentityProvider;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * B4 (TOTP/bridge concept B.1, item 4): over REST the client runs the step-up request itself; a
 * handler built with {@code validatingStepUp} makes sure that its callback never changes the
 * subject of a session. Real {@link HttpAuthorizationCodeFlow}, real signed ID tokens validated
 * against the loopback {@link StubIdentityProvider}, a real map of sessions; no mocking framework.
 */
@DisplayName("B4 — the REST callback of a step-up keeps the subject, or ends the session")
class OAuth2CallbackStepUpTest {

  private static final String CLIENT_ID = "rp";
  private static final String NONCE = "n-step-up";
  private static final String SESSION_HEADER = "X-Test-Session";

  private final MockClock clock = MockClock.fixed();
  private final Sessions sessions = new Sessions();
  private final List<AuditEvent> audit = new ArrayList<>();
  private final List<ValidatedIdToken> delivered = new ArrayList<>();
  private StubIdentityProvider idp;
  private HttpAuthorizationCodeFlow flow;
  private OAuth2CallbackHandler handler;
  private DefaultIdTokenValidator validator;
  private String issuer;

  @BeforeEach
  void wire() {
    System.setProperty("jcustos.dev", "true");
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override public void publish(AuditEvent event) {
        audit.add(event);
      }

      @Override public List<AuditEvent> query(AuditQuery query) {
        return List.copyOf(audit);
      }
    });
    idp = StubIdentityProvider.start(CLIENT_ID, clock);
    issuer = idp.issuer();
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
    validator = new DefaultIdTokenValidator(new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new HttpJwksClient(idp.jwksUri(), http, clock),
        new ClaimExpectations(Optional.of(issuer), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        clock), clock);
    handler = OAuth2CallbackHandler.validatingStepUp(flow, validator, issuer, CLIENT_ID, sessions,
        (CallbackResult result, ValidatedIdToken idToken, RestRequest request) -> {
          delivered.add(idToken);
          sessions.bind(request, idToken);
        });
  }

  @AfterEach
  void stop() {
    idp.close();
    System.clearProperty("jcustos.dev");
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the same iss/sub: the sink receives the token and replaces the facts (204)")
  void sameSubject_delivered() {
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));

    CapturingResponse response = callback("s-1", "alice", "phr");

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    assertEquals(1, delivered.size());
    assertEquals(Optional.of("phr"), sessions.acr.get("s-1"), "the facts of the step-up replace the login's");
    assertTrue(audit.stream().noneMatch(FederatedStepUpSubjectMismatch.class::isInstance));
  }

  @Test
  @DisplayName("another sub: audit, the session is ended, 403, and the sink is not called")
  void otherSubject_endsTheSession() {
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));

    CapturingResponse response = callback("s-1", "mallory", "phr");

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertEquals(OAuth2CallbackHandler.LOGIN_REFUSED_BODY, response.body);
    assertTrue(delivered.isEmpty(), "a change of subject never reaches the sink");
    assertTrue(sessions.ended.contains("s-1"), "the session is ended");
    FederatedStepUpSubjectMismatch mismatch = audit.stream()
        .filter(FederatedStepUpSubjectMismatch.class::isInstance)
        .map(FederatedStepUpSubjectMismatch.class::cast)
        .findFirst().orElseThrow();
    assertEquals("alice", mismatch.subjectId());
    assertEquals(issuer, mismatch.issuer());
    assertNull(mismatch.presentedIssuer());
    assertEquals("alice", mismatch.expectedSubject());
    assertEquals("mallory", mismatch.presentedSubject());
    assertEquals(SessionRef.of("s-1"), mismatch.sessionRef());
  }

  @Test
  @DisplayName("a session of another issuer: another person, the session is ended")
  void otherIssuer_endsTheSession() {
    sessions.signedIn("s-1", "alice", new FederatedSubject("https://other.example", "alice"));

    CapturingResponse response = callback("s-1", "alice", "phr");

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertTrue(sessions.ended.contains("s-1"));
    FederatedStepUpSubjectMismatch mismatch = audit.stream()
        .filter(FederatedStepUpSubjectMismatch.class::isInstance)
        .map(FederatedStepUpSubjectMismatch.class::cast)
        .findFirst().orElseThrow();
    assertEquals("https://other.example", mismatch.issuer());
    assertEquals(issuer, mismatch.presentedIssuer());
  }

  @Test
  @DisplayName("a callback without a signed-in session is an ordinary login")
  void noSession_isALogin() {
    CapturingResponse response = callback("fresh", "mallory", "pwd");

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    assertEquals(1, delivered.size());
    assertTrue(sessions.ended.isEmpty());
  }

  @Test
  @DisplayName("a session view that fails refuses the callback and leaves the session as it is")
  void failingSessionView_refuses() {
    OAuth2CallbackHandler failing = OAuth2CallbackHandler.validatingStepUp(flow,
        new DefaultIdTokenValidator(new NimbusJwtValidator(
            AlgorithmProfile.STRICT_MODERN.toAllowList(),
            new HttpJwksClient(idp.jwksUri(), HttpClient.newHttpClient(), clock),
            new ClaimExpectations(Optional.of(issuer), Set.of(CLIENT_ID),
                true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
            clock), clock),
        issuer, CLIENT_ID,
        new OAuth2CallbackHandler.FederatedSession() {
          @Override public Optional<FederatedSubject> federatedSubject(RestRequest request) {
            throw new IllegalStateException("store down");
          }

          @Override public void end(RestRequest request) {
            throw new AssertionError("must not end a session it could not read");
          }
        },
        (result, idToken, request) -> delivered.add(idToken));

    CapturingResponse response = callback(failing, "s-1", "alice", "phr");

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertTrue(delivered.isEmpty());
  }

  @Test
  @DisplayName("a validated token without sub cannot be compared: the session is ended, 403, no mismatch audit")
  void tokenWithoutSubject_endsTheSessionUnverified() {
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));
    DefaultIdTokenValidator real = new DefaultIdTokenValidator(new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new HttpJwksClient(idp.jwksUri(), HttpClient.newHttpClient(), clock),
        new ClaimExpectations(Optional.of(issuer), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        clock), clock);
    // a real validator whose result is then stripped of sub, as a lenient custom validator might
    // hand it over
    IdTokenValidator withoutSubject = (compact, expectations) -> real.validate(compact, expectations)
        .map(token -> {
          Map<String, Object> claims = new HashMap<>(token.jwt().claims());
          claims.remove("sub");
          ValidatedJwt jwt = new ValidatedJwt(token.jwt().compact(), token.jwt().header(), claims,
              token.jwt().validatedAt());
          return new ValidatedIdToken(jwt, token.nonce(), token.authTime(), token.acr(),
              token.amr(), token.authorizedParty(), token.sessionState());
        });
    OAuth2CallbackHandler unverified = OAuth2CallbackHandler.validatingStepUp(flow, withoutSubject,
        issuer, CLIENT_ID, sessions, (result, idToken, request) -> delivered.add(idToken));

    CapturingResponse response = callback(unverified, "s-1", "alice", "phr");

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertTrue(delivered.isEmpty(), "an uncompared token never reaches the sink");
    assertTrue(sessions.ended.contains("s-1"), "the session is ended (fail closed)");
    assertTrue(audit.stream().noneMatch(FederatedStepUpSubjectMismatch.class::isInstance),
        "no subject was presented, so no mismatch is claimed");
  }

  // ── RF16: a step-up for the same subject is audited as StepUpSatisfied ──────

  @Test
  @DisplayName("RF16: a step-up for the same subject is audited as StepUpSatisfied (FEDERATED, route of the resume target)")
  void sameSubject_auditsStepUpSatisfied() {
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));
    StartRequestParams params = new StartRequestParams(Set.of(), Map.of(), Optional.of(NONCE),
        Optional.of(URI.create("/api/transfer?amount=100"))).withAcrValues("phr");

    CapturingResponse response = callback(handler, "s-1", claims("alice", "phr"), params);

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    List<StepUpSatisfied> satisfied = audit.stream()
        .filter(StepUpSatisfied.class::isInstance).map(StepUpSatisfied.class::cast).toList();
    assertEquals(1, satisfied.size(), "one step-up, one record: " + audit);
    assertEquals("alice", satisfied.getFirst().subjectId());
    assertEquals(ProofMethod.FEDERATED, satisfied.getFirst().proof());
    assertEquals(OAuth2CallbackHandler.FEDERATED_METHOD, satisfied.getFirst().method());
    assertEquals("/api/transfer", satisfied.getFirst().route(), "the path, never the query");
    assertEquals(SessionRef.of("s-1"), satisfied.getFirst().sessionRef());
  }

  @Test
  @DisplayName("RF16: an encoded line break in the resume target never reaches the route as a raw character (CWE-117)")
  void encodedLineBreakInResumeTarget_routeStaysOneField() {
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));
    StartRequestParams params = new StartRequestParams(Set.of(), Map.of(), Optional.of(NONCE),
        Optional.of(URI.create("/api/tr%0d%0aansfer%20now?return_to=x"))).withAcrValues("phr");

    CapturingResponse response = callback(handler, "s-1", claims("alice", "phr"), params);

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    StepUpSatisfied satisfied = audit.stream()
        .filter(StepUpSatisfied.class::isInstance).map(StepUpSatisfied.class::cast)
        .findFirst().orElseThrow(() -> new AssertionError("no StepUpSatisfied: " + audit));
    assertEquals("/api/tr%0d%0aansfer%20now", satisfied.route(),
        "the raw path, never decoded, never the query");
    assertTrue(satisfied.route().chars().noneMatch(c -> Character.isISOControl(c) || c == ' '),
        satisfied.route());
  }

  @Test
  @DisplayName("RF16: the route of the resume target is scrubbed and cut to the bounded length")
  void auditRoute_scrubsAndBounds() {
    String longPath = "/" + "a".repeat(300);
    assertEquals(LogFieldScrubber.MAX_BOUNDED_LENGTH,
        OAuth2CallbackHandler.auditRoute(Optional.of(URI.create(longPath))).length());
    assertEquals("/api/tr%0D%0Aansfer",
        OAuth2CallbackHandler.auditRoute(Optional.of(URI.create("/api/tr%0D%0Aansfer?q=1"))));
    // the multi-argument constructor leaves non-ASCII "other" characters unquoted, so a raw path
    // can still carry a format character such as U+202E (right-to-left override); the scrub
    // replaces it
    URI withFormatCharacter = uriOfPath("/api/a\u202eb");
    assertEquals("/api/a\u202eb", withFormatCharacter.getRawPath(), "precondition: left unquoted");
    assertEquals("/api/a?b", OAuth2CallbackHandler.auditRoute(Optional.of(withFormatCharacter)));
    assertNull(OAuth2CallbackHandler.auditRoute(Optional.empty()));
    assertNull(OAuth2CallbackHandler.auditRoute(Optional.of(URI.create("mailto:alice@example.org"))),
        "an opaque URI has no path");
  }

  private static URI uriOfPath(String path) {
    try {
      return new URI(null, null, path, null);
    } catch (URISyntaxException e) {
      throw new AssertionError(e);
    }
  }

  @Test
  @DisplayName("RF16: without FederatedSession.subjectId the step-up stands (204) but is not audited")
  void sessionWithoutAccount_stepUpUnaudited() {
    OAuth2CallbackHandler.FederatedSession anonymous = new OAuth2CallbackHandler.FederatedSession() {
      @Override public Optional<FederatedSubject> federatedSubject(RestRequest request) {
        return sessions.federatedSubject(request);
      }

      @Override public void end(RestRequest request) {
        sessions.end(request);
      }
    };
    OAuth2CallbackHandler withoutAccount = OAuth2CallbackHandler.validatingStepUp(flow,
        validator, issuer, CLIENT_ID, anonymous,
        (CallbackResult result, ValidatedIdToken idToken, RestRequest request) ->
            delivered.add(idToken));
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));

    CapturingResponse response = callback(withoutAccount, "s-1", "alice", "phr");

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    assertEquals(1, delivered.size());
    assertTrue(audit.stream().noneMatch(StepUpSatisfied.class::isInstance), audit.toString());
  }

  @Test
  @DisplayName("RF16: an ordinary login and a change of subject are never audited as StepUpSatisfied")
  void loginAndMismatch_noStepUpSatisfied() {
    callback("fresh", "bob", "pwd");
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));
    callback("s-1", "mallory", "phr");

    assertTrue(audit.stream().noneMatch(StepUpSatisfied.class::isInstance), audit.toString());
  }

  @Test
  @DisplayName("RF16: a failing audit sink never undoes the step-up (204)")
  void failingAuditSink_stepUpStands() {
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override public void publish(AuditEvent event) {
        throw new IllegalStateException("sink down");
      }

      @Override public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    });
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));

    CapturingResponse response = callback("s-1", "alice", "phr");

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    assertEquals(1, delivered.size());
  }

  // ── RF15: max_age = Long.MAX_VALUE seconds ─────────────────────────────

  private static StartRequestParams unlimitedMaxAge() {
    return new StartRequestParams(Set.of(), Map.of(), Optional.of(NONCE), Optional.empty())
        .withMaxAge(Duration.ofSeconds(Long.MAX_VALUE));
  }

  @Test
  @DisplayName("RF15: max_age = Long.MAX_VALUE with an auth_time: the step-up is delivered (204), no exception")
  void unlimitedMaxAge_withAuthTime_delivered() {
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));

    CapturingResponse response = callback(handler, "s-1", claims("alice", "phr"), unlimitedMaxAge());

    assertEquals(HttpStatus.NO_CONTENT.code(), response.status);
    assertEquals(1, delivered.size());
  }

  @Test
  @DisplayName("RF15: max_age = Long.MAX_VALUE without an auth_time: refused with 403, never a 500")
  void unlimitedMaxAge_withoutAuthTime_refused() {
    sessions.signedIn("s-1", "alice", new FederatedSubject(issuer, "alice"));
    Map<String, Object> claims = claims("alice", "phr");
    claims.remove("auth_time");

    CapturingResponse response = callback(handler, "s-1", claims, unlimitedMaxAge());

    assertEquals(HttpStatus.FORBIDDEN.code(), response.status);
    assertTrue(delivered.isEmpty(), "a token without auth_time never reaches the sink");
  }

  // ── helpers ────────────────────────────────────────────────────

  private CapturingResponse callback(String sessionId, String subject, String acr) {
    return callback(handler, sessionId, subject, acr);
  }

  private CapturingResponse callback(OAuth2CallbackHandler target, String sessionId,
                                     String subject, String acr) {
    return callback(target, sessionId, claims(subject, acr), new StartRequestParams(Set.of(),
        Map.of(), Optional.of(NONCE), Optional.empty()).withAcrValues(acr));
  }

  private Map<String, Object> claims(String subject, String acr) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    claims.put("nonce", NONCE);
    claims.put("acr", acr);
    claims.put("auth_time", clock.get().getEpochSecond());
    return claims;
  }

  private CapturingResponse callback(OAuth2CallbackHandler target, String sessionId,
                                     Map<String, Object> claims, StartRequestParams params) {
    idp.withIdTokenClaims(claims);
    String state = flow.startRequest(params).stateKey();
    String setCookie = CallbackStateBinding.hostCookieHeader(state);
    Map<String, String> headers = Map.of(
        "Cookie", setCookie.substring(0, setCookie.indexOf(';')),
        SESSION_HEADER, sessionId);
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
    target.handle(request, response);
    return response;
  }

  /** The application's sessions, keyed by a session header. */
  private static final class Sessions implements OAuth2CallbackHandler.FederatedSession {
    final Map<String, FederatedSubject> upstream = new ConcurrentHashMap<>();
    final Map<String, String> subjects = new ConcurrentHashMap<>();
    final Map<String, Optional<String>> acr = new ConcurrentHashMap<>();
    final List<String> ended = new ArrayList<>();

    void signedIn(String sessionId, String subjectId, FederatedSubject federated) {
      upstream.put(sessionId, federated);
      subjects.put(sessionId, subjectId);
    }

    void bind(RestRequest request, ValidatedIdToken token) {
      String id = id(request);
      upstream.put(id, FederatedSubject.from(token).getOrThrow());
      subjects.put(id, token.subject().orElseThrow());
      acr.put(id, token.acr());
    }

    @Override public Optional<FederatedSubject> federatedSubject(RestRequest request) {
      return Optional.ofNullable(upstream.get(id(request)));
    }

    @Override public void end(RestRequest request) {
      String id = id(request);
      upstream.remove(id);
      subjects.remove(id);
      ended.add(id);
    }

    @Override public Optional<String> subjectId(RestRequest request) {
      return Optional.ofNullable(subjects.get(id(request)));
    }

    @Override public Optional<String> sessionId(RestRequest request) {
      return Optional.of(id(request));
    }

    private static String id(RestRequest request) {
      return request.headers().get(SESSION_HEADER);
    }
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
