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
package eu.jsentinel.jcustos.oauth2.vaadin;

/*-
 * #%L
 * jCustos OAuth2 — Vaadin callback adapter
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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.identity.oidc.DefaultIdTokenValidator;
import eu.jsentinel.jcustos.identity.oidc.FederatedStepUpRequest;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticated;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.impl.HttpJwksClient;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow.StartRequestParams;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.test.oidc.StubIdentityProvider;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockService;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.ServiceException;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinServletContext;
import com.vaadin.flow.server.VaadinServletService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * B4 (TOTP/bridge concept B.1, item 4): a step-up at the identity provider started with
 * {@link FederatedStepUp} replaces the facts of the session only when the new ID token names the
 * same {@code iss}/{@code sub}, returns to the route it started from, and ends the session for any
 * other subject - with the audit {@code FederatedStepUpSubjectMismatch}.
 *
 * <p>Everything is real: the {@link HttpAuthorizationCodeFlow} with the session-bound
 * {@link VaadinSessionStateStore}, the code exchange, the JWKS fetch and the validation of the
 * signed ID token over loopback HTTP against the {@link StubIdentityProvider}, the Vaadin router
 * (browserless). No mocking framework.
 */
@DisplayName("B4 — a step-up at the identity provider keeps the subject, or ends the session")
class FederatedStepUpCallbackTest {

  private static final String CLIENT_ID = "rp";
  private static final String NONCE = "n-login";
  private static final String RETURN = "b4-target?tab=keys";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private StubIdentityProvider idp;
  private static HttpAuthorizationCodeFlow flow;
  private static IdTokenValidator validator;
  private static String issuer;
  private FederatedStepUp stepUp;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeEach
  void wire() {
    System.setProperty("jcustos.dev", "true");
    idp = StubIdentityProvider.start(CLIENT_ID, Instant::now);
    issuer = idp.issuer();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setAuthenticationService(
        FakeAuthenticationService.<String, String>forType(String.class));
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    SubjectStores.setSubjectStore(new VaadinSessionSubjectStore());

    HttpClient http = HttpClient.newHttpClient();
    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication(CLIENT_ID),
        Optional.of(idp.authorizationEndpoint()), idp.tokenEndpoint(),
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10));
    flow = new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(idp.tokenEndpoint(),
            new ClientAuthentication.NoneAuthentication(CLIENT_ID), http, Instant::now),
        BrowserCookieJar.around(new VaadinSessionStateStore()));
    validator = new DefaultIdTokenValidator(new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new HttpJwksClient(idp.jwksUri(), http, Instant::now),
        new ClaimExpectations(Optional.of(issuer), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        Instant::now));
    stepUp = new FederatedStepUp(flow);

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(CallbackView.class, NoFactsCallbackView.class,
        UnbindingCallbackView.class,
        LandingView.class, ErrorLandingView.class, TargetView.class, OtherTargetView.class));
    MockVaadin.setup(MockedUI::new, new PlainSessionServlet(routes));
    session = VaadinSession.getCurrent();
  }

  @AfterEach
  void cleanUp() {
    try {
      MockVaadin.tearDown();
    } finally {
      idp.close();
      System.clearProperty("jcustos.dev");
      JCustosServiceResolver.resetAll();
      SubjectStores.reset();
      flow = null;
      validator = null;
    }
  }

  // ── acceptance: same subject → facts replaced, back to the route ─────────

  @Test
  @DisplayName("same iss/sub: the facts are replaced, the id rotates and the view returns to the route")
  void sameSubject_replacesFactsAndReturns() {
    login("alice", "pwd");
    String loginId = session.getSession().getId();

    URI redirect = stepUp.begin(StartRequestParams.empty().withAcrValues("phr")
        .withPrompt(AuthorizationCodeFlow.Prompt.LOGIN), RETURN).getOrThrow();
    Map<String, String> request = query(redirect);
    assertEquals("phr", request.get("acr_values"));
    assertEquals("login", request.get("prompt"));
    assertTrue(request.get("nonce").startsWith(FederatedStepUp.NONCE_PREFIX),
        "a step-up carries a fresh nonce, marked as a step-up's");
    assertTrue(stepUp.isPending(request.get("state")));

    answer("alice", "phr", request);

    assertInstanceOf(TargetView.class, activeView(), "the step-up returns to the route");
    assertEquals(List.of("keys"), UI.getCurrent().getInternals().getActiveViewLocation()
        .getQueryParameters().getParameters().get("tab"), "with its query string");
    FederatedLoginFacts facts = VaadinFederatedLogin.current().orElseThrow();
    assertEquals(Optional.of("phr"), facts.acr(), "the facts of the step-up replace the login's");
    assertEquals(Optional.of(new FederatedSubject(issuer, "alice")),
        VaadinFederatedLogin.currentSubject());
    assertEquals(VaadinSessionState.OPEN, session.getState());
    assertNotEquals(loginId, session.getSession().getId(), "the id rotates as after every login");
    assertTrue(audit.all(FederatedStepUpSubjectMismatch.class).isEmpty());
    assertTrue(audit.all(SessionInvalidated.class).stream().map(SessionInvalidated::reason)
            .noneMatch(reason -> reason.equals(AbstractOAuth2CallbackView.REASON_STEP_UP_SUBJECT_MISMATCH)
                || reason.equals(AbstractOAuth2CallbackView.REASON_STEP_UP_UNVERIFIED)
                || reason.equals(AbstractOAuth2CallbackView.REASON_ID_TOKEN_REFUSED)),
        "only the rotation of the old id is audited: " + audit.events());
    assertFalse(stepUp.isPending(request.get("state")), "a step-up is answered once");
  }

  // ── acceptance: another subject → session ended with audit ──────────────

  @Test
  @DisplayName("another sub: FederatedStepUpSubjectMismatch, the session is ended, the facts stay unreplaced")
  void otherSubject_endsTheSession() {
    login("alice", "pwd");
    String sessionId = session.getSession().getId();
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());

    answer("mallory", "phr", request);

    assertInstanceOf(ErrorLandingView.class, activeView(), "never the route of the step-up");
    FederatedStepUpSubjectMismatch mismatch = audit.single(FederatedStepUpSubjectMismatch.class);
    assertEquals("alice", mismatch.subjectId());
    assertEquals(issuer, mismatch.issuer());
    assertNull(mismatch.presentedIssuer(), "the issuer was the same");
    assertEquals("alice", mismatch.expectedSubject());
    assertEquals("mallory", mismatch.presentedSubject());
    assertEquals(SessionRef.of(sessionId), mismatch.sessionRef(),
        "the session appears only as its reference");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(AbstractOAuth2CallbackView.REASON_STEP_UP_SUBJECT_MISMATCH, invalidated.reason());
    assertTrue(audit.events().indexOf(mismatch) < audit.events().indexOf(invalidated),
        "the mismatch is audited before the session ends");
    assertTrue(audit.all(StepUpSatisfied.class).isEmpty(), "RF16: a mismatch is never satisfied");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is closed");
    assertEquals(Optional.empty(), SubjectStores.subjectStore().currentSubject(String.class),
        "neither alice nor mallory stays signed in");
    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE));
  }

  @Test
  @DisplayName("a step-up callback that hands over no validated token cannot be compared: the session is ended")
  void noFacts_endsTheSessionUnverified() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());
    idp.withIdTokenClaims(claims("alice", "phr", request.get("nonce")));

    UI.getCurrent().navigate("b4-callback-no-facts?code=auth-code&state=" + request.get("state"));

    assertInstanceOf(ErrorLandingView.class, activeView());
    assertEquals(AbstractOAuth2CallbackView.REASON_STEP_UP_UNVERIFIED,
        audit.single(SessionInvalidated.class).reason());
    assertTrue(audit.all(FederatedStepUpSubjectMismatch.class).isEmpty(),
        "no subject was presented, so no mismatch is claimed");
    assertNotEquals(VaadinSessionState.OPEN, session.getState());
  }

  @Test
  @DisplayName("a step-up token without the requested acr is refused like every callback: the session is ended")
  void refusedToken_endsTheSession() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());

    answer("alice", "pwd", request);

    assertInstanceOf(ErrorLandingView.class, activeView());
    assertEquals(AbstractOAuth2CallbackView.REASON_ID_TOKEN_REFUSED,
        audit.single(SessionInvalidated.class).reason());
    assertTrue(audit.all(FederatedStepUpSubjectMismatch.class).isEmpty());
  }

  @Test
  @DisplayName("an error answer of the provider (user cancelled) leaves the session as it was")
  void providerError_keepsTheSession() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());

    UI.getCurrent().navigate("b4-callback?error=access_denied&state=" + request.get("state"));

    assertInstanceOf(ErrorLandingView.class, activeView());
    assertEquals(VaadinSessionState.OPEN, session.getState());
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
    assertEquals(Optional.of("pwd"), VaadinFederatedLogin.current().orElseThrow().acr());
    assertFalse(stepUp.isPending(request.get("state")), "the step-up is gone with its callback");
    assertTrue(audit.all(SessionInvalidated.class).isEmpty());
  }

  // ── RF16: StepUpSatisfied and the retry guard after a failed step-up ──────

  @Test
  @DisplayName("RF16: a step-up without a challenge is audited as satisfied with the path of the route and FEDERATED")
  void sameSubject_withoutChallenge_auditsSatisfied() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());

    answer("alice", "phr", request);

    assertInstanceOf(TargetView.class, activeView());
    StepUpSatisfied satisfied = audit.single(StepUpSatisfied.class);
    assertEquals("alice", satisfied.subjectId());
    assertEquals("b4-target", satisfied.route(), "the path of the return location, never its query");
    assertEquals(FederatedStepUp.FEDERATED_METHOD, satisfied.method());
    assertEquals(ProofMethod.FEDERATED, satisfied.proof());
    assertEquals(SessionRef.of(session.getSession().getId()), satisfied.sessionRef(),
        "the reference of the rotated session");
  }

  @Test
  @DisplayName("RF16: a step-up begun with a challenge is audited with the challenge's route and method")
  void sameSubject_withChallenge_auditsItsRouteAndMethod() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(StartRequestParams.empty()
        .withAcrValues("phr"), RETURN, new FederatedStepUp.Challenge("TargetView", "HARDWARE"))
        .getOrThrow());

    answer("alice", "phr", request);

    StepUpSatisfied satisfied = audit.single(StepUpSatisfied.class);
    assertEquals("TargetView", satisfied.route());
    assertEquals("HARDWARE", satisfied.method());
    assertEquals(ProofMethod.FEDERATED, satisfied.proof());
  }

  @Test
  @DisplayName("RF16: a failing audit sink never undoes the step-up")
  void failingAuditSink_stepUpStands() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());
    JCustosServiceResolver.setJCustosAuditService(new JCustosAuditService() {
      @Override public void publish(AuditEvent event) {
        if (event instanceof StepUpSatisfied) {
          throw new IllegalStateException("sink down");
        }
      }

      @Override public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    });

    answer("alice", "phr", request);

    assertInstanceOf(TargetView.class, activeView(), "the step-up stands");
    assertEquals(Optional.of("phr"), VaadinFederatedLogin.current().orElseThrow().acr());
  }

  @Test
  @DisplayName("RF16: after an error answer no step-up is begun in the session within the retry interval")
  void providerError_refusesStepUpsForTheRetryInterval() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());

    UI.getCurrent().navigate("b4-callback?error=access_denied&state=" + request.get("state"));

    assertInstanceOf(ErrorLandingView.class, activeView());
    assertTrue(audit.all(StepUpSatisfied.class).isEmpty(), "a cancelled step-up is not satisfied");
    assertTrue(stepUp.begin(StartRequestParams.empty(), RETURN).isFailure(),
        "the same route would send the browser round in a loop");
    assertTrue(stepUp.begin(StartRequestParams.empty(), "b4-other").isFailure(),
        "so would a guarded error target, whichever route it is");
    FederatedStepUp later = new FederatedStepUp(flow, Clock.fixed(
        Instant.now().plus(FederatedStepUp.RETRY_INTERVAL).plusSeconds(1), ZoneOffset.UTC));
    assertTrue(later.begin(StartRequestParams.empty(), RETURN).isSuccess(),
        "after the retry interval a step-up is offered again");
  }

  @Test
  @DisplayName("RF16: an error answer to an ordinary login does not block step-ups")
  void ordinaryLoginError_doesNotBlockStepUps() {
    login("alice", "pwd");
    String state = flow.startRequest(StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("b4-callback?error=access_denied&state=" + state);

    assertTrue(stepUp.begin(StartRequestParams.empty(), RETURN).isSuccess());
  }

  @Test
  @DisplayName("RF16: a challenge needs a method; a blank route is no route")
  void challengeValidation() {
    assertThrows(IllegalArgumentException.class, () -> new FederatedStepUp.Challenge("r", " "));
    assertThrows(NullPointerException.class, () -> new FederatedStepUp.Challenge("r", null));
    assertNull(new FederatedStepUp.Challenge(" ", "MFA").route());
  }

  @Test
  @DisplayName("an ordinary login callback is not taken for a waiting step-up")
  void ordinaryLogin_isUnaffected() {
    login("alice", "pwd");
    Map<String, String> waiting = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());

    login("mallory", "pwd");

    assertInstanceOf(LandingView.class, activeView(), "another state is an ordinary login");
    assertTrue(audit.all(FederatedStepUpSubjectMismatch.class).isEmpty());
    assertTrue(stepUp.isPending(waiting.get("state")), "the waiting step-up is untouched");
  }

  // ── when no step-up is offered ─────────────────────────────────────────

  @Test
  @DisplayName("no step-up without a federated login recorded with its subject")
  void noFederatedSubject_noStepUp() {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    assertTrue(stepUp.begin(StartRequestParams.empty(), RETURN).isFailure(), "a form login");

    VaadinFederatedLogin.record(new FederatedLoginFacts(issuer, Optional.empty(), List.of(),
        Optional.empty()));
    assertEquals("the session holds no federated login with its subject",
        stepUp.begin(StartRequestParams.empty(), RETURN).fold(ok -> "", e -> e),
        "facts recorded without a subject cannot be compared");
  }

  // ── RF15: @OidcAuthenticated(maxAge = Long.MAX_VALUE) ─────────────────

  /** A route that accepts any age of the login, but insists on a known auth_time. */
  @OidcAuthenticated(maxAge = Long.MAX_VALUE)
  private static final class UnlimitedFreshness {
  }

  private static StartRequestParams unlimitedFreshnessStepUp() {
    return FederatedStepUpRequest.forAnnotation(
            UnlimitedFreshness.class.getAnnotation(OidcAuthenticated.class))
        .orElseThrow().applyTo(StartRequestParams.empty());
  }

  @Test
  @DisplayName("RF15: a step-up with max_age = Long.MAX_VALUE and an auth_time completes and returns to the route")
  void unlimitedMaxAge_withAuthTime_completes() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(unlimitedFreshnessStepUp(), RETURN)
        .getOrThrow());
    assertEquals(Long.toString(Long.MAX_VALUE), request.get("max_age"));

    answer("alice", "pwd", request);

    assertInstanceOf(TargetView.class, activeView(), "the step-up returns to the route");
    assertEquals(VaadinSessionState.OPEN, session.getState());
    assertTrue(audit.all(SessionInvalidated.class).stream().map(SessionInvalidated::reason)
            .noneMatch(AbstractOAuth2CallbackView.REASON_ID_TOKEN_REFUSED::equals),
        "the token is accepted: " + audit.events());
  }

  @Test
  @DisplayName("RF15: a step-up with max_age = Long.MAX_VALUE but no auth_time is refused, never an exception")
  void unlimitedMaxAge_withoutAuthTime_isRefused() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(unlimitedFreshnessStepUp(), RETURN)
        .getOrThrow());
    Map<String, Object> claims = claims("alice", "pwd", request.get("nonce"));
    claims.remove("auth_time");
    idp.withIdTokenClaims(claims);

    UI.getCurrent().navigate("b4-callback?code=auth-code&state=" + request.get("state"));

    assertInstanceOf(ErrorLandingView.class, activeView(), "refused like every stale token");
    assertEquals(AbstractOAuth2CallbackView.REASON_ID_TOKEN_REFUSED,
        audit.single(SessionInvalidated.class).reason());
  }

  @Test
  @DisplayName("no step-up with prompt=none, to another provider, or to a location outside the application")
  void refusedRequests() {
    login("alice", "pwd");

    assertTrue(stepUp.begin(StartRequestParams.empty().withPrompt(AuthorizationCodeFlow.Prompt.NONE),
        RETURN).isFailure());
    assertTrue(stepUp.forIssuer("https://other.example")
        .begin(StartRequestParams.empty(), RETURN).isFailure());
    assertTrue(stepUp.forIssuer(issuer).begin(StartRequestParams.empty(), RETURN).isSuccess());
    for (String location : List.of("https://evil.example/x", "//evil.example/x", "/b4-target",
        "b4-target/../admin", "b4-target\\x", "javascript:alert(1)", "b4-target\r\nx")) {
      assertTrue(stepUp.begin(StartRequestParams.empty(), location).isFailure(), location);
    }
  }

  @Test
  @DisplayName("a step-up for the same route is not repeated within the retry interval; another route is")
  void retryInterval() {
    login("alice", "pwd");
    answer("alice", "phr", query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow()));
    assertInstanceOf(TargetView.class, activeView());

    assertTrue(stepUp.begin(StartRequestParams.empty(), RETURN).isFailure(),
        "a provider that cannot deliver would otherwise send the browser round in a loop");
    assertTrue(stepUp.begin(StartRequestParams.empty(), "b4-other").isSuccess());
    FederatedStepUp later = new FederatedStepUp(flow, Clock.fixed(
        Instant.now().plus(FederatedStepUp.RETRY_INTERVAL).plusSeconds(1), ZoneOffset.UTC));
    assertTrue(later.begin(StartRequestParams.empty(), RETURN).isSuccess());
  }

  @Test
  @DisplayName("a step-up older than PENDING_TTL whose state the flow still accepts is refused, never an ordinary login")
  void expiredStepUp_isRefused() {
    login("alice", "pwd");
    MovableClock clock = new MovableClock(Instant.now());
    FederatedStepUp timed = new FederatedStepUp(flow, clock);
    Map<String, String> request = query(timed.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());
    clock.advance(FederatedStepUp.PENDING_TTL.plusSeconds(5));
    assertFalse(timed.isPending(request.get("state")));

    // the flow's own state lifetime (10 minutes of the system clock) has not run out
    answer("mallory", "phr", request);

    assertRefusedAndUnchanged();
  }

  @Test
  @DisplayName("at most MAX_PENDING step-ups wait per session; the callback of a dropped one is refused")
  void boundedPending() {
    login("alice", "pwd");
    List<Map<String, String>> requests = new java.util.ArrayList<>();
    for (int i = 0; i <= FederatedStepUp.MAX_PENDING; i++) {
      requests.add(query(stepUp.begin(StartRequestParams.empty().withAcrValues("phr"),
          "b4-target?i=" + i).getOrThrow()));
    }

    assertFalse(stepUp.isPending(requests.getFirst().get("state")));
    for (Map<String, String> request : requests.subList(1, requests.size())) {
      assertTrue(stepUp.isPending(request.get("state")));
    }

    answer("mallory", "phr", requests.getFirst());

    assertRefusedAndUnchanged();
  }

  @Test
  @DisplayName("a step-up begun in another session is refused in this one")
  void stepUpOfAnotherSession_isRefused() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());
    session.setAttribute(FederatedStepUp.SESSION_ATTRIBUTE, null);

    answer("mallory", "phr", request);

    assertRefusedAndUnchanged();
  }

  @Test
  @DisplayName("the callback judges the step-up with the step-up's own clock")
  void ownClock_isUsedOnTheCallbackSide() {
    login("alice", "pwd");
    FederatedStepUp behind = new FederatedStepUp(flow,
        Clock.offset(Clock.systemUTC(), FederatedStepUp.PENDING_TTL.multipliedBy(-3)));
    Map<String, String> request = query(behind.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());

    answer("alice", "phr", request);

    assertInstanceOf(TargetView.class, activeView(),
        "a clock behind the system clock must not make the step-up look expired");
    assertEquals(Optional.of("phr"), VaadinFederatedLogin.current().orElseThrow().acr());
    assertTrue(behind.begin(StartRequestParams.empty(), RETURN).isFailure(),
        "the retry interval is judged with the same clock");
  }

  @Test
  @DisplayName("a nonce named in the parameters is replaced by the step-up's own")
  void callersNonce_isReplaced() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(new StartRequestParams(Set.of(), Map.of(),
        Optional.of("caller-nonce"), Optional.empty()), RETURN).getOrThrow());

    assertTrue(request.get("nonce").startsWith(FederatedStepUp.NONCE_PREFIX));
    assertNotEquals("caller-nonce", request.get("nonce"));
  }

  @Test
  @DisplayName("redirect sends the browser of the UI to the identity provider")
  void redirect_setsTheLocation() {
    login("alice", "pwd");
    UI ui = UI.getCurrent();
    ui.getInternals().dumpPendingJavaScriptInvocations();

    URI redirect = stepUp.redirect(ui, StartRequestParams.empty().withAcrValues("phr"), RETURN)
        .getOrThrow();

    List<PendingJavaScriptInvocation> invocations =
        ui.getInternals().dumpPendingJavaScriptInvocations();
    assertTrue(invocations.stream().anyMatch(invocation -> invocation.getInvocation()
            .getParameters().contains(redirect.toString())),
        "the page is sent to " + redirect);
  }

  @Test
  @DisplayName("RF16: redirect with a challenge sends the browser and remembers the challenge for the audit")
  void redirectWithChallenge_setsTheLocation() {
    login("alice", "pwd");
    UI ui = UI.getCurrent();
    ui.getInternals().dumpPendingJavaScriptInvocations();

    URI redirect = stepUp.redirect(ui, StartRequestParams.empty().withAcrValues("phr"), RETURN,
        new FederatedStepUp.Challenge("TargetView", "HARDWARE")).getOrThrow();

    assertTrue(ui.getInternals().dumpPendingJavaScriptInvocations().stream()
            .anyMatch(invocation -> invocation.getInvocation().getParameters()
                .contains(redirect.toString())),
        "the page is sent to " + redirect);
    answer("alice", "phr", query(redirect));
    assertEquals("HARDWARE", audit.single(StepUpSatisfied.class).method());
  }

  @Test
  @DisplayName("a refused redirect with a challenge leaves the page where it is")
  void redirectWithChallenge_refused_staysPut() {
    login("alice", "pwd");
    UI ui = UI.getCurrent();
    ui.getInternals().dumpPendingJavaScriptInvocations();

    Result<URI, String> refused = stepUp.redirect(ui,
        StartRequestParams.empty().withPrompt(AuthorizationCodeFlow.Prompt.NONE), RETURN,
        new FederatedStepUp.Challenge("TargetView", "HARDWARE"));

    assertEquals("prompt=none cannot step up a login", refused.fold(ok -> "", e -> e));
    assertTrue(ui.getInternals().dumpPendingJavaScriptInvocations().isEmpty(),
        "nothing happened");
  }

  @Test
  @DisplayName("every step-up carries a nonce of its own")
  void eachStepUp_hasItsOwnNonce() {
    login("alice", "pwd");

    String first = query(stepUp.begin(StartRequestParams.empty(), RETURN).getOrThrow())
        .get("nonce");
    String second = query(stepUp.begin(StartRequestParams.empty(), "b4-other").getOrThrow())
        .get("nonce");

    assertNotEquals(first, second, "a predictable nonce would not bind the token to its request");
    assertTrue(second.length() > FederatedStepUp.NONCE_PREFIX.length() + 40,
        "32 random bytes after the prefix: " + second);
  }

  @Test
  @DisplayName("a remembered return location Vaadin cannot read leads to the success target, never elsewhere")
  void unreadableReturnLocation_forwardsToTheSuccessTarget() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());
    FederatedStepUp.Pending waiting =
        (FederatedStepUp.Pending) session.getAttribute(FederatedStepUp.SESSION_ATTRIBUTE);
    Instant now = Instant.now();
    waiting.add(request.get("state"), new FederatedStepUp.Entry(issuer, "alice", "alice",
        "b4-target/../admin", now, null, null), now);
    session.setAttribute(FederatedStepUp.SESSION_ATTRIBUTE, waiting);

    answer("alice", "phr", request);

    assertInstanceOf(LandingView.class, activeView());
    assertEquals(Optional.of("phr"), VaadinFederatedLogin.current().orElseThrow().acr());
  }

  @Test
  @DisplayName("RF16: a step-up whose facts could not be recorded is not audited as satisfied")
  void factsNotRecorded_noStepUpSatisfied() {
    login("alice", "pwd");
    Map<String, String> request = query(stepUp.begin(
        StartRequestParams.empty().withAcrValues("phr"), RETURN).getOrThrow());
    idp.withIdTokenClaims(claims("alice", "phr", request.get("nonce")));

    UI.getCurrent().navigate("b4-callback-unbinding?code=auth-code&state=" + request.get("state"));

    assertInstanceOf(TargetView.class, activeView(), "the step-up still returns to its route");
    assertTrue(audit.all(StepUpSatisfied.class).isEmpty(),
        "without recorded facts nothing was satisfied: " + audit.events());
    assertTrue(VaadinFederatedLogin.current().isEmpty());
  }

  // ── helpers ────────────────────────────────────────────────────

  /**
   * The callback of a step-up that no longer waits: refused before {@code onTokens}, the error
   * target, alice still signed in with her facts, nothing audited, the session open.
   */
  private void assertRefusedAndUnchanged() {
    assertInstanceOf(ErrorLandingView.class, activeView(), "never an ordinary login");
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class),
        "the other subject never enters the session");
    assertEquals(Optional.of(new FederatedSubject(issuer, "alice")),
        VaadinFederatedLogin.currentSubject());
    assertEquals(Optional.of("pwd"), VaadinFederatedLogin.current().orElseThrow().acr(),
        "the facts stay those of the login");
    assertEquals(VaadinSessionState.OPEN, session.getState());
    assertTrue(audit.all(FederatedStepUpSubjectMismatch.class).isEmpty());
    assertTrue(audit.all(SessionInvalidated.class).isEmpty(), "no rotation, no ending");
  }

  /** A clock the test moves forward by hand. */
  private static final class MovableClock extends Clock {
    private Instant now;

    MovableClock(Instant start) {
      now = start;
    }

    void advance(Duration by) {
      now = now.plus(by);
    }

    @Override public ZoneOffset getZone() {
      return ZoneOffset.UTC;
    }

    @Override public Clock withZone(java.time.ZoneId zone) {
      throw new UnsupportedOperationException("a test clock in UTC");
    }

    @Override public Instant instant() {
      return now;
    }
  }

  /** An ordinary OIDC login through the callback view. */
  private void login(String subject, String acr) {
    idp.withIdTokenClaims(claims(subject, acr, NONCE));
    String state = flow.startRequest(new StartRequestParams(Set.of(), Map.of(),
        Optional.of(NONCE), Optional.empty())).stateKey();
    UI.getCurrent().navigate("b4-callback?code=auth-code&state=" + state);
    assertInstanceOf(LandingView.class, activeView(), "the login must succeed");
    audit.clear();
  }

  /** The identity provider answers the step-up request for {@code subject}. */
  private void answer(String subject, String acr, Map<String, String> request) {
    idp.withIdTokenClaims(claims(subject, acr, request.get("nonce")));
    UI.getCurrent().navigate("b4-callback?code=auth-code&state=" + request.get("state"));
  }

  private static Map<String, Object> claims(String subject, String acr, String nonce) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    claims.put("nonce", nonce);
    claims.put("acr", acr);
    claims.put("auth_time", Instant.now().getEpochSecond());
    return claims;
  }

  private static Map<String, String> query(URI uri) {
    Map<String, String> query = new LinkedHashMap<>();
    for (String pair : uri.getRawQuery().split("&")) {
      int eq = pair.indexOf('=');
      query.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
          URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
    }
    return query;
  }

  private static Object activeView() {
    return UI.getCurrent().getInternals().getActiveRouterTargetsChain().getFirst();
  }

  /** The application's callback route: validates, binds the token's subject, records the facts. */
  @Route("b4-callback")
  public static class CallbackView extends AbstractOAuth2CallbackView {
    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      Result<ValidatedIdToken, String> validated = validateIdToken(result, validator, issuer, CLIENT_ID);
      validated.toOptional().ifPresent(token -> SubjectStores.subjectStore()
          .setCurrentSubject(token.subject().orElseThrow(), String.class));
    }

    @Override protected String successTarget() {
      return "b4-landing";
    }

    @Override protected String errorTarget() {
      return "b4-error";
    }
  }

  /** A callback that binds a subject without handing the view a validated token. */
  @Route("b4-callback-no-facts")
  public static class NoFactsCallbackView extends AbstractOAuth2CallbackView {
    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    }

    @Override protected String successTarget() {
      return "b4-landing";
    }

    @Override protected String errorTarget() {
      return "b4-error";
    }
  }

  /** A callback that validates the token and then lets go of the subject, so no facts are recorded. */
  @Route("b4-callback-unbinding")
  public static class UnbindingCallbackView extends AbstractOAuth2CallbackView {
    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      validateIdToken(result, validator, issuer, CLIENT_ID);
      SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    }

    @Override protected String successTarget() {
      return "b4-landing";
    }

    @Override protected String errorTarget() {
      return "b4-error";
    }
  }

  /** The real servlet service, creating plain sessions instead of self-recreating ones. */
  private static final class PlainSessionServlet extends MockVaadinServlet {
    PlainSessionServlet(Routes routes) {
      super(routes, MockedUI::new);
    }

    @Override
    protected VaadinServletService createServletService(DeploymentConfiguration configuration) {
      VaadinServletService service = new MockService(this, configuration, MockedUI::new) {
        @Override
        protected VaadinSession createVaadinSession(VaadinRequest request) {
          return new VaadinSession(this);
        }
      };
      try {
        service.init();
      } catch (ServiceException e) {
        throw new IllegalStateException(e);
      }
      getRoutes().register((VaadinServletContext) service.getContext());
      return service;
    }
  }

  @Route("b4-landing")
  public static class LandingView extends Div {
  }

  @Route("b4-error")
  public static class ErrorLandingView extends Div {
  }

  @Route("b4-target")
  public static class TargetView extends Div {
  }

  @Route("b4-other")
  public static class OtherTargetView extends Div {
  }
}
