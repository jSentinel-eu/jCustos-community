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
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.identity.oidc.DefaultIdTokenValidator;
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
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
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
import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 00.86.00 B2 (bridge concept B.1, G17): the Vaadin callback builds the ID-token expectations
 * from the state of the request ({@link AbstractOAuth2CallbackView#validateIdToken}). The view is
 * entered through the Vaadin router; the flow is the real {@link HttpAuthorizationCodeFlow} with
 * the session-bound {@link VaadinSessionStateStore}; the code exchange, the JWKS fetch and the
 * validation of the real signed ID token run over loopback HTTP against the
 * {@link StubIdentityProvider}. No mocking framework.
 *
 * <p>A refused ID token fails closed: the view ends the session the browser arrived with
 * ({@link AbstractOAuth2CallbackView#REASON_ID_TOKEN_REFUSED}) - also when {@code onTokens}
 * bound the subject before it validated, or ignored the refusal.
 */
@DisplayName("B2 — the Vaadin callback enforces acr_values/max_age of the request")
class OAuth2CallbackRequestedAuthenticationTest {

  private static final String CLIENT_ID = "rp";
  private static final String NONCE = "n-vaadin";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private StubIdentityProvider idp;
  private static HttpAuthorizationCodeFlow flow;
  private static IdTokenValidator validator;
  private static String issuer;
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
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.<String, String>forType(String.class));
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
    CallbackView.outcomes = List.of();
    BindFirstCallbackView.outcomes = List.of();

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(CallbackView.class, BindFirstCallbackView.class,
        LandingView.class, ErrorLandingView.class));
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

  @Test
  @DisplayName("a requested acr and a fresh auth_time complete the login and record the facts")
  void requestMet_loginCompletes() {
    idp.withIdTokenClaims(claims("phr", Instant.now().minusSeconds(30)));
    String fixatedId = session.getSession().getId();

    navigate(StartRequestParams.empty().withAcrValues("phrh", "phr").withMaxAge(Duration.ofMinutes(5)));

    assertInstanceOf(LandingView.class, activeView());
    assertTrue(CallbackView.outcomes.getFirst().isSuccess());
    assertNotEquals(fixatedId, session.getSession().getId(), "the id rotated");
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
    assertEquals(Optional.of(Optional.of("phr")),
        VaadinFederatedLogin.current().map(facts -> facts.acr()),
        "validateIdToken hands the facts of the validated token to recordFederatedLogin");
  }

  @Test
  @DisplayName("an ID token without the requested acr ends at the error target, without login")
  void missingAcr_refused() {
    idp.withIdTokenClaims(claims(null, Instant.now()));

    assertRefused(StartRequestParams.empty().withAcrValues("phr"), "oidc/acr-unsatisfied");
  }

  @Test
  @DisplayName("an ID token with another acr ends at the error target, without login")
  void wrongAcr_refused() {
    idp.withIdTokenClaims(claims("urn:jcustos:acr:sf", Instant.now()));

    assertRefused(StartRequestParams.empty().withAcrValues("phrh", "phr"), "oidc/acr-unsatisfied");
  }

  @Test
  @DisplayName("an auth_time older than the requested max_age ends at the error target, without login")
  void staleAuthTime_refused() {
    idp.withIdTokenClaims(claims("phr", Instant.now().minus(Duration.ofHours(1))));

    assertRefused(StartRequestParams.empty().withMaxAge(Duration.ofMinutes(5)), "oidc/auth-time-stale");
  }

  @Test
  @DisplayName("a token response without an ID token ends at the error target, without login")
  void missingIdToken_refused() {
    idp.withIdTokenOmitted(true);

    assertRefused(StartRequestParams.empty(), IdTokenValidationError.ID_TOKEN_MISSING);
  }

  @Test
  @DisplayName("fail closed: a subject bound before the validation does not survive a refused token")
  void subjectBoundBeforeValidation_refusedTokenEndsTheSession() {
    idp.withIdTokenClaims(claims("urn:jcustos:acr:sf", Instant.now()));
    String fixatedId = session.getSession().getId();

    navigate("b2-bind-first-callback", StartRequestParams.empty().withAcrValues("phr"));

    assertEquals(List.of(Optional.of("oidc/acr-unsatisfied")), codes(BindFirstCallbackView.outcomes));
    assertSessionEnded(fixatedId);
    assertEquals("alice", audit.single(SessionInvalidated.class).subjectId(),
        "the subject onTokens bound is the one whose session was ended");
  }

  @Test
  @DisplayName("fail closed: a subject bound regardless of a missing ID token does not survive")
  void subjectBoundBeforeValidation_missingIdTokenEndsTheSession() {
    idp.withIdTokenOmitted(true);
    String fixatedId = session.getSession().getId();

    navigate("b2-bind-first-callback", StartRequestParams.empty());

    assertEquals(List.of(Optional.of(IdTokenValidationError.ID_TOKEN_MISSING)),
        codes(BindFirstCallbackView.outcomes));
    assertSessionEnded(fixatedId);
  }

  @Test
  @DisplayName("a subject bound before a successful validation completes the login as before")
  void subjectBoundBeforeValidation_acceptedTokenLogsIn() {
    idp.withIdTokenClaims(claims("phr", Instant.now()));
    String fixatedId = session.getSession().getId();

    navigate("b2-bind-first-callback", StartRequestParams.empty().withAcrValues("phr"));

    assertInstanceOf(LandingView.class, activeView());
    assertEquals(VaadinSessionState.OPEN, session.getState());
    assertNotEquals(fixatedId, session.getSession().getId(), "the id rotated");
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
  }

  // ── helpers ────────────────────────────────────────────────────

  private void assertRefused(StartRequestParams params, String code) {
    String fixatedId = session.getSession().getId();

    navigate(params);

    assertEquals(List.of(Optional.of(code)), codes(CallbackView.outcomes));
    assertSessionEnded(fixatedId);
  }

  /** A refused ID token is a failed login: the session the browser arrived with is ended. */
  private void assertSessionEnded(String fixatedId) {
    assertInstanceOf(ErrorLandingView.class, activeView(), "a refused ID token is a failed login");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(AbstractOAuth2CallbackView.REASON_ID_TOKEN_REFUSED, invalidated.reason());
    assertEquals(SessionRef.of(fixatedId), invalidated.sessionId(),
        "the pre-login session is ended, no rotation happened before");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the pre-login session is closed");
    assertEquals(Optional.empty(), SubjectStores.subjectStore().currentSubject(String.class));
    assertNull(session.getAttribute(String.class), "no subject survives on the session");
    assertTrue(VaadinFederatedLogin.current().isEmpty());
    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE), "no facts recorded");
  }

  private static List<Optional<String>> codes(List<Result<ValidatedIdToken, String>> outcomes) {
    return outcomes.stream().map(r -> r.fold(ok -> Optional.<String>empty(), Optional::of)).toList();
  }

  private void navigate(StartRequestParams params) {
    navigate("b2-callback", params);
  }

  private void navigate(String route, StartRequestParams params) {
    String state = flow.startRequest(new StartRequestParams(params.additionalScopes(),
        params.additionalParams(), Optional.of(NONCE), params.resumeTarget(), params.acrValues(),
        params.maxAge(), params.prompt())).stateKey();
    UI.getCurrent().navigate(route + "?code=auth-code&state=" + state);
  }

  private static Object activeView() {
    return UI.getCurrent().getInternals().getActiveRouterTargetsChain().getFirst();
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

  /** The application's callback route, following the documented recipe. */
  @Route("b2-callback")
  public static class CallbackView extends AbstractOAuth2CallbackView {
    static List<Result<ValidatedIdToken, String>> outcomes;

    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      Result<ValidatedIdToken, String> validated = validateIdToken(result, validator, issuer, CLIENT_ID);
      outcomes = List.of(validated);
      if (validated.isSuccess()) {
        SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      }
    }

    @Override protected String successTarget() {
      return "b2-landing";
    }

    @Override protected String errorTarget() {
      return "b2-error";
    }
  }

  /**
   * The dangerous order the base must survive: the subject is bound before the validation and the
   * result of {@code validateIdToken} is ignored.
   */
  @Route("b2-bind-first-callback")
  public static class BindFirstCallbackView extends AbstractOAuth2CallbackView {
    static List<Result<ValidatedIdToken, String>> outcomes;

    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      outcomes = List.of(validateIdToken(result, validator, issuer, CLIENT_ID));
    }

    @Override protected String successTarget() {
      return "b2-landing";
    }

    @Override protected String errorTarget() {
      return "b2-error";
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

  @Route("b2-landing")
  public static class LandingView extends Div {
  }

  @Route("b2-error")
  public static class ErrorLandingView extends Div {
  }
}
