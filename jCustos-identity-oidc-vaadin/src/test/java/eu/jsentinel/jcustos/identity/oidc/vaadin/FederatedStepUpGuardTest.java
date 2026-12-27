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
package eu.jsentinel.jcustos.identity.oidc.vaadin;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.identity.oidc.DefaultIdTokenValidator;
import eu.jsentinel.jcustos.identity.oidc.OidcAuthenticated;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.impl.HttpJwksClient;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.EndpointSecurity;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oauth2.vaadin.AbstractOAuth2CallbackView;
import eu.jsentinel.jcustos.oauth2.vaadin.FederatedStepUp;
import eu.jsentinel.jcustos.oauth2.vaadin.VaadinSessionStateStore;
import eu.jsentinel.jcustos.oidc.api.FederatedSubject;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.test.oidc.StubIdentityProvider;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockService;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.router.RouterLayout;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * B4 (TOTP/bridge concept B.1, item 4) end to end: a federated session that does not meet
 * {@code @OidcAuthenticated(minimumLevel = MULTI_FACTOR)} is sent to the identity provider with
 * {@code acr_values}, and the callback returns it to the route - or ends the session when the
 * provider answers for another subject.
 *
 * <p>The router, the {@code AuthorizationListener}, the {@link FederatedStepUpGuard}, the
 * authorisation-code flow with the session-bound state store, the code exchange, the JWKS fetch
 * and the validation of the signed ID tokens all run for real, over loopback HTTP against the
 * {@link StubIdentityProvider}. No mocking framework.
 */
@DisplayName("B4 — FederatedStepUpGuard: step-up at the identity provider for @OidcAuthenticated")
class FederatedStepUpGuardTest {

  private static final String CLIENT_ID = "rp";
  private static final String SIGNIN = "b4g/signin";
  private static final String STEP_UP = "b4g/step-up";
  private static final String ACR_MFA = "urn:jcustos:acr:mfa";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private StubIdentityProvider idp;
  private static HttpAuthorizationCodeFlow flow;
  private static DefaultIdTokenValidator idTokenValidator;
  private static String issuer;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeEach
  void wire() {
    System.setProperty(EndpointSecurity.DEV_MODE_PROPERTY, "true");
    idp = StubIdentityProvider.start(CLIENT_ID, Instant::now);
    issuer = idp.issuer();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setAuthenticationService(
        FakeAuthenticationService.<String, String>forType(String.class));
    JCustosServiceResolver.setAuthorizationService(new FakeAuthorizationService<String>()
        .put("alice", Set.of(), Set.of())
        .put("mallory", Set.of(), Set.of()));
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    JCustosServiceResolver.setSessionPolicy(
        new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults(), Clock.systemUTC(), audit));
    JCustosServiceResolver.setLoginRouteName(SIGNIN);
    JCustosServiceResolver.setStepUpRouteName(STEP_UP);
    SubjectStores.setSubjectStore(new VaadinSessionSubjectStore());
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(issuer)
        .acr("pwd", AssuranceLevel.SINGLE_FACTOR)
        .acr(ACR_MFA, AssuranceLevel.MULTI_FACTOR)
        .build().getOrThrow());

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
    idTokenValidator = new DefaultIdTokenValidator(new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new HttpJwksClient(idp.jwksUri(), http, Instant::now),
        new ClaimExpectations(Optional.of(issuer), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        Instant::now), Instant::now);

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(CallbackView.class, LandingView.class, ErrorLandingView.class,
        HomeView.class, TransferView.class, IssuerBoundView.class, SigninView.class,
        StepUpView.class, GuardedErrorCallbackView.class, MfaAreaView.class));
    MockVaadin.setup(MockedUI::new, new PlainSessionServlet(routes));
    session = VaadinSession.getCurrent();
  }

  @AfterEach
  void cleanUp() {
    try {
      MockVaadin.tearDown();
    } finally {
      idp.close();
      System.clearProperty(EndpointSecurity.DEV_MODE_PROPERTY);
      JCustosServiceResolver.resetAll();
      SubjectStores.reset();
      flow = null;
      idTokenValidator = null;
    }
  }

  // ── acceptance: back to the route ─────────────────────────────────────

  @Test
  @DisplayName("a password login going to an MFA route is sent to the IdP and returns to the route")
  void stepUpAtTheIdp_returnsToTheRoute() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow).forIssuer(issuer));
    audit.clear();

    UI.getCurrent().navigate("b4g/transfer?from=home");

    assertInstanceOf(HomeView.class, activeView(), "the user stays where they are meanwhile");
    StepUpChallenged challenged = audit.single(StepUpChallenged.class);
    assertEquals("MFA", challenged.method());
    assertEquals("TransferView", challenged.route());
    URI redirect = redirectTarget();
    Map<String, String> request = query(redirect);
    assertTrue(redirect.toString().startsWith(idp.authorizationEndpoint().toString()),
        "the browser is sent to the identity provider");
    assertEquals(ACR_MFA + " phr phrh", request.get("acr_values"));

    answer("alice", ACR_MFA, request);

    assertInstanceOf(TransferView.class, activeView(), "back on the route, granted by the listener");
    assertEquals(List.of("home"), UI.getCurrent().getInternals().getActiveViewLocation()
        .getQueryParameters().getParameters().get("from"));
    assertEquals(Optional.of(ACR_MFA), VaadinFederatedLogin.current().orElseThrow().acr());
    assertEquals(Optional.of(new FederatedSubject(issuer, "alice")),
        VaadinFederatedLogin.currentSubject());
    assertTrue(audit.all(FederatedStepUpSubjectMismatch.class).isEmpty());
  }

  // ── RF16: the challenge has its counterpart in the audit trail ──────────

  @Test
  @DisplayName("RF16: a step-up round trip audits StepUpChallenged, then StepUpSatisfied (FEDERATED, rotated session)")
  void stepUpRoundTrip_auditsSatisfiedAfterChallenged() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow).forIssuer(issuer));
    audit.clear();
    UI.getCurrent().navigate("b4g/transfer");
    Map<String, String> request = query(redirectTarget());
    String beforeRotation = session.getSession().getId();

    answer("alice", ACR_MFA, request);

    assertInstanceOf(TransferView.class, activeView());
    String afterRotation = session.getSession().getId();
    assertNotEquals(beforeRotation, afterRotation, "precondition: the step-up rotated the session");
    StepUpChallenged challenged = audit.single(StepUpChallenged.class);
    StepUpSatisfied satisfied = audit.single(StepUpSatisfied.class);
    List<AuditEvent> events = audit.events();
    assertTrue(events.indexOf(challenged) < events.indexOf(satisfied),
        "StepUpSatisfied follows StepUpChallenged: " + events);
    assertEquals("alice", satisfied.subjectId());
    assertEquals(ProofMethod.FEDERATED, satisfied.proof());
    assertEquals(challenged.route(), satisfied.route(), "both records name the same route");
    assertEquals(challenged.method(), satisfied.method(), "both records name the same method");
    assertEquals(SessionRef.of(afterRotation), satisfied.sessionRef(),
        "the reference of the session after the rotation");
  }

  @Test
  @DisplayName("RF16: a first-navigation step-up pairs the listener's StepUpChallenged with StepUpSatisfied")
  void firstNavigationRoundTrip_auditsSatisfied() {
    oidcLogin("alice", "pwd");
    UI fresh = freshUi();
    FederatedStepUpGuard.install(fresh, new FederatedStepUp(flow));
    fresh.navigate("b4g/transfer");
    Map<String, String> request = query(redirectTarget());

    answer("alice", ACR_MFA, request);

    StepUpChallenged challenged = audit.single(StepUpChallenged.class);
    StepUpSatisfied satisfied = audit.single(StepUpSatisfied.class);
    assertEquals("TransferView", satisfied.route());
    assertEquals(challenged.route(), satisfied.route());
    assertEquals(challenged.method(), satisfied.method());
    assertEquals(ProofMethod.FEDERATED, satisfied.proof());
    assertEquals(SessionRef.of(session.getSession().getId()), satisfied.sessionRef());
  }

  @Test
  @DisplayName("RF16: a step-up the IdP answers for another subject is never audited as satisfied")
  void otherSubject_noSatisfied() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow));
    UI.getCurrent().navigate("b4g/transfer");
    Map<String, String> request = query(redirectTarget());

    answer("mallory", ACR_MFA, request);

    assertTrue(audit.all(StepUpSatisfied.class).isEmpty());
  }

  // ── RF16: a failed step-up does not send the browser round in a loop ──────

  @Test
  @DisplayName("RF16: access_denied with a guarded error target leads to the step-up route, not back to the IdP")
  void failedStepUp_guardedErrorTarget_noSecondRequest() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow));
    UI.getCurrent().navigate("b4g/transfer");
    Map<String, String> request = query(redirectTarget());

    // the browser returns from the identity provider in a page load of its own: a fresh UI
    UI fresh = freshUi();
    FederatedStepUpGuard.install(fresh, new FederatedStepUp(flow));
    fresh.navigate("b4g/callback-guarded?error=access_denied&state=" + request.get("state"));

    assertInstanceOf(StepUpView.class, activeView(),
        "the guarded error target is refused by the listener as before");
    assertTrue(redirects().isEmpty(), "no second authorisation request is started");
    assertTrue(audit.all(StepUpSatisfied.class).isEmpty(), "a cancelled step-up is not satisfied");

    // the next navigation within RETRY_INTERVAL is not sent to the identity provider either
    fresh.navigate("b4g/transfer");

    assertInstanceOf(StepUpView.class, activeView());
    assertTrue(redirects().isEmpty(), "no step-up at the identity provider within RETRY_INTERVAL");
  }

  // ── acceptance: a change of subject ends the session ──────────────────

  @Test
  @DisplayName("the IdP answers for another subject: audit, session ended, never the route")
  void otherSubject_endsTheSession() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow));
    UI.getCurrent().navigate("b4g/transfer");
    Map<String, String> request = query(redirectTarget());
    audit.clear();

    answer("mallory", ACR_MFA, request);

    assertInstanceOf(ErrorLandingView.class, activeView());
    FederatedStepUpSubjectMismatch mismatch = audit.single(FederatedStepUpSubjectMismatch.class);
    assertEquals("alice", mismatch.expectedSubject());
    assertEquals("mallory", mismatch.presentedSubject());
    assertEquals(AbstractOAuth2CallbackView.REASON_STEP_UP_SUBJECT_MISMATCH,
        audit.single(SessionInvalidated.class).reason());
    assertNotEquals(VaadinSessionState.OPEN, session.getState());
  }

  @Test
  @DisplayName("a first navigation (no view yet): the browser is sent to the IdP, the listener reroutes as before")
  void firstNavigation_redirectsAndListenerReroutes() {
    oidcLogin("alice", "pwd");
    UI fresh = new MockedUI();
    fresh.getInternals().setSession(session);
    UI.setCurrent(fresh);
    // as for every new UI: the service's UI-init listeners attach the AuthorizationListener
    session.getService().fireUIInitListeners(fresh);
    FederatedStepUpGuard.install(fresh, new FederatedStepUp(flow));
    assertTrue(fresh.getInternals().getActiveRouterTargetsChain().isEmpty(), "precondition");

    fresh.navigate("b4g/transfer");

    assertInstanceOf(StepUpView.class, activeView(), "the listener refuses as before");
    assertEquals(1, audit.all(StepUpChallenged.class).size(), "one step-up, one audit");
    Map<String, String> request = query(redirectTarget());
    assertEquals(ACR_MFA + " phr phrh", request.get("acr_values"));

    answer("alice", ACR_MFA, request);

    assertInstanceOf(TransferView.class, activeView(), "the callback returns to the route");
  }

  // ── what the guard leaves to the AuthorizationListener ────────────────

  @Test
  @DisplayName("without the guard the step-up route is shown as before")
  void withoutGuard_stepUpRoute() {
    oidcLogin("alice", "pwd");

    UI.getCurrent().navigate("b4g/transfer");

    assertInstanceOf(StepUpView.class, activeView());
  }

  @Test
  @DisplayName("a refusal for another reason (issuer not accepted) is left to the listener; no redirect")
  void otherRefusal_isLeftAlone() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow));
    UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations();

    UI.getCurrent().navigate("b4g/issuer-bound");

    assertInstanceOf(SigninView.class, activeView());
    assertTrue(redirects().isEmpty(), "no step-up at the identity provider");
  }

  @Test
  @DisplayName("a met requirement enters the route without a detour")
  void metRequirement_entersDirectly() {
    oidcLogin("alice", ACR_MFA);
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow));
    UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations();

    UI.getCurrent().navigate("b4g/transfer");

    assertInstanceOf(TransferView.class, activeView());
    assertTrue(redirects().isEmpty());
  }

  @Test
  @DisplayName("a step-up for another identity provider is not offered: the step-up route as before")
  void otherIdentityProvider_notOffered() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(),
        new FederatedStepUp(flow).forIssuer("https://other.example"));
    UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations();

    UI.getCurrent().navigate("b4g/transfer");

    assertInstanceOf(StepUpView.class, activeView());
    assertTrue(redirects().isEmpty());
  }

  @Test
  @DisplayName("acrForLevel without a value for the level: only prompt=login is requested")
  void providerWithoutAcr_promptLogin() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow), level -> Optional.empty());

    UI.getCurrent().navigate("b4g/transfer");

    Map<String, String> request = query(redirectTarget());
    assertFalse(request.containsKey("acr_values"));
    assertEquals("login", request.get("prompt"));
  }

  @Test
  @DisplayName("remove() withdraws the guard")
  void remove_withdraws() {
    oidcLogin("alice", "pwd");
    UI.getCurrent().navigate("b4g/home");
    FederatedStepUpGuard.install(UI.getCurrent(), new FederatedStepUp(flow)).remove();

    UI.getCurrent().navigate("b4g/transfer");

    assertInstanceOf(StepUpView.class, activeView());
    assertTrue(FederatedStepUpGuard.of(UI.getCurrent()).isEmpty());
  }

  // ── helpers ────────────────────────────────────────────────────

  /** A new UI of the session, as a page load creates it: UI-init listeners attached, no view. */
  private UI freshUi() {
    UI fresh = new MockedUI();
    fresh.getInternals().setSession(session);
    UI.setCurrent(fresh);
    session.getService().fireUIInitListeners(fresh);
    assertTrue(fresh.getInternals().getActiveRouterTargetsChain().isEmpty(), "precondition");
    return fresh;
  }

  /** A full authorization-code flow against the loopback identity provider. */
  private void oidcLogin(String subject, String acr) {
    idp.withIdTokenClaims(Map.of("sub", subject, "acr", acr,
        "auth_time", Instant.now().getEpochSecond()));
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    UI.getCurrent().navigate("b4g/callback?code=auth-code&state=" + state);
    assertInstanceOf(LandingView.class, activeView(), "the OIDC login must succeed");
    audit.clear();
  }

  /** The identity provider answers the step-up request for {@code subject}. */
  private void answer(String subject, String acr, Map<String, String> request) {
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    claims.put("acr", acr);
    claims.put("nonce", request.get("nonce"));
    claims.put("auth_time", Instant.now().getEpochSecond());
    idp.withIdTokenClaims(claims);
    UI.getCurrent().navigate("b4g/callback?code=auth-code&state=" + request.get("state"));
  }

  private static List<URI> redirects() {
    return UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations().stream()
        .map(PendingJavaScriptInvocation::getInvocation)
        .flatMap(invocation -> invocation.getParameters().stream())
        .filter(String.class::isInstance)
        .map(String.class::cast)
        .filter(value -> value.startsWith("http"))
        .map(URI::create)
        .toList();
  }

  /** The one redirect to the identity provider; drains the pending invocations. */
  private static URI redirectTarget() {
    List<URI> sent = redirects();
    assertEquals(1, sent.size(), "exactly one redirect to the identity provider: " + sent);
    return sent.getFirst();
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

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain.getFirst();
  }

  /** The application's callback route, following the documented recipe. */
  @Route("b4g/callback")
  public static class CallbackView extends AbstractOAuth2CallbackView {
    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      Result<ValidatedIdToken, String> validated =
          validateIdToken(result, idTokenValidator, issuer, CLIENT_ID);
      validated.toOptional().ifPresent(token -> SubjectStores.subjectStore()
          .setCurrentSubject(token.subject().orElseThrow(), String.class));
    }

    @Override protected String successTarget() {
      return "b4g/landing";
    }

    @Override protected String errorTarget() {
      return "b4g/error";
    }
  }

  /** A callback route whose error target lies in an area that requires a multi-factor login. */
  @Route("b4g/callback-guarded")
  public static class GuardedErrorCallbackView extends CallbackView {
    @Override protected String errorTarget() {
      return "b4g/mfa/home";
    }
  }

  /** The whole area requires a multi-factor login: the restriction sits on the layout. */
  @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR)
  public static class MfaLayout extends Div implements RouterLayout {
  }

  @Route(value = "b4g/mfa/home", layout = MfaLayout.class)
  public static class MfaAreaView extends Div {
  }

  @Route("b4g/home")
  @OidcAuthenticated
  public static class HomeView extends Div {
  }

  @Route("b4g/transfer")
  @OidcAuthenticated(minimumLevel = AssuranceLevel.MULTI_FACTOR)
  public static class TransferView extends Div {
  }

  @Route("b4g/issuer-bound")
  @OidcAuthenticated(issuers = "https://idp.other.example", minimumLevel = AssuranceLevel.MULTI_FACTOR)
  public static class IssuerBoundView extends Div {
  }

  @Route(SIGNIN)
  public static class SigninView extends Div {
  }

  @Route(STEP_UP)
  public static class StepUpView extends Div {
  }

  @Route("b4g/landing")
  public static class LandingView extends Div {
  }

  @Route("b4g/error")
  public static class ErrorLandingView extends Div {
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
}
