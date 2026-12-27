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
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcer;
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
import eu.jsentinel.jcustos.oauth2.vaadin.VaadinSessionStateStore;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
import eu.jsentinel.jcustos.oidc.api.IdTokenExpectations;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.ValidatedIdToken;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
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
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.ServiceException;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinServletContext;
import com.vaadin.flow.server.VaadinServletService;
import com.vaadin.flow.server.VaadinSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB82 (CWE-863): {@code @OidcAuthenticated} admits only a session established by an OIDC
 * login, and its {@code acrValues} are met by the {@code acr} the identity provider asserted.
 *
 * <p>Everything is real: the Vaadin router with the {@code AuthorizationListener} that
 * {@code jCustos-vaadin} registers, the session-backed subject store, the
 * {@link HttpAuthorizationCodeFlow} whose code exchange goes over loopback HTTP to the
 * {@link StubIdentityProvider} (freshly generated RSA key), and the {@link DefaultIdTokenValidator}
 * that fetches that key from the provider's JWKS endpoint. The form login is represented by what
 * {@code LoginView} does after a successful credential check: bind the subject and run
 * {@link LoginSessionRotation#afterLogin()}. Method security is exercised through
 * {@link JCustosEnforcer#enforce(java.lang.reflect.Method, Class)}, the entry point of
 * {@code SecuredProxy} and the generated {@code @Secured} wrappers. No mocking framework.
 */
@DisplayName("SB82 — @OidcAuthenticated requires an OIDC login, and acrValues can be met")
class OidcAuthenticatedNavigationTest {

  private static final String CLIENT_ID = "rp";
  private static final String SIGNIN = "sb82/signin";
  private static final String STEP_UP = "sb82/step-up";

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

    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication(CLIENT_ID),
        Optional.of(URI.create(idp.issuer() + "/authorize")),
        idp.tokenEndpoint(),
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10));
    flow = new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(idp.tokenEndpoint(),
            new ClientAuthentication.NoneAuthentication(CLIENT_ID),
            HttpClient.newHttpClient(), Instant::now),
        BrowserCookieJar.around(new VaadinSessionStateStore()));
    NimbusJwtValidator jwt = new NimbusJwtValidator(
        AlgorithmProfile.STRICT_MODERN.toAllowList(), new HttpJwksClient(idp.jwksUri()),
        new ClaimExpectations(Optional.of(issuer), Set.of(CLIENT_ID),
            true, false, false, false, ClockSkewPolicy.DEFAULT, Optional.empty()),
        Instant::now);
    idTokenValidator = new DefaultIdTokenValidator(jwt, Instant::now);
    CallbackView.recorded = null;
    CallbackView.bindingRequired = true;

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(CallbackView.class, LandingView.class, ErrorLandingView.class,
        OidcOnlyView.class, MfaView.class, IssuerBoundView.class, SigninView.class,
        StepUpView.class));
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

  // ── the authentication half ──────────────────────────────────────

  @Test
  @DisplayName("a form login carries no OIDC facts: @OidcAuthenticated sends it to the login route")
  void formLogin_isRefused() {
    formLogin("alice");

    UI.getCurrent().navigate("sb82/oidc");

    assertInstanceOf(SigninView.class, activeView(), "a local login must not satisfy @OidcAuthenticated");
    assertEquals("OidcOnlyView", audit.single(AccessDenied.class).route());
    assertTrue(audit.all(AccessGranted.class).isEmpty());
  }

  @Test
  @DisplayName("an OIDC login through the callback view satisfies @OidcAuthenticated")
  void oidcLogin_isAdmitted() {
    oidcLogin(Map.of("sub", "alice"));

    UI.getCurrent().navigate("sb82/oidc");

    assertInstanceOf(OidcOnlyView.class, activeView());
    assertTrue(audit.all(AccessDenied.class).isEmpty(), audit.events().toString());
    FederatedLoginFacts facts = VaadinFederatedLogin.current().orElseThrow();
    assertEquals(issuer, facts.issuer());
  }

  @Test
  @DisplayName("issuers: an OIDC login at another issuer than the annotation names is refused")
  void otherIssuer_isRefused() {
    oidcLogin(Map.of("sub", "alice"));

    UI.getCurrent().navigate("sb82/issuer-bound");

    assertInstanceOf(SigninView.class, activeView());
    assertEquals("IssuerBoundView", audit.single(AccessDenied.class).route());
  }

  // ── the acr half ─────────────────────────────────────────────────

  @Test
  @DisplayName("acrValues = mfa: an ID token with acr=mfa is admitted")
  void acrMfa_isAdmitted() {
    oidcLogin(Map.of("sub", "alice", "acr", "mfa", "amr", List.of("pwd", "otp")));

    UI.getCurrent().navigate("sb82/mfa");

    assertInstanceOf(MfaView.class, activeView(), audit.events().toString());
    FederatedLoginFacts facts = VaadinFederatedLogin.current().orElseThrow();
    assertEquals(Optional.of("mfa"), facts.acr());
    assertEquals(List.of("pwd", "otp"), facts.amr());
  }

  @Test
  @DisplayName("acrValues = mfa: an ID token with acr=pwd requires a step-up with method MFA")
  void acrPwd_requiresStepUp() {
    oidcLogin(Map.of("sub", "alice", "acr", "pwd"));

    UI.getCurrent().navigate("sb82/mfa");

    assertInstanceOf(StepUpView.class, activeView());
    assertEquals("MFA", audit.single(StepUpChallenged.class).method());
  }

  // ── the life cycle of the facts ──────────────────────────────────

  @Test
  @DisplayName("a later form login in the same session drops the facts of the OIDC login")
  void laterFormLogin_dropsTheFacts() {
    oidcLogin(Map.of("sub", "alice", "acr", "mfa"));
    assertTrue(VaadinFederatedLogin.current().isPresent());

    formLogin("alice");

    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE));
    UI.getCurrent().navigate("sb82/oidc");
    assertInstanceOf(SigninView.class, activeView());
  }

  @Test
  @DisplayName("the facts belong to the subject of the OIDC login, not to whoever is bound later")
  void factsAreBoundToTheirSubject() {
    oidcLogin(Map.of("sub", "alice", "acr", "mfa"));

    // another subject bound without a login sequence - the facts must not carry over
    SubjectStores.subjectStore().setCurrentSubject("mallory", String.class);

    assertTrue(VaadinFederatedLogin.current().isEmpty());
    UI.getCurrent().navigate("sb82/mfa");
    assertInstanceOf(SigninView.class, activeView());
  }

  @Test
  @DisplayName("ending the session's identity (revocation, expiry, drift) removes the facts")
  void sessionTeardown_removesTheFacts() {
    oidcLogin(Map.of("sub", "alice", "acr", "mfa"));
    assertTrue(VaadinFederatedLogin.current().isPresent());

    assertTrue(VaadinSessionRevocation.endCurrentSession("test-teardown"));

    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE));
  }

  @Test
  @DisplayName("a failed session rotation records no facts on the old session")
  void failedRotation_recordsNoFacts() {
    idp.withIdTokenClaims(Map.of("sub", "alice", "acr", "mfa"));
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    // no request is bound: there is nothing whose session id could be changed - and no cookie
    // either, so the SL220 browser binding is switched off for this test of the rotation
    CallbackView.bindingRequired = false;
    VaadinRequest request = VaadinRequest.getCurrent();
    CurrentInstance.set(VaadinRequest.class, null);
    try {
      UI.getCurrent().navigate("sb82/callback?code=auth-code&state=" + state);
    } finally {
      CurrentInstance.set(VaadinRequest.class, request);
    }

    assertTrue(CallbackView.recorded.isSuccess(), "the callback handed the facts over");
    assertInstanceOf(ErrorLandingView.class, activeView());
    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE),
        "no facts may be left on the session whose id could not be rotated");
  }

  // ── method security (SecuredProxy, @Secured wrappers) ──────────────

  @Test
  @DisplayName("method security: an OIDC login satisfies @OidcAuthenticated on a method and a class")
  void methodSecurity_oidcLogin_isAdmitted() throws NoSuchMethodException {
    oidcLogin(Map.of("sub", "alice", "acr", "mfa"));

    assertDoesNotThrow(() -> JCustosEnforcer.enforce(
        OidcService.class.getMethod("read"), OidcService.class));
    assertDoesNotThrow(() -> JCustosEnforcer.enforce(
        OidcService.class.getMethod("readWithMfa"), OidcService.class));
    assertDoesNotThrow(() -> JCustosEnforcer.enforce(
        OidcOnlyService.class.getMethod("any"), OidcOnlyService.class));
    assertTrue(audit.all(AccessDenied.class).isEmpty(), audit.events().toString());
  }

  @Test
  @DisplayName("method security: a form login is refused by @OidcAuthenticated on a method")
  void methodSecurity_formLogin_isRefused() throws NoSuchMethodException {
    formLogin("alice");
    audit.clear();

    AccessDeniedException denied = assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.enforce(OidcService.class.getMethod("read"), OidcService.class));
    assertTrue(denied.getMessage().contains("OIDC authentication required"), denied.getMessage());
    assertEquals(OidcService.class.getName() + "#read", audit.single(AccessDenied.class).route());
  }

  @Test
  @DisplayName("method security: acrValues = mfa with acr=pwd requires a step-up")
  void methodSecurity_acrPwd_requiresStepUp() throws NoSuchMethodException {
    oidcLogin(Map.of("sub", "alice", "acr", "pwd"));

    assertDoesNotThrow(() -> JCustosEnforcer.enforce(
        OidcService.class.getMethod("read"), OidcService.class));
    AccessDeniedException denied = assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.enforce(OidcService.class.getMethod("readWithMfa"), OidcService.class));
    assertTrue(denied.getMessage().startsWith("Step-up required: method=MFA"), denied.getMessage());
  }

  @Test
  @DisplayName("method security: the facts of the OIDC login do not carry over to another subject")
  void methodSecurity_otherSubject_isRefused() throws NoSuchMethodException {
    oidcLogin(Map.of("sub", "alice"));
    SubjectStores.subjectStore().setCurrentSubject("mallory", String.class);

    assertThrows(AccessDeniedException.class,
        () -> JCustosEnforcer.enforce(OidcService.class.getMethod("read"), OidcService.class));
  }

  // ── serialisation of the session attribute ───────────────────────

  @Test
  @DisplayName("the recorded facts survive the serialisation of the session attribute")
  void recordedFacts_areSerializable() throws IOException, ClassNotFoundException {
    oidcLogin(Map.of("sub", "alice", "acr", "mfa", "amr", List.of("pwd", "otp")));
    FederatedLoginFacts recorded = VaadinFederatedLogin.current().orElseThrow();

    Object attribute = session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE);
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(attribute);
    }
    Object restored;
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      restored = in.readObject();
    }
    session.setAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE, null);
    assertTrue(VaadinFederatedLogin.current().isEmpty());
    session.setAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE, restored);

    assertEquals(Optional.of(recorded), VaadinFederatedLogin.current());
  }

  // ── helpers ────────────────────────────────────────────────────

  /** What {@code LoginView} does once the credentials were accepted. */
  private static void formLogin(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
    assertTrue(LoginSessionRotation.afterLogin().rotated());
  }

  /** A full authorization-code flow against the loopback identity provider. */
  private void oidcLogin(Map<String, Object> idTokenClaims) {
    idp.withIdTokenClaims(idTokenClaims);
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    UI.getCurrent().navigate("sb82/callback?code=auth-code&state=" + state);
    assertInstanceOf(LandingView.class, activeView(), "the OIDC login must succeed");
    assertTrue(CallbackView.recorded.isSuccess());
    audit.clear();
  }

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain.getFirst();
  }

  /** The application's callback route, following the documented recipe. */
  @Route("sb82/callback")
  public static class CallbackView extends AbstractOAuth2CallbackView {
    static Result<FederatedLoginFacts, String> recorded;
    /** SL220: the browser binding, switched off only where the test removes the request itself. */
    static boolean bindingRequired = true;

    @Override protected boolean userAgentBindingRequired() {
      return bindingRequired;
    }

    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      Result<ValidatedIdToken, IdTokenValidationError> idToken = idTokenValidator.validate(
          result.tokens().idToken().orElseThrow(),
          IdTokenExpectations.of(issuer, CLIENT_ID, result.nonce()));
      ValidatedIdToken validated = idToken.toOptional()
          .orElseThrow(() -> new AssertionError("the ID token must validate: " + idToken));
      SubjectStores.subjectStore().setCurrentSubject(validated.subject().orElseThrow(), String.class);
      recorded = recordFederatedLogin(validated);
    }

    @Override protected String successTarget() {
      return "sb82/landing";
    }

    @Override protected String errorTarget() {
      return "sb82/error";
    }
  }

  /** A service guarded on its methods, as SecuredProxy or a @Secured wrapper enforces it. */
  public static class OidcService {
    @OidcAuthenticated
    public String read() {
      return "read";
    }

    @OidcAuthenticated(acrValues = "mfa")
    public String readWithMfa() {
      return "mfa";
    }
  }

  /** A service guarded on its class. */
  @OidcAuthenticated
  public static class OidcOnlyService {
    public String any() {
      return "any";
    }
  }

  @Route("sb82/oidc")
  @OidcAuthenticated
  public static class OidcOnlyView extends Div {
  }

  @Route("sb82/mfa")
  @OidcAuthenticated(acrValues = "mfa")
  public static class MfaView extends Div {
  }

  @Route("sb82/issuer-bound")
  @OidcAuthenticated(issuers = "https://idp.other.example")
  public static class IssuerBoundView extends Div {
  }

  @Route(SIGNIN)
  public static class SigninView extends Div {
  }

  @Route(STEP_UP)
  public static class StepUpView extends Div {
  }

  @Route("sb82/landing")
  public static class LandingView extends Div {
  }

  @Route("sb82/error")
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
