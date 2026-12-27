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
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.jwt.api.JoseHeader;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oidc.api.FederatedLoginFacts;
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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB82 (CWE-863): the OAuth2 callback stores the {@link FederatedLoginFacts} of the login with
 * the session once the session id has rotated - the facts {@code @OidcAuthenticated} relies on.
 * The view is entered through the Vaadin router with the query string the identity provider
 * redirects back with; the flow is the real {@link HttpAuthorizationCodeFlow} with the
 * session-bound {@link VaadinSessionStateStore}, and its code exchange goes over loopback HTTP to
 * the {@link StubIdentityProvider}. The validated ID token is built as the record an
 * {@code IdTokenValidator} returns (this module does not depend on the validator). No mocking
 * framework.
 */
@DisplayName("SB82 — the OAuth2 callback records the facts of the federated login")
class OAuth2CallbackFederatedLoginTest {

  private static final String ISSUER = "https://idp.example";
  private static final Instant AUTH_TIME = Instant.parse("2026-12-11T08:00:00Z");
  private static final String NOT_RECORDED = "The facts of the federated login were not recorded";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private StubIdentityProvider idp;
  private static HttpAuthorizationCodeFlow flow;
  /** Strong reference: Vaadin's CurrentInstance holds sessions weakly. */
  private VaadinSession session;

  @BeforeEach
  void wire() {
    System.setProperty("jcustos.dev", "true");
    idp = StubIdentityProvider.start("rp", Instant::now)
        .withIdTokenClaims(Map.of("sub", "alice"));
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.<String, String>forType(String.class));
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    SubjectStores.setSubjectStore(new VaadinSessionSubjectStore());

    OAuth2ClientConfig config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication("rp"),
        Optional.of(URI.create(idp.issuer() + "/authorize")),
        idp.tokenEndpoint(),
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10));
    flow = new HttpAuthorizationCodeFlow(config,
        new HttpTokenEndpointClient(idp.tokenEndpoint(), new ClientAuthentication.NoneAuthentication("rp"),
            HttpClient.newHttpClient(), Instant::now),
        BrowserCookieJar.around(new VaadinSessionStateStore()));
    CallbackView.tokens = List.of();
    CallbackView.bindSubject = true;
    CallbackView.recorded = List.of();

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(CallbackView.class, LandingView.class, ErrorLandingView.class));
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
    }
  }

  @Test
  @DisplayName("the facts handed over in onTokens are stored with the session that survives the rotation")
  void successfulCallback_recordsTheFacts() {
    CallbackView.tokens = List.of(idToken(ISSUER, "mfa", List.of("pwd", "otp")));
    FederatedLoginFacts expected =
        new FederatedLoginFacts(ISSUER, Optional.of("mfa"), List.of("pwd", "otp"), Optional.of(AUTH_TIME));
    String fixatedId = session.getSession().getId();

    String log = navigateCapturingLog();

    assertNotEquals(fixatedId, session.getSession().getId(), "the id rotated");
    assertInstanceOf(LandingView.class, activeView(), "the user proceeds to the success target");
    assertEquals(List.of(Optional.of(expected)),
        CallbackView.recorded.stream().map(Result::toOptional).toList(),
        "recordFederatedLogin hands the facts back to onTokens");
    assertEquals(Optional.of(expected), VaadinFederatedLogin.current(),
        "the facts are stored with the session, bound to the subject onTokens bound");
    assertNotNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE));
    assertFalse(log.contains(NOT_RECORDED), "a successful recording logs no warning: " + log);
  }

  @Test
  @DisplayName("a later recordFederatedLogin in the same callback replaces the facts of an earlier one")
  void laterRecording_replacesTheEarlierFacts() {
    CallbackView.tokens = List.of(
        idToken("https://first.example", null, List.of()),
        idToken(ISSUER, "mfa", List.of("hwk")));

    navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView());
    assertEquals(Optional.of(ISSUER), VaadinFederatedLogin.current().map(FederatedLoginFacts::issuer));
    assertEquals(Optional.of(List.of("hwk")), VaadinFederatedLogin.current().map(FederatedLoginFacts::amr));
  }

  @Test
  @DisplayName("a token without iss is refused by recordFederatedLogin, nothing is stored and the login proceeds")
  void tokenWithoutIssuer_recordsNothing() {
    CallbackView.tokens = List.of(idToken(null, "mfa", List.of("pwd")));

    String log = navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView(), "the login itself is not refused");
    assertEquals(1, CallbackView.recorded.size());
    assertTrue(CallbackView.recorded.getFirst().isFailure(), "a token without iss yields no facts");
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
    assertTrue(VaadinFederatedLogin.current().isEmpty(), "@OidcAuthenticated must keep refusing the session");
    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE));
    assertFalse(log.contains(NOT_RECORDED), "there was nothing to record, so nothing failed: " + log);
  }

  @Test
  @DisplayName("a callback that records no facts leaves the session without facts")
  void noRecording_leavesNoFacts() {
    navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView());
    assertTrue(CallbackView.recorded.isEmpty());
    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE));
  }

  @Test
  @DisplayName("when no subject is bound the facts are not stored and the reason is logged")
  void noSubjectBound_factsAreNotStoredAndTheFailureIsLogged() {
    CallbackView.tokens = List.of(idToken(ISSUER, "mfa", List.of("pwd")));
    CallbackView.bindSubject = false;

    String log = navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView(), "the rotation does not depend on the facts");
    assertTrue(CallbackView.recorded.getFirst().isSuccess(), "the token itself carried the facts");
    assertNull(session.getAttribute(VaadinFederatedLogin.SESSION_ATTRIBUTE),
        "without a subject there is nothing to bind the facts to");
    assertTrue(log.contains(NOT_RECORDED + " (no subject is bound to the session); "
            + "@OidcAuthenticated will refuse this session"),
        "the failure is logged with its reason: " + log);
  }

  // ── helpers ────────────────────────────────────────────────────

  /** Runs the callback with a fresh state and returns what was written to the log meanwhile. */
  private String navigateCapturingLog() {
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      UI.getCurrent().navigate("sb82-pit/callback?code=auth-code&state=" + state);
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static Object activeView() {
    return UI.getCurrent().getInternals().getActiveRouterTargetsChain().getFirst();
  }

  /** The record an {@code IdTokenValidator} returns for a token with these claims. */
  private static ValidatedIdToken idToken(String issuer, String acr, List<String> amr) {
    Map<String, Object> claims = new HashMap<>();
    claims.put("sub", "alice");
    if (issuer != null) {
      claims.put("iss", issuer);
    }
    return new ValidatedIdToken(
        new ValidatedJwt("header.payload.signature",
            new JoseHeader("RS256", Optional.empty(), Optional.empty()), claims, Instant.now()),
        Optional.empty(), Optional.of(AUTH_TIME), Optional.ofNullable(acr), amr,
        Optional.empty(), Optional.empty());
  }

  /** The application's callback route, following the documented recipe. */
  @Route("sb82-pit/callback")
  public static class CallbackView extends AbstractOAuth2CallbackView {
    static List<ValidatedIdToken> tokens;
    static boolean bindSubject;
    static List<Result<FederatedLoginFacts, String>> recorded;

    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      if (bindSubject) {
        SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      }
      recorded = tokens.stream().map(this::recordFederatedLogin).toList();
    }

    @Override protected String successTarget() {
      return "sb82-pit/landing";
    }

    @Override protected String errorTarget() {
      return "sb82-pit/error";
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

  @Route("sb82-pit/landing")
  public static class LandingView extends Div {
  }

  @Route("sb82-pit/error")
  public static class ErrorLandingView extends Div {
  }
}
