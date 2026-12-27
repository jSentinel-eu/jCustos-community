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

import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.UpstreamAuthentication;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinFederatedLogin;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.jwt.api.JoseHeader;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import eu.jsentinel.jcustos.logout.SubjectId;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMapper;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceMappers;
import eu.jsentinel.jcustos.oidc.api.UpstreamAssuranceTable;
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
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * B3 (TOTP/bridge concept B.1, item 2; decision BR-2 a): after the facts of a federated login, the
 * OAuth2 callback records a {@code FEDERATED} proof in the session's assurance, rated by the
 * registered {@link UpstreamAssuranceMapper}. The view is entered through the Vaadin router; the
 * flow is the real {@link HttpAuthorizationCodeFlow} against the loopback
 * {@link StubIdentityProvider}; the assurance store is the real
 * {@link InMemoryAuthenticationAssuranceStore}. No mocking framework.
 */
@DisplayName("B3 — the OAuth2 callback records the FEDERATED proof in the session's assurance")
class OAuth2CallbackFederatedProofTest {

  private static final String ISSUER = "https://idp.example";
  private static final Instant AUTH_TIME = Instant.parse("2026-12-14T08:00:00Z");
  private static final Instant CALLBACK_TIME = Instant.parse("2026-12-14T08:00:07Z");
  private static final String NOT_RECORDED =
      "The federated proof of the login was not recorded in the session's assurance";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore store =
      new InMemoryAuthenticationAssuranceStore();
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
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setAuthenticationService(
        FakeAuthenticationService.<String, String>forType(String.class));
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
        new HttpTokenEndpointClient(idp.tokenEndpoint(),
            new ClientAuthentication.NoneAuthentication("rp"), HttpClient.newHttpClient(),
            Instant::now),
        BrowserCookieJar.around(new VaadinSessionStateStore()));
    CallbackView.token = null;

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(CallbackView.class, DefaultClockCallbackView.class,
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
      VaadinAuthenticationAssurance.reset();
      JCustosServiceResolver.resetAll();
      SubjectStores.reset();
      flow = null;
    }
  }

  @Test
  @DisplayName("the proof carries auth_time and the level the registered mapper assigns")
  void proofWithTheMappersLevel() {
    VaadinAuthenticationAssurance.useStore(store);
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .acr("loa2", AssuranceLevel.MULTI_FACTOR).build().getOrThrow());
    CallbackView.token = idToken("loa2", List.of("pwd", "otp"), Optional.of(AUTH_TIME));

    String log = navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView());
    AuthenticationProof proof = federatedProof();
    assertEquals(AUTH_TIME, proof.at());
    UpstreamAuthentication upstream = proof.upstream().orElseThrow();
    assertEquals(ISSUER, upstream.issuer());
    assertEquals(Optional.of("loa2"), upstream.acr());
    assertEquals(List.of("pwd", "otp"), List.copyOf(upstream.amr()));
    assertEquals(AssuranceLevel.MULTI_FACTOR, upstream.level());
    assertFalse(log.contains(NOT_RECORDED), log);
  }

  @Test
  @DisplayName("BR-2: without a mapper, or with unknown values, the proof is SINGLE_FACTOR and the login proceeds")
  void unknownValuesGiveSingleFactor() {
    VaadinAuthenticationAssurance.useStore(store);
    CallbackView.token = idToken("platinum", List.of("retina-x"), Optional.of(AUTH_TIME));

    navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView(), "an unknown value never refuses the login");
    assertEquals(AssuranceLevel.SINGLE_FACTOR, federatedProof().upstream().orElseThrow().level());
  }

  @Test
  @DisplayName("without auth_time the proof is dated UNKNOWN_AUTH_TIME, never fresh; the callback clock dates only the record")
  void noAuthTimeIsNeverFresh() {
    VaadinAuthenticationAssurance.useStore(store);
    UpstreamAssuranceMappers.use(UpstreamAssuranceTable.forIssuer(ISSUER)
        .amr("hwk", AssuranceLevel.PHISHING_RESISTANT).build().getOrThrow());
    CallbackView.token = idToken(null, List.of("hwk"), Optional.empty());

    navigateCapturingLog();

    AuthenticationProof proof = federatedProof();
    assertEquals(UpstreamAssuranceMappers.UNKNOWN_AUTH_TIME, proof.at(),
        "a provider that does not say when the user authenticated gives a proof of unknown age");
    assertEquals(AssuranceLevel.PHISHING_RESISTANT, proof.upstream().orElseThrow().level());
    assertEquals(CALLBACK_TIME,
        VaadinAuthenticationAssurance.current().orElseThrow().updatedAt());
    StepUpRequirement requirement = StepUpRequirement.securityKey(
        StepUpRequirement.DEFAULT_MAX_AGE).withMinimumLevel(AssuranceLevel.PHISHING_RESISTANT);
    assertFalse(requirement.isFresh(proof, CALLBACK_TIME),
        "not fresh even right after the callback");
  }

  @Test
  @DisplayName("the view and @OidcAuthenticated rate alike: the proof follows the process-wide mapper")
  void viewUsesTheProcessWideMapper() {
    VaadinAuthenticationAssurance.useStore(store);
    UpstreamAssuranceMappers.use(UpstreamAssuranceMapper.none());
    CallbackView.token = idToken("loa2", List.of("hwk"), Optional.of(AUTH_TIME));

    navigateCapturingLog();

    assertEquals(AssuranceLevel.SINGLE_FACTOR, federatedProof().upstream().orElseThrow().level(),
        "with the mapper that knows nothing, the view rates nothing either");
  }

  @Test
  @DisplayName("without an assurance store nothing is recorded and nothing is logged")
  void noStoreNoProof() {
    CallbackView.token = idToken("loa2", List.of("pwd"), Optional.of(AUTH_TIME));

    String log = navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView());
    assertTrue(VaadinFederatedLogin.current().isPresent(), "the facts are recorded as before");
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty());
    assertFalse(log.contains(NOT_RECORDED), log);
  }

  @Test
  @DisplayName("a refused proof is logged with its code and never undoes the login")
  void refusedProofIsLogged() {
    InMemoryAuthenticationAssuranceStore real = new InMemoryAuthenticationAssuranceStore();
    // a real store whose recordProof fails (JDK dynamic proxy, no mocking framework)
    AuthenticationAssuranceStore failing = (AuthenticationAssuranceStore) Proxy.newProxyInstance(
        AuthenticationAssuranceStore.class.getClassLoader(),
        new Class<?>[] {AuthenticationAssuranceStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("recordProof")) {
            throw new IllegalStateException("store down");
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
    VaadinAuthenticationAssurance.useStore(failing);
    CallbackView.token = idToken("loa2", List.of("pwd"), Optional.of(AUTH_TIME));

    String log = navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView(), "the login proceeds");
    assertTrue(VaadinFederatedLogin.current().isPresent());
    assertTrue(log.contains("Recording the federated proof of the login failed "
        + "(java.lang.IllegalStateException)"), log);
    assertFalse(log.contains("store down"), "no exception message in the log: " + log);
  }

  @Test
  @DisplayName("without an own assurance clock the record is dated by the UTC system clock")
  void defaultAssuranceClock_isTheSystemClock() {
    VaadinAuthenticationAssurance.useStore(store);
    CallbackView.token = idToken("loa2", List.of("pwd"), Optional.of(AUTH_TIME));
    Instant before = Instant.now();

    String log = navigateCapturingLog("b3-proof/default-clock-callback");

    assertInstanceOf(LandingView.class, activeView());
    assertEquals(AUTH_TIME, federatedProof().at(), "the proof keeps the provider's auth_time");
    Instant updatedAt = VaadinAuthenticationAssurance.current().orElseThrow().updatedAt();
    assertFalse(updatedAt.isBefore(before), "dated now, not " + updatedAt);
    assertFalse(updatedAt.isAfter(Instant.now()), "dated now, not " + updatedAt);
    assertFalse(log.contains(NOT_RECORDED), log);
  }

  @Test
  @DisplayName("a proof the store refuses is logged with the refusal's code and never undoes the login")
  void storeRefusalIsLoggedWithItsCode() {
    InMemoryAuthenticationAssuranceStore real = new InMemoryAuthenticationAssuranceStore();
    // a real store that refuses every proof (JDK dynamic proxy, no mocking framework)
    AuthenticationAssuranceStore refusing = (AuthenticationAssuranceStore) Proxy.newProxyInstance(
        AuthenticationAssuranceStore.class.getClassLoader(),
        new Class<?>[] {AuthenticationAssuranceStore.class},
        (proxy, method, args) -> {
          if (method.getName().equals("recordProof")) {
            return Result.failure(new AssuranceStoreRefusal.SubjectMismatch());
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
    VaadinAuthenticationAssurance.useStore(refusing);
    CallbackView.token = idToken("loa2", List.of("pwd"), Optional.of(AUTH_TIME));

    String log = navigateCapturingLog();

    assertInstanceOf(LandingView.class, activeView(), "the login proceeds");
    assertTrue(VaadinFederatedLogin.current().isPresent());
    assertTrue(log.contains(NOT_RECORDED + " (assurance/subject-mismatch)"), log);
  }

  // ── helpers ────────────────────────────────────────────────────

  private AuthenticationProof federatedProof() {
    AuthenticationAssurance assurance = VaadinAuthenticationAssurance.current().orElseThrow(
        () -> new AssertionError("the session holds no assurance"));
    return assurance.proof(ProofMethod.FEDERATED).orElseThrow(
        () -> new AssertionError("the assurance holds no FEDERATED proof"));
  }

  private String navigateCapturingLog() {
    return navigateCapturingLog("b3-proof/callback");
  }

  private String navigateCapturingLog(String route) {
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      UI.getCurrent().navigate(route + "?code=auth-code&state=" + state);
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static Object activeView() {
    return UI.getCurrent().getInternals().getActiveRouterTargetsChain().getFirst();
  }

  /** The record an {@code IdTokenValidator} returns for a token with these claims. */
  private static ValidatedIdToken idToken(String acr, List<String> amr, Optional<Instant> authTime) {
    Map<String, Object> claims = new HashMap<>();
    claims.put("sub", "alice");
    claims.put("iss", ISSUER);
    return new ValidatedIdToken(
        new ValidatedJwt("header.payload.signature",
            new JoseHeader("RS256", Optional.empty(), Optional.empty()), claims, Instant.now()),
        Optional.empty(), authTime, Optional.ofNullable(acr), amr,
        Optional.empty(), Optional.empty());
  }

  /** The application's callback route, following the documented recipe. */
  @Route("b3-proof/callback")
  public static class CallbackView extends AbstractOAuth2CallbackView {
    static ValidatedIdToken token;

    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      if (token != null) {
        recordFederatedLogin(token);
      }
    }

    @Override protected Clock assuranceClock() {
      return Clock.fixed(CALLBACK_TIME, ZoneOffset.UTC);
    }

    @Override protected String successTarget() {
      return "b3-proof/landing";
    }

    @Override protected String errorTarget() {
      return "b3-proof/error";
    }
  }

  /** The same callback route with the default assurance clock. */
  @Route("b3-proof/default-clock-callback")
  public static class DefaultClockCallbackView extends AbstractOAuth2CallbackView {
    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      recordFederatedLogin(CallbackView.token);
    }

    @Override protected String successTarget() {
      return "b3-proof/landing";
    }

    @Override protected String errorTarget() {
      return "b3-proof/error";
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

  @Route("b3-proof/landing")
  public static class LandingView extends Div {
  }

  @Route("b3-proof/error")
  public static class ErrorLandingView extends Div {
  }
}
