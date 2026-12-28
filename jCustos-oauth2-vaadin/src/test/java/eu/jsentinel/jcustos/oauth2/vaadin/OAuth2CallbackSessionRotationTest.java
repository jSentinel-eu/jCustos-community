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

import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.SessionCreated;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.authorization.vaadin.VaadinSessionSubjectStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.oauth2.HttpAuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.HttpTokenEndpointClient;
import eu.jsentinel.jcustos.oauth2.api.AuthorizationCodeFlow;
import eu.jsentinel.jcustos.oauth2.api.CallbackResult;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.oauth2.api.OAuth2ClientConfig;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.session.vaadin.JCustosVersionEnforcerListener;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.oauth2.FederatedLoginAudit;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import eu.jsentinel.jcustos.test.oidc.StubIdentityProvider;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockService;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.server.ServiceException;
import com.vaadin.flow.server.VaadinServletContext;
import com.vaadin.flow.server.VaadinServletService;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidationError;
import eu.jsentinel.jcustos.oidc.api.IdTokenValidator;

import jakarta.servlet.http.Cookie;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JS-SEC-146 (CWE-384): the federated login rotates the HTTP session id. The view is entered
 * through the Vaadin router with the query string the identity provider redirects back with;
 * the flow is the real {@link HttpAuthorizationCodeFlow} with the session-bound
 * {@link VaadinSessionStateStore}, and its code exchange goes over loopback HTTP to the
 * {@link StubIdentityProvider}. No mocking framework.
 *
 * <p>The Vaadin service is the real one on the browserless servlet stand-ins, but with plain
 * {@link VaadinSession}s: the browserless session re-creates itself and its UI the moment it
 * is closed, which a servlet container does not do in the middle of a navigation.
 */
@DisplayName("JS-SEC-146 — the OAuth2 callback rotates the session id like every other login")
class OAuth2CallbackSessionRotationTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private StubIdentityProvider idp;
  private static HttpAuthorizationCodeFlow flow;
  private OAuth2ClientConfig config;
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
    JCustosServiceResolver.setSessionPolicy(
        new TimeoutSessionPolicy<>(TimeoutSessionPolicy.Config.defaults(), Clock.systemUTC(), audit));
    SubjectStores.setSubjectStore(new VaadinSessionSubjectStore());

    config = new OAuth2ClientConfig(
        new ClientAuthentication.NoneAuthentication("rp"),
        Optional.of(URI.create(idp.issuer() + "/authorize")),
        idp.tokenEndpoint(),
        Optional.empty(), Optional.empty(), Optional.empty(),
        Optional.of(URI.create("https://app.example/oauth2/callback")),
        Set.of("openid"), true, true, Duration.ofMinutes(10));
    flow = flowFor(config);
    CallbackView.rotatedFrom = null;
    CallbackView.rotatedTo = null;
    CallbackView.tokensSeen = false;
    CallbackView.whileRotating = () -> { };
    CallbackView.bindSubject = true;
    CallbackView.bindingRequired = true;
    CallbackView.afterBinding = (view, result) -> { };
    // SL183: an audit of its own per test, so that no refusal of an earlier test is held back
    CallbackView.loginAudit = new FederatedLoginAudit(Duration.ofSeconds(1), 100,
        Clock.systemUTC(), () -> audit);

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(CallbackView.class, LandingView.class, ErrorLandingView.class));
    MockVaadin.setup(MockedUI::new, new PlainSessionServlet(routes));
    session = VaadinSession.getCurrent();
  }

  private HttpAuthorizationCodeFlow flowFor(OAuth2ClientConfig clientConfig) {
    return new HttpAuthorizationCodeFlow(clientConfig,
        new HttpTokenEndpointClient(idp.tokenEndpoint(), new ClientAuthentication.NoneAuthentication("rp"),
            HttpClient.newHttpClient(), Instant::now),
        BrowserCookieJar.around(new VaadinSessionStateStore()));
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
  @DisplayName("a successful callback rotates the id, keeps the subject, audits the rotation and reaches the success target")
  void successfulCallback_rotatesTheSessionId() {
    // the id the browser arrived with - the one an attacker may have planted
    String fixatedId = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    String currentId = session.getSession().getId();
    assertNotEquals(fixatedId, currentId, "the session id the login started with must not survive the login");
    assertTrue(CallbackView.tokensSeen, "the tokens were handed to the application");
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class),
        "the subject bound in onTokens survives the rotation");
    assertInstanceOf(LandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0),
        "the user proceeds to the success target");

    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(SessionRef.of(fixatedId), invalidated.sessionId(),
        "the retired id is audited by its reference (JS-SEC-117)");
    assertEquals("alice", invalidated.subjectId());
    SessionCreated created = audit.single(SessionCreated.class);
    assertEquals(SessionRef.of(currentId), created.sessionId(),
        "SessionPolicy.onLogin observed the reference of the surviving id");

    assertEquals(fixatedId, CallbackView.rotatedFrom, "the hook sees the retired id");
    assertEquals(currentId, CallbackView.rotatedTo, "the hook sees the surviving id");

    // SL183 (decision SL183-D1): the federated login itself is audited, after the rotation
    LoginSucceeded login = audit.single(LoginSucceeded.class);
    assertEquals("alice", login.username());
    assertEquals(SessionRef.of(currentId), login.sessionId(),
        "the login names the reference of the rotated session, never the planted one");
    assertTrue(audit.events().stream().noneMatch(LoginFailed.class::isInstance));
  }

  @Test
  @DisplayName("SB65: a UI opened before the callback - another tab or a planted session - is closed and removed")
  void successfulCallback_removesTheUisOpenedBeforeTheLogin() {
    String fixatedId = session.getSession().getId();
    UI callbackUi = UI.getCurrent();
    // the attacker's UI in the planted session, opened the way BootstrapHandler opens a tab
    MockedUI planted = new MockedUI();
    planted.getInternals().setSession(session);
    planted.doInit(VaadinRequest.getCurrent(), session.getNextUIid(), "ROOT-planted");
    session.addUI(planted);
    ((VaadinServletService) VaadinServletService.getCurrent()).fireUIInitListeners(planted);
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    callbackUi.navigate("sa46/callback?code=auth-code&state=" + state);

    assertNotEquals(fixatedId, session.getSession().getId(), "the id rotated");
    assertNull(session.getUIById(planted.getUIId()),
        "the UI opened before the login must not be found any more - no client message reaches it");
    assertTrue(planted.isClosing(), "the UI opened before the login is closed");
    assertEquals(callbackUi, session.getUIById(callbackUi.getUIId()), "the UI of the login lives on");
    assertInstanceOf(LandingView.class, callbackUi.getInternals().getActiveRouterTargetsChain().get(0),
        "the user proceeds to the success target");
    assertEquals(List.of(LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED),
        audit.events().stream()
            .filter(SessionInvalidated.class::isInstance)
            .map(SessionInvalidated.class::cast)
            .filter(e -> SessionRef.of(fixatedId).equals(e.sessionId()))
            .map(SessionInvalidated::reason)
            .filter(LoginSessionRotation.REASON_PRE_LOGIN_UIS_DETACHED::equals)
            .toList(),
        "the removal is audited once for the retired id: " + audit.events());
  }

  @Test
  @DisplayName("the callback records the security-version snapshot under the rotated id")
  void successfulCallback_recordsTheVersionSnapshot() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    versions.increment(new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice")));
    JCustosServiceResolver.setJCustosVersionStore(versions);
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    VaadinJCustosVersionContext.Snapshot snapshot =
        VaadinJCustosVersionContext.current(session).orElseThrow(() -> new AssertionError("no snapshot"));
    assertEquals("alice", snapshot.subjectId().value());
    assertEquals(SessionRef.of(session.getSession().getId()), snapshot.sessionId(),
        "the snapshot names the reference of the surviving id");
    assertEquals(1L, snapshot.snapshot().value());
  }

  @Test
  @DisplayName("SC020: a version raised after onTokens bound the subject is drift - the first navigation ends with SessionStale")
  void versionRaisedBeforeTheRotation_isDrift() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosVersionKey alice = new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice"));
    JCustosServiceResolver.setJCustosVersionStore(versions);
    // the enforcement the bootstrap registers, on the navigation path of this UI
    UI.getCurrent().addBeforeEnterListener(new JCustosVersionEnforcerListener(
        new JCustosVersionEnforcer(versions, audit), ErrorLandingView.class));
    // a password reset or a revoked role that lands after onTokens bound alice, while the
    // session id rotates - the hook runs inside afterLogin, before the snapshot is recorded
    CallbackView.whileRotating = () -> versions.increment(alice);
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    assertTrue(CallbackView.tokensSeen, "the code exchange succeeded");
    assertNotNull(CallbackView.rotatedTo, "the session id rotated");
    assertEquals(new JCustosVersion(1L), versions.current(alice));
    eu.jsentinel.jcustos.audit.SessionStale stale =
        audit.single(eu.jsentinel.jcustos.audit.SessionStale.class);
    assertEquals("alice", stale.subjectId());
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "the drifted subject is dropped");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the drifted session is ended");
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0),
        "the first navigation of the new session does not reach the success target");
  }

  @Test
  @DisplayName("SC020: without a change after onTokens the snapshot is the version read at binding and the login completes")
  void versionUnchanged_completesWithTheBindingVersion() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosVersionKey alice = new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice"));
    versions.increment(alice);
    JCustosServiceResolver.setJCustosVersionStore(versions);
    UI.getCurrent().addBeforeEnterListener(new JCustosVersionEnforcerListener(
        new JCustosVersionEnforcer(versions, audit), ErrorLandingView.class));
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    assertEquals(new JCustosVersion(1L),
        VaadinJCustosVersionContext.current(session).orElseThrow().snapshot());
    assertTrue(audit.events().stream().noneMatch(eu.jsentinel.jcustos.audit.SessionStale.class::isInstance));
    assertInstanceOf(LandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  @Test
  @DisplayName("SL212 fail closed: a snapshot that cannot be recorded undoes the login and reaches the error target")
  void snapshotCaptureFails_loginIsAborted() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versions);
    // the directory behind the resolver goes away while the session id rotates - after the
    // version was read at binding, before the snapshot is recorded
    CallbackView.whileRotating = () -> JCustosServiceResolver.<String>setSubjectIdResolver(subject -> {
      throw new IllegalStateException("directory unavailable for " + subject);
    });
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    assertNotNull(CallbackView.rotatedTo, "the session id rotated");
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "until 00.87.00 the login stood without a snapshot and was never checked for drift");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty());
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is ended");
    assertTrue(audit.all(SessionInvalidated.class).stream().anyMatch(event ->
        LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED.equals(event.reason())), audit.events().toString());
    assertEquals(FederatedLoginAudit.REASON_SNAPSHOT_CAPTURE_FAILED, audit.single(LoginFailed.class).reason());
    assertTrue(audit.events().stream().noneMatch(LoginSucceeded.class::isInstance));
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0),
        "the user lands on the error target, not in the application");
  }

  @Test
  @DisplayName("SC057 a resolver without a tenant at the snapshot undoes the login: no snapshot under DEFAULT")
  void nullTenant_loginIsAborted() {
    assertBrokenTenantAbortsTheLogin(subject -> null);
  }

  @Test
  @DisplayName("SC057 a resolver whose tenantFor throws at the snapshot undoes the login and reaches the error target")
  void throwingTenantFor_loginIsAborted() {
    assertBrokenTenantAbortsTheLogin(subject -> {
      throw new IllegalStateException("tenant directory failed for " + subject);
    });
  }

  /**
   * SC057: the tenant goes missing while the session id rotates - after the version was read at
   * binding, before the snapshot is recorded - so the callback reaches the snapshot path of
   * {@link LoginSessionRotation#afterLogin} that {@code LoginView} shares.
   */
  private void assertBrokenTenantAbortsTheLogin(Function<String, TenantId> brokenTenant) {
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    CallbackView.whileRotating = () -> JCustosServiceResolver.setSubjectIdResolver(
        new SubjectIdResolver<String>() {
          @Override public SubjectId resolve(String subject) { return SubjectId.of(subject); }
          @Override public TenantId tenantFor(String subject) { return brokenTenant.apply(subject); }
        });
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    assertNotNull(CallbackView.rotatedTo, "the session id rotated");
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "until 00.87.00 a missing tenant was filed under TenantId.DEFAULT");
    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty(),
        "no snapshot that a bump of (DEFAULT, subject) could decide");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is ended");
    assertTrue(audit.all(SessionInvalidated.class).stream().anyMatch(event ->
        LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED.equals(event.reason())), audit.events().toString());
    assertEquals(FederatedLoginAudit.REASON_SNAPSHOT_CAPTURE_FAILED, audit.single(LoginFailed.class).reason());
    assertTrue(audit.events().stream().noneMatch(LoginSucceeded.class::isInstance));
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0),
        "the user lands on the error target, not in the application");
  }

  @Test
  @DisplayName("fail closed: when the id cannot be rotated the login is undone and the error target is reached")
  void rotationImpossible_loginIsAborted() {
    String sessionId = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    // no request is bound: there is nothing whose session id could be changed - and no cookie
    // either, so the SL220 browser binding is switched off for this test of the rotation
    CallbackView.bindingRequired = false;
    VaadinRequest request = VaadinRequest.getCurrent();
    CurrentInstance.set(VaadinRequest.class, null);
    try {
      UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);
    } finally {
      CurrentInstance.set(VaadinRequest.class, request);
    }

    assertTrue(CallbackView.tokensSeen, "the code exchange itself succeeded");
    assertNull(session.getAttribute(String.class), "the subject bound in onTokens must be dropped again");
    assertNull(CallbackView.rotatedTo, "no rotation, no hook");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the fixated session is closed");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(AbstractOAuth2CallbackView.REASON_ROTATION_FAILED, invalidated.reason());
    assertEquals(SessionRef.of(sessionId), invalidated.sessionId());
    assertEquals("alice", invalidated.subjectId());
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0),
        "the user lands on the error target, not in the application");
    // SL183: the aborted login is a refused one
    assertEquals(FederatedLoginAudit.REASON_ROTATION_FAILED, audit.single(LoginFailed.class).reason());
    assertTrue(audit.events().stream().noneMatch(LoginSucceeded.class::isInstance));
  }

  @Test
  @DisplayName("a failed callback neither binds a subject nor rotates; SL183: it is audited as LoginFailed")
  void failedCallback_changesNothing() {
    String before = session.getSession().getId();
    // SL220: the browser carries a binding cookie for that state, so the flow decides
    BrowserCookieJar.send(new Cookie(VaadinCallbackBinding.COOKIE_NAME,
        VaadinCallbackBinding.valueOf("unknown-state")));

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=unknown-state");

    assertEquals(before, session.getSession().getId());
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());
    // SL183: up to 00.86.00 a refused callback left no event at all
    assertEquals(1, audit.events().size(), audit.events().toString());
    LoginFailed failed = audit.single(LoginFailed.class);
    assertEquals(FederatedLoginAudit.REASON_STATE_INVALID, failed.reason());
    assertEquals("", failed.username(), "a refused callback names no account");
    assertFalse(audit.events().toString().contains("unknown-state"), "never the state value");
    assertNotNull(UI.getCurrent());
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  // ── SL214 (CWE-384, CWE-460): an exception from onTokens fails closed ──

  @Test
  @DisplayName("SL214: onTokens throwing after it bound the subject ends the session and reaches the error target")
  void onTokensThrowsAfterBinding_sessionIsEnded() {
    String fixatedId = session.getSession().getId();
    CallbackView.afterBinding = (view, result) -> {
      throw new IllegalStateException("profile store down for secret-claim-4711");
    };

    String log = navigateCapturingLog();

    assertTrue(CallbackView.tokensSeen, "the code exchange itself succeeded");
    assertNull(session.getAttribute(String.class),
        "until 00.86.00 the subject stayed bound to the pre-login session id");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is closed");
    assertNull(CallbackView.rotatedTo, "no rotation");
    SessionInvalidated invalidated = audit.single(SessionInvalidated.class);
    assertEquals(AbstractOAuth2CallbackView.REASON_ON_TOKENS_FAILED, invalidated.reason());
    assertEquals("OnTokensFailed", invalidated.reason());
    assertEquals(SessionRef.of(fixatedId), invalidated.sessionId());
    assertEquals("alice", invalidated.subjectId());
    assertEquals(FederatedLoginAudit.REASON_ON_TOKENS_FAILED, audit.single(LoginFailed.class).reason());
    assertTrue(audit.events().stream().noneMatch(LoginSucceeded.class::isInstance));
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0),
        "the user lands on the error target, not on Vaadin's error view");
    assertTrue(log.contains(IllegalStateException.class.getName()), "the class is logged: " + log);
    assertFalse(log.contains("secret-claim-4711"), "never the message of the exception: " + log);
    assertFalse(audit.events().toString().contains("secret-claim-4711"));
  }

  @Test
  @DisplayName("SL214: getOrThrow() on a refused ID token after binding ends the session as well")
  void getOrThrowAfterRefusedIdToken_sessionIsEnded() {
    IdTokenValidator refusing = (token, expectations) ->
        Result.failure(new IdTokenValidationError.NonceMismatch());
    CallbackView.afterBinding = (view, result) -> view.validateOrThrow(result, refusing);

    navigateCapturingLog();

    assertNull(session.getAttribute(String.class), "no subject on the pre-login session id");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is closed");
    assertNull(CallbackView.rotatedTo, "no rotation");
    String reason = audit.single(SessionInvalidated.class).reason();
    assertTrue(AbstractOAuth2CallbackView.REASON_ON_TOKENS_FAILED.equals(reason)
        || AbstractOAuth2CallbackView.REASON_ID_TOKEN_REFUSED.equals(reason), reason);
    assertTrue(audit.events().stream().noneMatch(LoginSucceeded.class::isInstance));
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  @Test
  @DisplayName("SL214: onTokens throwing without binding a subject ends the session without rotation")
  void onTokensThrowsWithoutBinding_sessionIsEnded() {
    CallbackView.bindSubject = false;
    CallbackView.afterBinding = (view, result) -> {
      throw new IllegalArgumentException("unexpected claim shape");
    };

    navigateCapturingLog();

    assertNull(session.getAttribute(String.class));
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the session is closed");
    assertNull(CallbackView.rotatedTo, "no rotation");
    assertEquals(AbstractOAuth2CallbackView.REASON_ON_TOKENS_FAILED,
        audit.single(SessionInvalidated.class).reason());
    assertEquals(FederatedLoginAudit.REASON_ON_TOKENS_FAILED, audit.single(LoginFailed.class).reason());
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  /** Runs the callback with a fresh state and returns what was written to the log meanwhile. */
  private String navigateCapturingLog() {
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  // ── SL220 (CWE-352, CWE-565): the state is bound to the browser by a __Host- cookie ──

  /** Navigates to the callback of {@code state} and returns what was logged meanwhile. */
  private String callbackCapturingLog(String state) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private void assertRefusedAsUnbound(String before, String log) {
    assertRefusedAsUnbound(before, log, true);
  }

  /** {@code audited} false for a repeat within a second, which the SL183 throttle folds. */
  private void assertRefusedAsUnbound(String before, String log, boolean audited) {
    assertEquals(before, session.getSession().getId(), "no rotation");
    assertFalse(CallbackView.tokensSeen, "the flow never ran");
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(), "no subject bound");
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
    if (audited) {
      assertEquals(FederatedLoginAudit.REASON_BINDING_MISMATCH, audit.single(LoginFailed.class).reason());
    }
    assertTrue(log.contains(VaadinCallbackBinding.LOG_STATE_UNBOUND), log);
  }

  @Test
  @DisplayName("SL220: the session alone (a planted session cookie) does not complete the login; the state stays usable")
  void sessionWithoutBindingCookie_isRefused() {
    String before = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    assertEquals(1, BrowserCookieJar.sentWithRequest().size(), "precondition: the browser got the cookie");
    BrowserCookieJar.forget();

    String log = callbackCapturingLog(state);

    assertRefusedAsUnbound(before, log);
    assertFalse(log.contains(state), "never the state value");
    assertFalse(log.contains(VaadinCallbackBinding.valueOf(state)), "never the cookie value");

    // the browser that started the login still completes it: the state was not consumed
    audit.clear();
    BrowserCookieJar.send(new Cookie(VaadinCallbackBinding.COOKIE_NAME, VaadinCallbackBinding.valueOf(state)));
    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);
    assertTrue(CallbackView.tokensSeen);
    assertNotEquals(before, session.getSession().getId(), "the honest login rotates");
    assertInstanceOf(LandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  @Test
  @DisplayName("SL220: with the matching cookie the login completes and the cookie is deleted")
  void matchingBindingCookie_completesAndDeletesTheCookie() {
    String before = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    assertTrue(CallbackView.tokensSeen);
    assertNotEquals(before, session.getSession().getId());
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
    Cookie deletion = BrowserCookieJar.setOnResponse().getLast();
    assertEquals(0, deletion.getMaxAge(), "the binding cookie is deleted after the login");
    assertEquals("/", deletion.getPath());
    assertTrue(deletion.getSecure());
  }

  @Test
  @DisplayName("SL220: two binding cookies are refused, whichever comes first")
  void twoBindingCookies_areRefused() {
    for (boolean matchingFirst : new boolean[]{true, false}) {
      audit.clear();
      String before = session.getSession().getId();
      String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
      BrowserCookieJar.forget();
      Cookie matching = new Cookie(VaadinCallbackBinding.COOKIE_NAME, VaadinCallbackBinding.valueOf(state));
      Cookie planted = new Cookie(VaadinCallbackBinding.COOKIE_NAME, VaadinCallbackBinding.valueOf("attacker-state"));
      BrowserCookieJar.send(matchingFirst ? matching : planted);
      BrowserCookieJar.send(matchingFirst ? planted : matching);

      String log = callbackCapturingLog(state);

      assertRefusedAsUnbound(before, log, matchingFirst);
      BrowserCookieJar.forget();
    }
  }

  @Test
  @DisplayName("SL220: the binding cookie of another state is refused")
  void bindingCookieOfAnotherState_isRefused() {
    String before = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    BrowserCookieJar.forget();
    BrowserCookieJar.send(new Cookie(VaadinCallbackBinding.COOKIE_NAME, VaadinCallbackBinding.valueOf(state + "x")));

    assertRefusedAsUnbound(before, callbackCapturingLog(state));
  }

  @Test
  @DisplayName("SL220: userAgentBindingRequired() = false completes without the cookie and warns at most once")
  void bindingSwitchedOff_completesAndWarns() {
    CallbackView.bindingRequired = false;
    String before = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();
    BrowserCookieJar.forget();

    String log = callbackCapturingLog(state);
    String second = callbackCapturingLog(
        flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey());

    assertTrue(CallbackView.tokensSeen);
    assertNotEquals(before, session.getSession().getId());
    int warnings = (log + second).split(java.util.regex.Pattern.quote(VaadinCallbackBinding.LOG_STATE_UNBOUND), -1).length - 1;
    assertTrue(warnings <= 1, "rate-limited to one line a minute for all views: " + log + second);
  }

  @Test
  @DisplayName("SL220: the Set-Cookie of the binding is __Host-, Secure, HttpOnly, SameSite=Lax, Path=/, no Domain")
  void bindingCookie_carriesTheHostAttributes() {
    new VaadinSessionStateStore().bind("sl220-state",
        new eu.jsentinel.jcustos.oauth2.api.StateEntry("verifier", Optional.empty(), Optional.empty(),
            java.util.Map.of(), java.time.Instant.now()), java.time.Duration.ofMinutes(5));

    Cookie cookie = BrowserCookieJar.setOnResponse().getLast();
    assertTrue(cookie.getName().startsWith(VaadinCallbackBinding.HOST_COOKIE_PREFIX));
    assertEquals(VaadinCallbackBinding.valueOf("sl220-state"), cookie.getValue());
    assertNotEquals("sl220-state", cookie.getValue(), "the state itself never leaves in the cookie");
    assertTrue(cookie.getSecure());
    assertTrue(cookie.isHttpOnly());
    assertEquals("/", cookie.getPath());
    assertNull(cookie.getDomain());
    assertEquals("Lax", cookie.getAttribute("SameSite"));
    assertEquals(300, cookie.getMaxAge());
  }

  // ── JS-SEC-150 (CWE-346, RFC 9207): the view passes the response issuer to the flow ──

  @Test
  @DisplayName("JS-SEC-150: a callback naming a foreign issuer is rejected, the honest one still completes")
  void foreignIssuer_isRejectedBeforeTheCodeExchange() {
    String issuer = String.valueOf(idp.issuer());
    flow = flowFor(config.withExpectedIssuer(issuer, true));
    String before = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state
        + "&iss=" + URLEncoder.encode("https://attacker.example", StandardCharsets.UTF_8));

    assertFalse(CallbackView.tokensSeen, "the code must not be exchanged for a mixed-up response");
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());
    assertEquals(before, session.getSession().getId());
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
    assertEquals(FederatedLoginAudit.REASON_ISSUER_MISMATCH, audit.single(LoginFailed.class).reason(),
        "SL183: a mix-up attempt is audited");

    // The state was not consumed: the response of the expected issuer completes the login.
    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state
        + "&iss=" + URLEncoder.encode(issuer, StandardCharsets.UTF_8));

    assertTrue(CallbackView.tokensSeen);
    assertInstanceOf(LandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  @Test
  @DisplayName("JS-SEC-150: a callback without iss is rejected when the issuer announces the parameter")
  void missingIssuer_isRejectedWhenRequired() {
    flow = flowFor(config.withExpectedIssuer(String.valueOf(idp.issuer()), true));
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);

    assertFalse(CallbackView.tokensSeen);
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  @Test
  @DisplayName("JS-SEC-150: a callback naming two issuers is rejected without touching the flow")
  void duplicatedIssuer_isRejected() {
    String issuer = URLEncoder.encode(String.valueOf(idp.issuer()), StandardCharsets.UTF_8);
    flow = flowFor(config.withExpectedIssuer(String.valueOf(idp.issuer()), true));
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state + "&iss=" + issuer + "&iss=" + issuer);

    assertFalse(CallbackView.tokensSeen);
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));

    // The state is still there for the well-formed response.
    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state + "&iss=" + issuer);
    assertTrue(CallbackView.tokensSeen);
  }

  // ── JS-SEC-098 (RFC 6749 §3.1): the view reads the callback through the shared factory ──

  @Test
  @DisplayName("JS-SEC-098: a callback with two state values is refused without touching the flow")
  void duplicatedState_isRejected() {
    String before = session.getSession().getId();
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state + "&state=attacker-state");

    assertFalse(CallbackView.tokensSeen, "the code must not be exchanged for a polluted callback");
    assertEquals(before, session.getSession().getId());
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
    assertEquals(FederatedLoginAudit.REASON_CALLBACK_REFUSED, audit.single(LoginFailed.class).reason(),
        "SL183: a polluted callback is audited");
    assertFalse(audit.events().toString().contains(state), "never the state value");

    // The state is still there for the well-formed response.
    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);
    assertTrue(CallbackView.tokensSeen);
    assertInstanceOf(LandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));
  }

  @Test
  @DisplayName("JS-SEC-098: a callback with two code values is refused without touching the flow")
  void duplicatedCode_isRejected() {
    String state = flow.startRequest(AuthorizationCodeFlow.StartRequestParams.empty()).stateKey();

    UI.getCurrent().navigate("sa46/callback?code=auth-code&code=attacker-code&state=" + state);

    assertFalse(CallbackView.tokensSeen);
    assertInstanceOf(ErrorLandingView.class, UI.getCurrent().getInternals().getActiveRouterTargetsChain().get(0));

    UI.getCurrent().navigate("sa46/callback?code=auth-code&state=" + state);
    assertTrue(CallbackView.tokensSeen);
  }

  /** The application's callback route: binds the subject, as the documented recipe does. */
  @Route("sa46/callback")
  public static class CallbackView extends AbstractOAuth2CallbackView {
    static String rotatedFrom;
    static String rotatedTo;
    static boolean tokensSeen;
    /** SC020: runs inside the rotation, after the version was read at binding. */
    static Runnable whileRotating = () -> { };
    /** SL183: the audit of this route, one per test. */
    static FederatedLoginAudit loginAudit;

    @Override protected FederatedLoginAudit federatedLoginAudit() {
      return loginAudit;
    }

    @Override protected AuthorizationCodeFlow flow() {
      return flow;
    }

    @Override protected void onTokens(CallbackResult result) {
      tokensSeen = result.tokens().accessToken() != null;
      if (bindSubject) {
        SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
      }
      afterBinding.accept(this, result);
    }

    /** SL214: whether onTokens binds the subject before {@link #afterBinding} runs. */
    static boolean bindSubject = true;
    /** SL220: the browser binding, switched off only where the test removes the request itself. */
    static boolean bindingRequired = true;

    @Override protected boolean userAgentBindingRequired() {
      return bindingRequired;
    }
    /** SL214: runs at the end of onTokens, after the subject was bound; may throw. */
    static BiConsumer<CallbackView, CallbackResult> afterBinding = (view, result) -> { };

    /** SL214: the documented validation, with the shortcut that throws on a refusal. */
    void validateOrThrow(CallbackResult result, IdTokenValidator validator) {
      validateIdToken(result, validator, "https://idp.example", "rp").getOrThrow();
    }

    @Override protected String successTarget() {
      return "sa46/landing";
    }

    @Override protected String errorTarget() {
      return "sa46/error";
    }

    @Override protected void onSessionRotated(String previousSessionId, String currentSessionId) {
      rotatedFrom = previousSessionId;
      rotatedTo = currentSessionId;
      whileRotating.run();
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

  @Route("sa46/landing")
  public static class LandingView extends Div {
  }

  @Route("sa46/error")
  public static class ErrorLandingView extends Div {
  }
}
