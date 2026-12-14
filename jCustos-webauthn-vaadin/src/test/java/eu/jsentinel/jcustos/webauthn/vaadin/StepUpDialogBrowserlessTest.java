/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.StepUpChallenged;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceVocabulary;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.AvailableProofMethods;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.policy.api.JCustosPolicies;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.starter.routes.SecureRoute;
import eu.jsentinel.jcustos.starter.stepup.StepUpGuard;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answer;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answerWithKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.bridgeCall;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.optionsOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S5b acceptance (00.86.00; Architecture-WebAuthn 5.4, 7.1): the {@link StepUpDialog} confirms a
 * session with a security key, and together with the starter's {@code StepUpGuard} a
 * {@code @SecureRoute} that lacks a fresh key proof opens the dialog instead of refusing the
 * navigation, which is repeated after the key answered. Browserless, through the real
 * {@link WebAuthnBridge}, the operational {@code DefaultWebAuthnCeremonyService}, the
 * {@link StoreBackedStepUpService} over the session assurance and Vaadin's router with the
 * {@code AuthorizationListener}; the browser's answers are the JSON of emulated authenticators
 * (webauthn4j-test). No mocks.
 */
@DisplayName("S5b - StepUpDialog with a security key, and StepUpGuard end to end")
class StepUpDialogBrowserlessTest extends BrowserlessTest {

  static final String KEY_POLICY = "s5b-webauthn.fresh-key";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private final StepUpRequirement keyRequirement =
      StepUpRequirement.securityKey(StepUpRequirement.DEFAULT_MAX_AGE);
  private SecurityKeyFixture fixture;
  private StoreBackedStepUpService stepUps;
  private final AtomicInteger satisfied = new AtomicInteger();
  private final AtomicInteger cancelled = new AtomicInteger();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    JCustosServiceResolver.setStepUpRouteName(VerifyView.ROUTE);
    VaadinAuthenticationAssurance.useStore(assurances);
    InMemoryPolicyRegistry policies = new InMemoryPolicyRegistry();
    policies.register(JCustosPolicies.requireFreshProof(KEY_POLICY, keyRequirement));
    JCustosServiceResolver.setPolicyRegistry(policies);
    UI.getCurrent().setLocale(Locale.ENGLISH);
    useFixture(new SecurityKeyFixture());
    SensitiveView.INSTANCES.set(0);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private void useFixture(SecurityKeyFixture next) {
    fixture = next;
    stepUps = new StoreBackedStepUpService(assurances, AvailableProofMethods.accepted(),
        AssuranceVocabulary.standard(), audit, Clock.systemUTC());
  }

  // ---------------------------------------------------------------------------------------
  // helpers

  /** alice signs in with her password: a password proof, no second factor yet. */
  private void signInWithPassword() {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(AuthenticationProof.password(Instant.now()))
        .isSuccess());
  }

  private StepUpDialog openDialog(StepUpRequirement requirement) {
    StepUpDialog dialog = new StepUpDialog(fixture.ceremonies, stepUps, requirement, "test-route",
        satisfied::incrementAndGet, cancelled::incrementAndGet);
    dialog.open();
    roundTrip();
    return dialog;
  }

  private void click(String id) {
    test(find(Button.class, id).orElseThrow(() -> new AssertionError("no button " + id))).click();
  }

  private static String text(String id) {
    return find(Span.class, id).filter(Span::isVisible).map(Span::getText).orElse("");
  }

  private static <T extends Component> Optional<T> find(Class<T> type, String id) {
    return descendants(UI.getCurrent())
        .filter(type::isInstance)
        .filter(component -> component.getId().filter(id::equals).isPresent())
        .map(type::cast)
        .findFirst();
  }

  private static Stream<Component> descendants(Component root) {
    return Stream.concat(Stream.of(root),
        root.getChildren().flatMap(StepUpDialogBrowserlessTest::descendants));
  }

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active");
    return chain.getFirst();
  }

  private boolean sessionHoldsKeyProofOrNone() {
    return VaadinAuthenticationAssurance.current()
        .map(assurance -> assurance.proofs().stream()
            .anyMatch(proof -> proof.method() == ProofMethod.SECURITY_KEY))
        .orElse(false);
  }

  private boolean sessionHoldsKeyProof() {
    return VaadinAuthenticationAssurance.current().orElseThrow().proofs().stream()
        .anyMatch(proof -> proof.method() == ProofMethod.SECURITY_KEY);
  }

  // ---------------------------------------------------------------------------------------
  // the dialog

  @Test
  @DisplayName("the key confirms the session: proof recorded, StepUpSatisfied audited, onSatisfied called")
  void confirmWithKey_satisfies() {
    EmulatedBrowser key = newKey();
    fixture.register("alice", key);
    signInWithPassword();
    StepUpDialog dialog = openDialog(keyRequirement);
    assertEquals("Confirmation required",
        find(H3.class, StepUpDialog.TITLE_ID).orElseThrow().getText());

    click(StepUpDialog.BTN_CONFIRM_ID);
    PendingJavaScriptInvocation call = bridgeCall();
    assertTrue(call.getInvocation().getExpression().contains("window.jcustosWebAuthn.get("));
    assertTrue(optionsOf(call).contains("\"userVerification\":\"required\""),
        "the requirement asks for user verification: " + optionsOf(call));
    answerWithKey(call, key);

    assertEquals(1, satisfied.get());
    assertEquals(0, cancelled.get());
    assertFalse(dialog.isOpened());
    assertTrue(sessionHoldsKeyProof());
    StepUpSatisfied done = audit.single(StepUpSatisfied.class);
    assertEquals("test-route", done.route());
    assertEquals(StepUpRequirement.METHOD_HARDWARE, done.method());
  }

  @Test
  @DisplayName("a refused key shows one generic message; nothing is recorded and the dialog stays")
  void brokenSignature_isRefused() {
    EmulatedBrowser key = newKey();
    fixture.register("alice", key);
    signInWithPassword();
    StepUpDialog dialog = openDialog(keyRequirement);

    click(StepUpDialog.BTN_CONFIRM_ID);
    PendingJavaScriptInvocation call = bridgeCall();
    answer(call, WebAuthnClientOutcome.OK_PREFIX + key.getWithBrokenSignature(optionsOf(call)));

    assertEquals(SecurityKeyMessages.REJECTED.fallback(), text(StepUpDialog.MESSAGE_ID));
    assertEquals(0, satisfied.get());
    assertEquals(0, cancelled.get());
    assertTrue(dialog.isOpened(), "the user may try again");
    assertFalse(sessionHoldsKeyProof());
    assertTrue(audit.all(StepUpSatisfied.class).isEmpty());
  }

  @Test
  @DisplayName("a cancelled browser dialog shows its message; cancel reports onCancelled once")
  void cancel_reportsOnce() {
    fixture.register("alice", newKey());
    signInWithPassword();
    StepUpDialog dialog = openDialog(keyRequirement);

    click(StepUpDialog.BTN_CONFIRM_ID);
    answer(bridgeCall(), WebAuthnClientOutcome.ERROR_PREFIX + "cancelled");
    assertEquals(SecurityKeyMessages.CANCELLED.fallback(), text(StepUpDialog.MESSAGE_ID));

    click(StepUpDialog.BTN_CANCEL_ID);
    dialog.cancel();

    assertEquals(1, cancelled.get(), "exactly once");
    assertEquals(0, satisfied.get());
    assertFalse(dialog.isOpened());
    assertFalse(sessionHoldsKeyProof());
  }

  @Test
  @DisplayName("without a registered key the dialog says so")
  void noKey_notRegistered() {
    signInWithPassword();
    openDialog(keyRequirement);

    click(StepUpDialog.BTN_CONFIRM_ID);

    assertEquals(SecurityKeyMessages.NOT_REGISTERED.fallback(), text(StepUpDialog.MESSAGE_ID));
    assertEquals(0, satisfied.get());
  }

  @Test
  @DisplayName("a requirement that does not accept a security key offers no confirmation")
  void requirementWithoutKey_offersNothing() {
    fixture.register("alice", newKey());
    signInWithPassword();
    StepUpRequirement totpOnly = new StepUpRequirement(Duration.ofMinutes(5),
        EnumSet.of(ProofMethod.TOTP), false, "TOTP required");
    openDialog(totpOnly);

    assertFalse(find(Button.class, StepUpDialog.BTN_CONFIRM_ID).orElseThrow().isVisible());
    assertEquals("This step cannot be confirmed with a security key.",
        text(StepUpDialog.MESSAGE_ID));
  }

  private void useSecurityKeyPath(int failureThreshold, int maxConcurrentChecks) {
    LoginAttemptConfiguration perAccount = new LoginAttemptConfiguration(failureThreshold,
        Duration.ofMinutes(15), Duration.ofMinutes(15), Duration.ofHours(1));
    LoginAttemptLimits limits = new LoginAttemptLimits(perAccount, Optional.empty(),
        maxConcurrentChecks, Duration.ZERO, LoginAttemptLimits.DEFAULT_GATE_RETRY_AFTER);
    useFixture(new SecurityKeyFixture(SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
        .path(SignInPath.SECURITY_KEY,
            new InMemoryLoginAttemptPolicy(limits, Clock.systemUTC(), audit))
        .build()));
  }

  private boolean sessionEnded() {
    return audit.all(SessionInvalidated.class).stream()
        .anyMatch(ended -> StepUpDialog.REASON_LOCKED_OUT.equals(ended.reason()));
  }

  @Test
  @DisplayName("the failure that locks the security-key path ends the session at once")
  void failureReachingTheLimit_endsTheSession() {
    useSecurityKeyPath(1, LoginAttemptLimits.UNBOUNDED_CREDENTIAL_CHECKS);
    EmulatedBrowser key = newKey();
    fixture.register("alice", key);
    signInWithPassword();
    StepUpDialog dialog = openDialog(keyRequirement);

    click(StepUpDialog.BTN_CONFIRM_ID);
    PendingJavaScriptInvocation first = bridgeCall();
    answer(first, WebAuthnClientOutcome.OK_PREFIX + key.getWithBrokenSignature(optionsOf(first)));

    assertTrue(sessionEnded(), "Architecture 5.4 step 5: the limit reached ends the session");
    assertEquals(0, satisfied.get());
    assertEquals(1, cancelled.get());
    assertFalse(dialog.isOpened(), "no second try in this session");
    assertFalse(sessionHoldsKeyProofOrNone(), "nothing was recorded");
  }

  @Test
  @DisplayName("a failure below the limit keeps the session; the user may try again")
  void failureBelowTheLimit_keepsTheSession() {
    useSecurityKeyPath(2, LoginAttemptLimits.UNBOUNDED_CREDENTIAL_CHECKS);
    EmulatedBrowser key = newKey();
    fixture.register("alice", key);
    signInWithPassword();
    StepUpDialog dialog = openDialog(keyRequirement);

    click(StepUpDialog.BTN_CONFIRM_ID);
    PendingJavaScriptInvocation first = bridgeCall();
    answer(first, WebAuthnClientOutcome.OK_PREFIX + key.getWithBrokenSignature(optionsOf(first)));

    assertEquals(SecurityKeyMessages.REJECTED.fallback(), text(StepUpDialog.MESSAGE_ID));
    assertFalse(sessionEnded());
    assertTrue(dialog.isOpened());
    assertEquals(0, cancelled.get());

    click(StepUpDialog.BTN_CONFIRM_ID);
    answerWithKey(bridgeCall(), key);

    assertEquals(1, satisfied.get(), "the right key confirms below the limit");
    assertFalse(sessionEnded());
  }

  @Test
  @DisplayName("a saturated credential-check gate is a load signal, not a lockout: the session stays")
  void saturatedGate_keepsTheSession() {
    useSecurityKeyPath(1, 1);
    EmulatedBrowser key = newKey();
    fixture.register("alice", key);
    signInWithPassword();
    StepUpDialog dialog = openDialog(keyRequirement);

    click(StepUpDialog.BTN_CONFIRM_ID);
    CredentialCheckGate.Admission held =
        fixture.paths.credentialCheckGate(SignInPath.SECURITY_KEY).enter();
    assertInstanceOf(CredentialCheckGate.Admission.Entered.class, held,
        "precondition: the only permit is taken by a concurrent check");
    try (CredentialCheckGate.Admission.Entered ignored =
             (CredentialCheckGate.Admission.Entered) held) {
      answerWithKey(bridgeCall(), key);
    }

    assertEquals(SecurityKeyMessages.THROTTLED.fallback(), text(StepUpDialog.MESSAGE_ID),
        "the user is asked to try again later");
    assertFalse(sessionEnded(), "a legitimate user with the right key is not signed out");
    assertTrue(audit.all(SessionInvalidated.class).isEmpty());
    assertTrue(VaadinAuthenticationAssurance.boundSubject().isPresent(), "still signed in");
    assertTrue(dialog.isOpened());
    assertEquals(0, cancelled.get());

    click(StepUpDialog.BTN_CONFIRM_ID);
    answerWithKey(bridgeCall(), key);

    assertEquals(1, satisfied.get(), "with a free permit the same key confirms");
    assertFalse(sessionEnded());
  }

  @Test
  @DisplayName("a path locked before the step-up ends the session when a key is presented")
  void lockedPath_endsTheSession() {
    useSecurityKeyPath(1, LoginAttemptLimits.UNBOUNDED_CREDENTIAL_CHECKS);
    EmulatedBrowser key = newKey();
    fixture.register("alice", key);
    signInWithPassword();
    // the path was locked elsewhere, before the dialog: a failed second-factor sign-in
    fixture.paths.recordFailure(SignInPath.SECURITY_KEY, lockingAttempt());
    StepUpDialog dialog = openDialog(keyRequirement);

    click(StepUpDialog.BTN_CONFIRM_ID);
    answerWithKey(bridgeCall(), key);

    assertEquals(0, satisfied.get(), "a locked path confirms nothing, not even the right key");
    assertEquals(1, cancelled.get());
    assertFalse(dialog.isOpened());
    assertTrue(sessionEnded(), "the session was ended");
  }

  /** An admitted attempt of alice on the security-key path, as a sign-in would make it. */
  private LoginAttemptContext lockingAttempt() {
    LoginAttemptContext attempt = LoginAttemptContext.now("alice", null, null);
    assertTrue(fixture.paths.admit(SignInPath.SECURITY_KEY, attempt, null, SubjectId.of("alice"))
        .admitted());
    return attempt;
  }

  @Test
  @DisplayName("the texts come from the application's translations")
  void germanTexts() {
    signInWithPassword();
    UI.getCurrent().setLocale(Locale.GERMAN);
    openDialog(keyRequirement);

    assertEquals("Bestätigung erforderlich",
        find(H3.class, StepUpDialog.TITLE_ID).orElseThrow().getText());
    assertEquals("Mit Sicherheitsschlüssel bestätigen",
        find(Button.class, StepUpDialog.BTN_CONFIRM_ID).orElseThrow().getText());
  }

  // ---------------------------------------------------------------------------------------
  // end to end with the guard

  @Test
  @DisplayName("guard + dialog: the navigation opens the dialog instead of a refusal and is repeated after the key")
  void guard_dialogInsteadOfRefusal_thenNavigationRepeated() {
    EmulatedBrowser key = newKey();
    fixture.register("alice", key);
    signInWithPassword();
    StepUpGuard.install(UI.getCurrent(), (requirement, route, onSatisfied, onCancelled) ->
        new StepUpDialog(fixture.ceremonies, stepUps, requirement, route, onSatisfied,
            onCancelled).open());
    UI.getCurrent().navigate(HomeView.ROUTE);

    UI.getCurrent().navigate(SensitiveView.ROUTE);
    roundTrip();

    assertInstanceOf(HomeView.class, activeView(), "no refusal: the visitor stays");
    assertEquals(0, SensitiveView.INSTANCES.get());
    assertTrue(find(StepUpDialog.class, StepUpDialog.DIALOG_ID).orElseThrow().isOpened());
    assertEquals(StepUpRequirement.METHOD_HARDWARE,
        audit.single(StepUpChallenged.class).method());

    click(StepUpDialog.BTN_CONFIRM_ID);
    answerWithKey(bridgeCall(), key);

    assertInstanceOf(SensitiveView.class, activeView(), "the navigation was repeated");
    assertEquals(1, SensitiveView.INSTANCES.get());
    assertEquals("SensitiveView", audit.single(StepUpSatisfied.class).route());
    assertTrue(audit.all(AccessDenied.class).isEmpty());
  }

  @Test
  @DisplayName("without the guard the same navigation is still rerouted to the step-up route")
  void withoutGuard_reroute() {
    fixture.register("alice", newKey());
    signInWithPassword();
    UI.getCurrent().navigate(HomeView.ROUTE);

    UI.getCurrent().navigate(SensitiveView.ROUTE);

    assertInstanceOf(VerifyView.class, activeView());
    assertEquals(0, SensitiveView.INSTANCES.get());
    assertTrue(find(StepUpDialog.class, StepUpDialog.DIALOG_ID).isEmpty());
  }

  // ---------------------------------------------------------------------------------------
  // views of the test (unique route names: the module's browserless tests share the class path)

  /** Public start page. */
  @Route(HomeView.ROUTE)
  public static class HomeView extends Div {
    static final String ROUTE = "test/s5b-home";
  }

  /** The application's step-up route. */
  @Route(VerifyView.ROUTE)
  public static class VerifyView extends Div {
    static final String ROUTE = "test/s5b-verify";
  }

  /** Needs a fresh security-key proof with user verification. */
  @Route(SensitiveView.ROUTE)
  @SecureRoute(policy = KEY_POLICY)
  public static class SensitiveView extends Div {
    static final String ROUTE = "test/s5b-sensitive";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public SensitiveView() {
      INSTANCES.incrementAndGet();
    }
  }
}
