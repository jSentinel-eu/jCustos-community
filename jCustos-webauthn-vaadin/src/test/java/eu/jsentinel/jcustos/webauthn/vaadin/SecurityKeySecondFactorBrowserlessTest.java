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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.SecurityKeySignInFailed;
import eu.jsentinel.jcustos.audit.SecurityKeySignInSucceeded;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.PendingSecondFactor;
import eu.jsentinel.jcustos.authorization.SecondFactorLogin;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.PASSWORD;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answer;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answerWithKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.bridgeCall;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.optionsOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4b acceptance, second factor (00.86.00; Architecture-WebAuthn 5.2, 6.7, 6.10, 7.1): a password
 * login whose rule asks for a second factor completes with the security key - browserless,
 * through the real {@link LoginView}, {@code SecondFactorLogin}, {@link SecurityKeySecondFactorView},
 * {@link WebAuthnBridge} and the operational entry point {@code DefaultWebAuthnCeremonyService}.
 * The browser's answer is the JSON of an emulated authenticator (webauthn4j-test), delivered to
 * the bridge's pending JavaScript call. No mocks.
 */
@DisplayName("S4b - security key as second factor (browserless, emulator JSON)")
class SecurityKeySecondFactorBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private SecurityKeyFixture fixture;
  private EmulatedBrowser aliceKey;
  private WebAuthnCredentialRecord registered;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(assurances);
    // the fallbacks are English; a developer machine with another default locale must not
    // change what the tests see
    UI.getCurrent().setLocale(Locale.ENGLISH);
    fixture = new SecurityKeyFixture();
    TestViews.fixture = fixture;
    fixture.grant("alice", SecurityKeyFixture.EDITOR);
    aliceKey = newKey();
    registered = fixture.register("alice", aliceKey);
    audit.clear();
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private TestViews.KeySecondFactorView passwordStep() {
    navigate(TestViews.KeyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("alice");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertTrue(SecondFactorLogin.pending().isPresent(), "the login waits for its second factor");
    return (TestViews.KeySecondFactorView) UI.getCurrent().getCurrentView();
  }

  private PendingJavaScriptInvocation useKey() {
    test($view(Button.class).id(SecurityKeySecondFactor.BTN_USE_KEY_ID)).click();
    return bridgeCall();
  }

  private static Optional<String> boundSubject() {
    return SubjectStores.subjectStore().currentSubject(String.class);
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  private String message() {
    Span span = $view(Span.class).id(SecurityKeySecondFactor.MESSAGE_ID);
    return span.isVisible() ? span.getText() : "";
  }

  @Test
  @DisplayName("password, then the key: bound only after the key, id rotated, both proofs recorded")
  void passwordThenKey_completesTheLogin() {
    TestViews.KeySecondFactorView view = passwordStep();
    assertEquals(Optional.empty(), boundSubject(), "nothing bound before the second factor");
    assertEquals(Optional.of(ProofMethod.SECURITY_KEY), view.selectedFactor());
    String before = liveId();

    PendingJavaScriptInvocation call = useKey();
    assertTrue(call.getInvocation().getExpression().contains("window.jcustosWebAuthn.get("),
        "the bridge calls navigator.credentials.get through the module");
    assertTrue(optionsOf(call).contains(registered.credentialId().toBase64Url()),
        "the options name alice's key, after her password");
    answerWithKey(call, aliceKey);

    assertTrue(view.navigated, "the application is reached");
    assertEquals(Optional.of("alice"), boundSubject());
    assertNotEquals(before, liveId(), "the session id rotated after the second factor");
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    AuthenticationAssurance assurance = assurances
        .find(VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow())
        .orElseThrow();
    assertTrue(assurance.proof(ProofMethod.PASSWORD).isPresent());
    assertTrue(assurance.proof(ProofMethod.SECURITY_KEY).isPresent());
    SecurityKeySignInSucceeded event = audit.single(SecurityKeySignInSucceeded.class);
    assertEquals(ProofUse.SECOND_FACTOR, event.use());
    assertEquals("alice", event.subjectId());
    assertEquals(SessionRef.of(before), event.sessionRef(),
        "Architecture 6.9: the SessionRef of the HTTP session the key was used in");
  }

  @Test
  @DisplayName("RF10: ceremonies built with https://Example.com:443/ against https://example.com complete the login")
  void canonicalSpellingOfTheOrigin_completesTheLogin() {
    rewire(new SecurityKeyFixture("https://Example.com:443/"));
    TestViews.KeySecondFactorView view = passwordStep();

    answerWithKey(useKey(), aliceKey);

    assertTrue(view.navigated, "the application is reached");
    assertEquals(Optional.of("alice"), boundSubject());
    assertEquals(1, audit.all(SecurityKeySignInSucceeded.class).size());
  }

  @Test
  @DisplayName("RF10: ceremonies built with an origin that is not configured still bind nothing")
  void unconfiguredOrigin_isStillRefused() {
    rewire(new SecurityKeyFixture("https://login.example.com"));
    TestViews.KeySecondFactorView view = passwordStep();

    test($view(Button.class).id(SecurityKeySecondFactor.BTN_USE_KEY_ID)).click();

    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
    assertTrue(UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations().stream()
            .noneMatch(call -> call.getInvocation().getExpression().contains("jcustosWebAuthn")),
        "no challenge reaches the browser");
    assertEquals(0, audit.all(SecurityKeySignInSucceeded.class).size());
  }

  /** Replaces the fixture of {@link #wire()} and registers alice's key in the new stores. */
  private void rewire(SecurityKeyFixture replacement) {
    fixture = replacement;
    TestViews.fixture = fixture;
    fixture.grant("alice", SecurityKeyFixture.EDITOR);
    registered = fixture.register("alice", aliceKey);
    audit.clear();
  }

  @Test
  @DisplayName("a forged signature binds nothing, shows one generic message and counts a failed factor")
  void brokenSignature_isCountedAndRefused() {
    TestViews.KeySecondFactorView view = passwordStep();
    PendingJavaScriptInvocation call = useKey();

    answer(call, WebAuthnClientOutcome.OK_PREFIX + aliceKey.getWithBrokenSignature(optionsOf(call)));

    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
    assertEquals(SecurityKeyMessages.REJECTED.fallback(), message());
    PendingSecondFactor pending = SecondFactorLogin.pending().orElseThrow();
    assertEquals(1, pending.failures());
    SecondFactorFailedAfterPassword failed = audit.single(SecondFactorFailedAfterPassword.class);
    assertEquals(new CeremonyError.SignatureInvalid().code(), failed.failureCode());
    assertEquals(1, audit.all(SecurityKeySignInFailed.class).size());
    assertTrue(test($view(Button.class).id(SecurityKeySecondFactor.BTN_USE_KEY_ID)).isUsable(),
        "the button can be used again");
  }

  @Test
  @DisplayName("an answer signed for an earlier challenge is refused (replay)")
  void answerReplayedFromAnotherCeremony_isRefused() {
    TestViews.KeySecondFactorView view = passwordStep();
    PendingJavaScriptInvocation first = useKey();
    String firstAnswer = WebAuthnClientOutcome.OK_PREFIX + aliceKey.get(optionsOf(first));
    answer(first, WebAuthnClientOutcome.ERROR_PREFIX + "cancelled");
    PendingJavaScriptInvocation second = useKey();

    // the answer signed for the first challenge is presented to the second ceremony
    answer(second, firstAnswer);

    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
    assertEquals(SecurityKeyMessages.REJECTED.fallback(), message());
  }

  @Test
  @DisplayName("a cancelled dialog shows its message and counts nothing")
  void cancelled_countsNothing() {
    TestViews.KeySecondFactorView view = passwordStep();
    answer(useKey(), WebAuthnClientOutcome.ERROR_PREFIX + "cancelled");

    assertFalse(view.navigated);
    assertEquals(SecurityKeyMessages.CANCELLED.fallback(), message());
    assertEquals(0, SecondFactorLogin.pending().orElseThrow().failures());
    assertEquals(0, audit.all(SecondFactorFailedAfterPassword.class).size());
  }

  @Test
  @DisplayName("no WebAuthn in the browser and an insecure context are cases of their own")
  void unsupportedAndInsecure_haveTheirMessages() {
    passwordStep();
    answer(useKey(), WebAuthnClientOutcome.ERROR_PREFIX + "unsupported");
    assertEquals(SecurityKeyMessages.UNSUPPORTED.fallback(), message());
    answer(useKey(), WebAuthnClientOutcome.ERROR_PREFIX + "insecure-context");
    assertEquals(SecurityKeyMessages.INSECURE_CONTEXT.fallback(), message());
    assertEquals(0, SecondFactorLogin.pending().orElseThrow().failures());
  }

  @Test
  @DisplayName("five rejected keys drop the pending login; the account must start again")
  void tooManyFailures_dropTheLogin() {
    TestViews.KeySecondFactorView view = passwordStep();
    for (int i = 0; i < SecondFactorLogin.MAX_FAILURES; i++) {
      PendingJavaScriptInvocation call = useKey();
      answer(call, WebAuthnClientOutcome.OK_PREFIX + aliceKey.getWithBrokenSignature(optionsOf(call)));
    }
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertTrue(view.refusals.contains(SecondFactorLogin.TOO_MANY_FAILURES));
    assertEquals(Optional.empty(), boundSubject());
  }

  @Test
  @DisplayName("the texts follow the locale: German from the application's bundle")
  void germanTexts() {
    passwordStep();
    UI.getCurrent().setLocale(Locale.GERMAN);
    assertEquals("Mit Sicherheitsschlüssel bestätigen",
        $view(Button.class).id(SecurityKeySecondFactor.BTN_USE_KEY_ID).getText());
    answer(useKey(), WebAuthnClientOutcome.ERROR_PREFIX + "cancelled");
    assertEquals("Die Bestätigung mit dem Sicherheitsschlüssel wurde abgebrochen.", message());
  }

  // ── SC098: an expired or replaced login checks no key (sibling of RF06) ──

  private long aliceSignCount() {
    return fixture.credentials.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
        SecurityKeyFixture.RP_ID).getFirst().signCount();
  }

  private static boolean bridgeWasCalled() {
    return UI.getCurrent().getInternals().dumpPendingJavaScriptInvocations().stream()
        .anyMatch(call -> call.getInvocation().getExpression().contains("window.jcustosWebAuthn.get("));
  }

  private static void waitUntilExpired(PendingSecondFactor pending) throws InterruptedException {
    while (!Instant.now().isAfter(pending.expiresAt())) {
      Thread.sleep(20);
    }
  }

  @Test
  @DisplayName("SC098: an expired login issues no challenge, advances no sign count and audits nothing")
  void expiredLogin_checksNoKey() throws InterruptedException {
    navigate(ShortLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("alice");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    TestViews.KeySecondFactorView view = (TestViews.KeySecondFactorView) UI.getCurrent().getCurrentView();
    long signCount = aliceSignCount();
    waitUntilExpired(SecondFactorLogin.pending().orElseThrow());
    audit.clear();

    test($view(Button.class).id(SecurityKeySecondFactor.BTN_USE_KEY_ID)).click();

    assertFalse(bridgeWasCalled(), "no challenge for a dead login");
    assertEquals(0, audit.all(SecurityKeySignInSucceeded.class).size(),
        "until 00.87.00 the key was checked and SecurityKeySignInSucceeded audited");
    assertEquals(0, audit.all(SecurityKeySignInFailed.class).size());
    assertEquals(signCount, aliceSignCount(), "the sign count is unchanged");
    assertEquals(List.of(SecondFactorLogin.NOT_PENDING), view.refusals);
    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
  }

  @Test
  @DisplayName("SC098: a login replaced while the key was asked does not check the answer")
  void replacedLogin_checksNoAnswer() {
    TestViews.KeySecondFactorView first = passwordStep();
    PendingJavaScriptInvocation call = useKey();
    long signCount = aliceSignCount();
    passwordStep(); // another sign-in of the session replaces the pending login
    audit.clear();

    answerWithKey(call, aliceKey);

    assertEquals(0, audit.all(SecurityKeySignInSucceeded.class).size(),
        "until 00.87.00 the key was checked and SecurityKeySignInSucceeded audited");
    assertEquals(signCount, aliceSignCount(), "the sign count is unchanged");
    assertEquals(List.of(SecondFactorLogin.PENDING_MISMATCH), first.refusals);
    assertFalse(first.navigated);
    assertEquals(Optional.empty(), SecondFactorLogin.pending(), "the replacing login is dropped (fail closed)");
    assertEquals(Optional.empty(), boundSubject());
  }

  @Test
  @DisplayName("SC098: a component built with the four-argument constructor asks SecondFactorLogin itself")
  void standaloneComponent_defaultCheck() throws InterruptedException {
    navigate(ShortLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("alice");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    PendingSecondFactor pending = SecondFactorLogin.pending().orElseThrow();
    List<Object> completed = new ArrayList<>();
    SecurityKeySecondFactor component = new SecurityKeySecondFactor(fixture.ceremonies, pending,
        proof -> completed.add(proof), (factor, code) -> completed.add(code));
    UI.getCurrent().add(component);
    waitUntilExpired(pending);
    audit.clear();

    component.start();

    assertFalse(bridgeWasCalled(), "no challenge for a dead login");
    assertEquals(0, audit.all(SecurityKeySignInSucceeded.class).size());
    assertTrue(completed.isEmpty(), "neither complete nor reportFailure is called");
    Span shown = $(Span.class, component).id(SecurityKeySecondFactor.MESSAGE_ID);
    assertTrue(shown.isVisible());
    assertEquals(SecurityKeyMessages.LOGIN_EXPIRED.fallback(), shown.getText());
  }

  @Test
  @DisplayName("SC098: the five-argument constructor refuses a null check")
  void nullStillPending_isRefused() {
    passwordStep();
    PendingSecondFactor pending = SecondFactorLogin.pending().orElseThrow();
    NullPointerException refused = assertThrows(NullPointerException.class,
        () -> new SecurityKeySecondFactor(fixture.ceremonies, pending, proof -> null,
            (factor, code) -> null, null));
    assertEquals("stillPending must not be null", refused.getMessage());
  }

  /** A login view whose pending second factor expires after one second (SC098). */
  @Route("test/sc098-short-login")
  public static class ShortLoginView extends TestViews.KeyLoginView {
    @Override
    protected Duration secondFactorTimeout() {
      return Duration.ofSeconds(1);
    }
  }

  @Test
  @DisplayName("a session that holds no subject never reaches the key: the view returns to the login")
  void withoutPendingLogin_noCeremony() {
    UI.getCurrent().navigate(TestViews.KeySecondFactorView.class);
    assertTrue(UI.getCurrent().getCurrentView() instanceof TestViews.KeyLoginView);
    assertTrue($view(Button.class).all().stream()
        .noneMatch(button -> SecurityKeySecondFactor.BTN_USE_KEY_ID.equals(button.getId().orElse(null))));
  }
}
