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
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.ProofUse;
import eu.jsentinel.jcustos.audit.SecurityKeyRequirementUnmet;
import eu.jsentinel.jcustos.audit.SecurityKeySignInSucceeded;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.SecondFactorLogin;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.SignInPathPolicies;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.Optional;
import java.util.function.Function;

import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.PASSWORD;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answer;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.answerWithKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.bridgeCall;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.newKey;
import static eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyFixture.optionsOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4b acceptance, passwordless (00.86.00; Architecture-WebAuthn 5.3, 6.7, 6.10, 7.1): the
 * passkey button of {@link SecurityKeyLoginSupport} on a real {@link LoginView} signs in with a
 * discoverable key only - browserless, through the {@link WebAuthnBridge} and the operational
 * entry point {@code DefaultWebAuthnCeremonyService}, with the JSON of an emulated authenticator
 * (webauthn4j-test) as the browser's answer. No mocks.
 */
@DisplayName("S4b - passwordless sign-in with a passkey (browserless, emulator JSON)")
class SecurityKeyLoginSupportBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();
  private SecurityKeyFixture fixture;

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
    useFixture(new SecurityKeyFixture());
    TestViews.subjects = (tenant, subject) -> Optional.of(subject.value());
  }

  private void useFixture(SecurityKeyFixture newFixture) {
    fixture = newFixture;
    TestViews.fixture = newFixture;
  }

  @AfterEach
  void cleanUp() {
    TestViews.subjects = (tenant, subject) -> Optional.of(subject.value());
    TestViews.whileRotating = () -> { };
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private TestViews.KeyLoginView loginView() {
    TestViews.KeyLoginView view = navigate(TestViews.KeyLoginView.class);
    audit.clear();
    return view;
  }

  private PendingJavaScriptInvocation passkey() {
    test($view(Button.class).id(SecurityKeyLoginSupport.BTN_PASSKEY_ID)).click();
    return bridgeCall();
  }

  private static Optional<String> boundSubject() {
    return SubjectStores.subjectStore().currentSubject(String.class);
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  private String message() {
    Span span = $view(Span.class).id(SecurityKeyLoginSupport.MESSAGE_ID);
    return span.isVisible() ? span.getText() : "";
  }

  @Test
  @DisplayName("the passkey names the account: bound, id rotated, key proof recorded, application reached")
  void passkey_signsIn() {
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.KeyLoginView view = loginView();
    String before = liveId();

    PendingJavaScriptInvocation call = passkey();
    assertFalse(optionsOf(call).contains("\"allowCredentials\":[{"),
        "an anonymous sign-in names no key (Architecture 6.7)");
    answerWithKey(call, bobKey);

    assertTrue(view.navigated);
    assertEquals(Optional.of("bob"), boundSubject());
    String after = liveId();
    assertNotEquals(before, after, "the session id rotated after the sign-in");
    assertEquals(java.util.List.of(before, after), view.rotations);
    AuthenticationAssurance assurance = assurances
        .find(VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow())
        .orElseThrow();
    AuthenticationProof proof = assurance.proof(ProofMethod.SECURITY_KEY).orElseThrow();
    assertTrue(proof.userVerified(), "a passwordless sign-in always verifies the user");
    assertTrue(assurance.proof(ProofMethod.PASSWORD).isEmpty(), "no password was given");
    SecurityKeySignInSucceeded succeeded = audit.single(SecurityKeySignInSucceeded.class);
    assertEquals(ProofUse.PASSWORDLESS, succeeded.use());
    assertEquals(SessionRef.of(before), succeeded.sessionRef(),
        "Architecture 6.9: the SessionRef of the HTTP session id, as the rotation audits it");
    assertTrue(audit.events().stream().filter(SessionInvalidated.class::isInstance)
            .map(SessionInvalidated.class::cast)
            .anyMatch(retired -> succeeded.sessionRef().equals(retired.sessionId())),
        "the SIEM can join the key sign-in to the rotation of its session: " + audit.events());
    assertEquals(Optional.empty(), view.passkey.lastRefusal());
  }

  @Test
  @DisplayName("an account whose rule allows the second factor only cannot sign in without a password")
  void secondFactorOnlyRule_refusesPasswordless() {
    EmulatedBrowser aliceKey = newKey();
    fixture.register("alice", aliceKey); // discoverable, registered under the optional rule
    fixture.grant("alice", SecurityKeyFixture.EDITOR);
    TestViews.KeyLoginView view = loginView();

    answerWithKey(passkey(), aliceKey);

    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
    assertEquals(SecurityKeyMessages.REJECTED.fallback(), message());
    assertEquals(Optional.of(new CeremonyError.KeyClassRejected().code()), view.passkey.lastRefusal());
    assertEquals(SecurityKeyRequirementUnmet.Reason.MODE_NOT_ALLOWED,
        audit.single(SecurityKeyRequirementUnmet.class).reason());
  }

  @Test
  @DisplayName("an account the application does not know is not signed in, and the refusal is audited")
  void unknownSubject_isUndone() {
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.subjects = (tenant, subject) -> Optional.empty();
    TestViews.KeyLoginView view = loginView();

    answerWithKey(passkey(), bobKey);

    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
    assertEquals(Optional.of(SecurityKeyLoginSupport.SUBJECT_UNKNOWN), view.passkey.lastRefusal());
    assertTrue(audit.single(LoginFailed.class).reason().contains(SecurityKeyLoginSupport.SUBJECT_UNKNOWN));
  }

  @Test
  @DisplayName("a lookup that answers with another account's subject binds nothing (CWE-287)")
  void lookupOfAnotherAccount_isUndone() {
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.subjects = (tenant, subject) -> Optional.of("mallory");
    TestViews.KeyLoginView view = loginView();

    answerWithKey(passkey(), bobKey);

    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
    assertEquals(Optional.of(SecurityKeyLoginSupport.BINDING_FAILED), view.passkey.lastRefusal());
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty());
    assertEquals(java.util.List.of(LoginView.REASON_LOGIN_NOT_CONFIRMED), invalidations(),
        "as LoginView undoes a bound login, the whole session is ended");
    assertTrue(audit.single(LoginFailed.class).reason().contains(SecurityKeyLoginSupport.BINDING_FAILED));
  }

  @Test
  @DisplayName("SC020: a version raised after the key proved the account is drift the first request finds")
  void versionRaisedBeforeTheSnapshot_isDrift() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosVersionKey bob = new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("bob"));
    JCustosServiceResolver.setJCustosVersionStore(versions);
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.KeyLoginView view = loginView();
    // a password reset or a revoked role that lands while the session id rotates
    TestViews.whileRotating = () -> versions.increment(bob);

    answerWithKey(passkey(), bobKey);

    assertTrue(view.navigated);
    assertEquals(new JCustosVersion(1L), versions.current(bob));
    VaadinJCustosVersionContext.Snapshot snapshot =
        VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).orElseThrow();
    assertEquals(JCustosVersion.INITIAL, snapshot.snapshot(),
        "the snapshot is the version read when the key proved the account");
    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.SessionStale.class,
        new JCustosVersionEnforcer(versions, new RecordingAuditSink())
            .enforce(snapshot.subjectId(), snapshot.tenant(), snapshot.snapshot(), "sid", "/app"),
        "the first request of the new session ends it");
  }

  @Test
  @DisplayName("SC020: without a change the snapshot is the version of the key proof and passes")
  void versionUnchanged_snapshotIsTheProofVersion() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosVersionKey bob = new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("bob"));
    versions.increment(bob);
    JCustosServiceResolver.setJCustosVersionStore(versions);
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.KeyLoginView view = loginView();

    answerWithKey(passkey(), bobKey);

    assertTrue(view.navigated);
    VaadinJCustosVersionContext.Snapshot snapshot =
        VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).orElseThrow();
    assertEquals(new JCustosVersion(1L), snapshot.snapshot());
    assertInstanceOf(JCustosVersionEnforcer.EnforcementOutcome.Continue.class,
        new JCustosVersionEnforcer(versions, new RecordingAuditSink())
            .enforce(snapshot.subjectId(), snapshot.tenant(), snapshot.snapshot(), "sid", "/app"));
  }

  @Test
  @DisplayName("XR09-2: a session id that cannot rotate after the passkey ends the session")
  void rotationFailure_endsTheSession() {
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.KeyLoginView view = loginView();
    PendingJavaScriptInvocation call = passkey();
    VaadinRequest request = VaadinRequest.getCurrent();
    // no request is bound: there is nothing whose session id could be changed
    CurrentInstance.set(VaadinRequest.class, null);
    try {
      answerWithKey(call, bobKey);
    } finally {
      CurrentInstance.set(VaadinRequest.class, request);
    }

    assertFalse(view.navigated);
    assertEquals(Optional.of(SecurityKeyLoginSupport.ROTATION_FAILED), view.passkey.lastRefusal());
    assertEquals(java.util.List.of(LoginSessionRotation.REASON_ROTATION_FAILED), invalidations());
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty(), "no proof of the key stays");
  }

  @Test
  @DisplayName("SL212: a snapshot that cannot be recorded after the passkey refuses the sign-in and ends the session")
  void snapshotCaptureFailure_endsTheSession() {
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.KeyLoginView view = loginView();
    // the directory behind the resolver goes away while the session id rotates
    TestViews.whileRotating = () -> JCustosServiceResolver.setSubjectIdResolver(
        (SubjectIdResolver<String>) subject -> {
          throw new IllegalStateException("directory unavailable for " + subject);
        });

    answerWithKey(passkey(), bobKey);

    assertFalse(view.navigated, "until 00.87.00 the sign-in completed without a snapshot");
    assertEquals(Optional.of(SecurityKeyLoginSupport.SNAPSHOT_CAPTURE_FAILED), view.passkey.lastRefusal());
    assertTrue(invalidations().contains(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED),
        invalidations().toString());
    assertTrue(VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).isEmpty());
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty(), "no proof of the key stays");
  }

  @Test
  @DisplayName("SC057: a resolver without a tenant at the snapshot refuses the sign-in: no snapshot under DEFAULT")
  void nullTenant_endsTheSession() {
    assertBrokenTenantEndsTheSession(subject -> null);
  }

  @Test
  @DisplayName("SC057: a resolver whose tenantFor throws at the snapshot refuses the sign-in and ends the session")
  void throwingTenantFor_endsTheSession() {
    assertBrokenTenantEndsTheSession(subject -> {
      throw new IllegalStateException("tenant directory failed for " + subject);
    });
  }

  /**
   * SC057: the tenant goes missing while the session id rotates, after the passkey was verified
   * and before the snapshot is recorded - the snapshot path of {@link LoginSessionRotation#afterLogin}
   * that {@code LoginView} shares.
   */
  private void assertBrokenTenantEndsTheSession(Function<String, TenantId> brokenTenant) {
    JCustosServiceResolver.setJCustosVersionStore(new InMemoryJCustosVersionStore());
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.KeyLoginView view = loginView();
    TestViews.whileRotating = () -> JCustosServiceResolver.setSubjectIdResolver(
        new SubjectIdResolver<String>() {
          @Override public SubjectId resolve(String subject) { return SubjectId.of(subject); }
          @Override public TenantId tenantFor(String subject) { return brokenTenant.apply(subject); }
        });

    answerWithKey(passkey(), bobKey);

    assertFalse(view.navigated, "until 00.87.00 a missing tenant was filed under TenantId.DEFAULT");
    assertEquals(Optional.of(SecurityKeyLoginSupport.SNAPSHOT_CAPTURE_FAILED), view.passkey.lastRefusal());
    assertTrue(invalidations().contains(LoginSessionRotation.REASON_SNAPSHOT_CAPTURE_FAILED),
        invalidations().toString());
    assertTrue(VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).isEmpty(),
        "no snapshot that a bump of (DEFAULT, bob) could decide");
    assertTrue(VaadinAuthenticationAssurance.current().isEmpty(), "no proof of the key stays");
  }

  private java.util.List<String> invalidations() {
    return audit.events().stream().filter(SessionInvalidated.class::isInstance)
        .map(event -> ((SessionInvalidated) event).reason()).toList();
  }

  @Test
  @DisplayName("a key nobody registered gets the same generic message as every other refusal")
  void unknownKey_isRefusedGenerically() {
    EmulatedBrowser stranger = newKey();
    fixture.register("carol", stranger);
    fixture.credentials.removeAllFor(eu.jsentinel.jcustos.authorization.api.tenant.TenantId.DEFAULT,
        SubjectId.of("carol"), SecurityKeyFixture.RP_ID);
    TestViews.KeyLoginView view = loginView();

    answerWithKey(passkey(), stranger);

    assertFalse(view.navigated);
    assertEquals(SecurityKeyMessages.REJECTED.fallback(), message());
    assertEquals(Optional.of(new CeremonyError.CredentialUnknown().code()), view.passkey.lastRefusal());
  }

  @Test
  @DisplayName("an account the sign-in gate locks cannot sign in with its passkey")
  void lockedAccount_isRefused() {
    useFixture(new SecurityKeyFixture(SignInPathPolicies.builder(new InMemoryLoginAttemptPolicy())
        .signInGate((tenant, subject) -> !subject.value().equals("bob")).build()));
    EmulatedBrowser bobKey = newKey();
    fixture.register("bob", bobKey);
    TestViews.KeyLoginView view = loginView();

    answerWithKey(passkey(), bobKey);

    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
    assertEquals(Optional.of(new CeremonyError.AccountRefused().code()), view.passkey.lastRefusal());
  }

  @Test
  @DisplayName("a passkey sign-in replaces a login that waits for its second factor")
  void pendingPasswordLogin_isReplaced() {
    EmulatedBrowser aliceKey = newKey();
    EmulatedBrowser bobKey = newKey();
    fixture.grant("alice", SecurityKeyFixture.EDITOR);
    fixture.register("alice", aliceKey);
    fixture.register("bob", bobKey);
    navigate(TestViews.KeyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("alice");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(PASSWORD);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertTrue(SecondFactorLogin.pending().isPresent());
    TestViews.KeyLoginView view = navigate(TestViews.KeyLoginView.class);

    answerWithKey(passkey(), bobKey);

    assertTrue(view.navigated);
    assertEquals(Optional.of("bob"), boundSubject());
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("cancelled, unsupported and insecure context: own messages, nothing bound")
  void browserOutcomes() {
    TestViews.KeyLoginView view = loginView();
    answer(passkey(), WebAuthnClientOutcome.ERROR_PREFIX + "cancelled");
    assertEquals(SecurityKeyMessages.CANCELLED.fallback(), message());
    answer(passkey(), WebAuthnClientOutcome.ERROR_PREFIX + "unsupported");
    assertEquals(SecurityKeyMessages.UNSUPPORTED.fallback(), message());
    answer(passkey(), WebAuthnClientOutcome.ERROR_PREFIX + "insecure-context");
    assertEquals(SecurityKeyMessages.INSECURE_CONTEXT.fallback(), message());
    answer(passkey(), "garbage");
    assertEquals(SecurityKeyMessages.REJECTED.fallback(), message());
    assertFalse(view.navigated);
    assertEquals(Optional.empty(), boundSubject());
  }

  @Test
  @DisplayName("the button and the messages follow the locale")
  void germanTexts() {
    loginView();
    UI.getCurrent().setLocale(Locale.GERMAN);
    assertEquals("Mit Passkey anmelden",
        $view(Button.class).id(SecurityKeyLoginSupport.BTN_PASSKEY_ID).getText());
    answer(passkey(), WebAuthnClientOutcome.ERROR_PREFIX + "unsupported");
    assertEquals("Dieser Browser unterstützt keine Sicherheitsschlüssel.", message());
    UI.getCurrent().setLocale(Locale.ENGLISH);
    assertEquals(SecurityKeyMessages.UNSUPPORTED.fallback(), message());
  }
}
