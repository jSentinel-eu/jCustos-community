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
package eu.jsentinel.jcustos.authorization;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.InMemoryTotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.TotpVerifier;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.requirement.StoreSecondFactorInventorySource;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S4a acceptance (00.86.00, Architecture-WebAuthn 5.2, 7.1; CWE-287, CWE-384): the neutral hook
 * {@link LoginView#afterCredentialsVerified()}.
 * <ul>
 *   <li>Without a second factor the login behaves as before: subject bound, session id rotated,
 *       {@code navigateToApp()} called.</li>
 *   <li>With a rule that asks for a second factor no subject is bound, no id rotated and the
 *       application not reached before the second factor; the second-factor view completes the
 *       login.</li>
 * </ul>
 *
 * <p>Browserless with real routes, the Vaadin subject store, the real login-attempt protocol of
 * the view, the real {@link SecurityKeyPolicyEvaluator} and the real assurance store; the
 * second-factor component of the fixture stands in for the factor adapters of S4b/T4. No mocks.
 */
@DisplayName("S4a - LoginView: neutral hook after the credential check")
class LoginViewSecondFactorBrowserlessTest extends BrowserlessTest {

  static final String PASSWORD = "correct horse battery";
  static final String CONFIRM_TOTP_ID = "test-confirm-totp";
  static final String CONFIRM_KEY_ID = "test-confirm-key";
  static final LoginContinuation ALL_FACTORS = LoginContinuation.secondFactor(
      TestSecondFactorView.class,
      Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE));

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final InMemoryAuthenticationAssuranceStore assurances =
      new InMemoryAuthenticationAssuranceStore();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    TwoFactorLoginView.answer = null;
    TwoFactorLoginView.timeout = SecondFactorLogin.DEFAULT_TIMEOUT;
    TwoFactorLoginView.bindsSubject = true;
    TestSecondFactorView.refreshAnswer = true;
    VersionRaisingLoginView.versions = null;
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private void submit(String username, String password) {
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
  }

  /** As {@link #submit}, with the server-side click, for a login that ends the session. */
  private void submitEndingTheSession(String username, String password) {
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue(username);
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue(password);
    $view(Button.class).id(LoginView.BTN_LOGIN_ID).click();
  }

  private static Optional<String> boundSubject() {
    return SubjectStores.subjectStore().currentSubject(String.class);
  }

  private static String liveId() {
    return VaadinSession.getCurrent().getSession().getId();
  }

  private List<String> invalidations() {
    return audit.events().stream().filter(SessionInvalidated.class::isInstance)
        .map(e -> ((SessionInvalidated) e).reason()).toList();
  }

  private List<String> loginFailures() {
    return audit.events().stream().filter(LoginFailed.class::isInstance)
        .map(e -> ((LoginFailed) e).reason()).toList();
  }

  // ── without a second factor: unchanged ──

  @Test
  @DisplayName("a view without the hook logs in as before: bound, rotated, navigateToApp")
  void withoutHook_behaviourIsUnchanged() {
    RecordingPolicy policy = new RecordingPolicy();
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    PlainLoginView view = navigate(PlainLoginView.class);
    String before = liveId();

    submit("alice", PASSWORD);

    assertTrue(view.navigated);
    assertEquals(Optional.of("alice"), boundSubject());
    assertNotEquals(before, liveId());
    assertEquals(1, invalidations().size(), "one rotation after the login: " + invalidations());
    assertEquals(List.of("beforeAttempt", "confirmSuccess"), policy.calls);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("a hook answering Complete logs in as before")
  void completeAnswer_behaviourIsUnchanged() {
    TwoFactorLoginView.answer = LoginContinuation.complete();
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);
    String before = liveId();

    submit("alice", PASSWORD);

    assertEquals(1, view.hookCalls);
    assertTrue(view.navigated);
    assertEquals(Optional.of("alice"), boundSubject());
    assertNotEquals(before, liveId());
  }

  @Test
  @DisplayName("wrong credentials never reach the hook")
  void wrongCredentials_doNotReachTheHook() {
    TwoFactorLoginView.answer = ALL_FACTORS;
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);

    submit("alice", "wrong");

    assertEquals(0, view.hookCalls);
    assertEquals(1, view.failedReactions);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("with an assurance store a completed login records its password proof; without one nothing changes")
  void completedLogin_recordsThePassword() {
    VaadinAuthenticationAssurance.useStore(assurances);
    navigate(PlainLoginView.class);

    submit("alice", PASSWORD);

    AuthenticationAssurance assurance =
        assurances.find(SessionId.of(SessionRef.of(liveId()))).orElseThrow();
    assertTrue(assurance.proof(ProofMethod.PASSWORD).isPresent());
    assertTrue(assurance.proof(ProofMethod.TOTP).isEmpty());
  }

  @Test
  @DisplayName("a refused login removes the assurance the session held (S5a hand-over, Architecture 6.10)")
  void refusedLogin_forgetsTheAssurance() {
    VaadinAuthenticationAssurance.useStore(assurances);
    navigate(PlainLoginView.class);
    submit("alice", PASSWORD);
    String aliceSession = liveId();
    assertTrue(assurances.find(SessionId.of(SessionRef.of(aliceSession))).isPresent());

    TwoFactorLoginView.answer = LoginContinuation.refused("test/refused");
    navigate(TwoFactorLoginView.class);
    submitEndingTheSession("bob", PASSWORD);

    assertEquals(Optional.empty(), assurances.find(SessionId.of(SessionRef.of(aliceSession))),
        "no proof of the earlier login survives the refused one");
  }

  // ── with a second factor: no binding before it ──

  @Test
  @DisplayName("with a rule: no subject, no rotation, no navigateToApp before the second factor - the second-factor view is shown")
  void secondFactorRequired_bindsNothing() {
    VaadinAuthenticationAssurance.useStore(assurances);
    RecordingPolicy policy = new RecordingPolicy();
    JCustosServiceResolver.setLoginAttemptPolicy(policy);
    TwoFactorLoginView.answer = ALL_FACTORS;
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);
    String before = liveId();

    submit("alice", PASSWORD);

    assertTrue(view.subjectBoundDuringHook, "the hook sees the subject the check bound");
    assertTrue(boundSubject().isEmpty(), "no subject may be bound before the second factor");
    assertTrue(CurrentSubject.current().isEmpty());
    assertFalse(view.navigated, "the application must not be reached before the second factor");
    assertEquals(before, liveId(), "the session id rotates only after the second factor");
    assertTrue(invalidations().isEmpty(), "the post-login sequence has not run");
    assertEquals(Optional.empty(), assurances.find(SessionId.of(SessionRef.of(before))),
        "no proof is recorded before the second factor");
    assertEquals(List.of("beforeAttempt", "confirmSuccess"), policy.calls,
        "the password path is confirmed; its attempt is over");
    TestSecondFactorView secondFactor =
        assertInstanceOf(TestSecondFactorView.class, getCurrentView());
    PendingSecondFactor pending = secondFactor.pendingLogin().orElseThrow();
    assertEquals("alice", pending.username());
    assertEquals(SubjectId.of("alice"), pending.subject());
    assertEquals(Set.of(ProofMethod.SECURITY_KEY, ProofMethod.TOTP, ProofMethod.RECOVERY_CODE),
        pending.factors());
    assertEquals("", view.password(), "the password does not stay in the field");
  }

  @Test
  @DisplayName("the second factor completes the login: bound, rotated once, both proofs recorded, navigateToApp of the second-factor view")
  void secondFactor_completesTheLogin() {
    VaadinAuthenticationAssurance.useStore(assurances);
    TwoFactorLoginView.answer = ALL_FACTORS;
    TwoFactorLoginView login = navigate(TwoFactorLoginView.class);
    submit("alice", PASSWORD);
    String before = liveId();
    TestSecondFactorView secondFactor = (TestSecondFactorView) getCurrentView();
    secondFactor.selectFactor(ProofMethod.TOTP);

    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertTrue(secondFactor.navigated);
    assertFalse(login.navigated, "the login view's navigateToApp is not involved");
    assertEquals(Optional.of("alice"), boundSubject());
    assertNotEquals(before, liveId());
    assertEquals(List.of(before, liveId()), secondFactor.rotations);
    assertEquals(1, invalidations().size(), "one rotation after the login: " + invalidations());
    AuthenticationAssurance assurance =
        assurances.find(SessionId.of(SessionRef.of(liveId()))).orElseThrow();
    assertTrue(assurance.proof(ProofMethod.PASSWORD).isPresent());
    assertTrue(assurance.proof(ProofMethod.TOTP).isPresent());
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("the account's rule decides: forAccount asks alice (EDITOR, TOTP enrolled) for a second factor and lets bob (no rule) in")
  void forAccount_withTheRealEvaluator() {
    TwoFactorLoginView.answer = null; // the fixture asks the evaluator
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);

    submit("alice", PASSWORD);
    assertTrue(boundSubject().isEmpty());
    PendingSecondFactor pending =
        ((TestSecondFactorView) getCurrentView()).pendingLogin().orElseThrow();
    assertEquals(Set.of(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE), pending.factors());

    SecondFactorLogin.abandon();
    view = navigate(TwoFactorLoginView.class);
    submit("bob", PASSWORD);

    assertTrue(view.navigated);
    assertEquals(Optional.of("bob"), boundSubject());
  }

  @Test
  @DisplayName("SC001: carol (TOTP enrolled) received a hardware role - the password alone does not log her in")
  void forAccount_heldFactorTheRuleDoesNotAccept_refuses() {
    VaadinAuthenticationAssurance.useStore(assurances);
    TwoFactorLoginView.answer = null; // the fixture asks the evaluator and the real stores
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);
    String before = liveId();

    submitEndingTheSession("carol", PASSWORD);

    assertFalse(view.navigated, "the application must not be reached with the password alone");
    assertTrue(boundSubject().isEmpty(), "no subject may stay bound");
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertEquals(Optional.empty(), assurances.find(SessionId.of(SessionRef.of(before))),
        "no password proof is recorded for the refused login");
    assertEquals(1, view.failedReactions);
    assertEquals(List.of(LoginView.REASON_REFUSED_AFTER_CHECK_PREFIX
        + LoginContinuation.HELD_FACTOR_NOT_ACCEPTED), loginFailures());
  }

  @Test
  @DisplayName("SC001: dave (no factor) with the same hardware role still logs in to enrol")
  void forAccount_withoutAnyFactor_completesForEnrolment() {
    TwoFactorLoginView.answer = null;
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);

    submit("dave", PASSWORD);

    assertTrue(view.navigated);
    assertEquals(Optional.of("dave"), boundSubject());
  }

  // ── refusals: fail closed ──

  @Test
  @DisplayName("Refused: the login is undone, the session ended, reactOnFailedLogin called")
  void refused_undoesTheLogin() {
    TwoFactorLoginView.answer = LoginContinuation.refused("webauthn/policy-conflict");
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);

    submitEndingTheSession("alice", PASSWORD);

    assertTrue(boundSubject().isEmpty());
    assertFalse(view.navigated);
    assertEquals(1, view.failedReactions);
    assertEquals(List.of(LoginView.REASON_REFUSED_AFTER_CHECK_PREFIX
        + "webauthn/policy-conflict"),
        loginFailures());
    assertEquals(List.of(LoginView.REASON_LOGIN_NOT_CONFIRMED), invalidations());
  }

  @Test
  @DisplayName("a hook that throws refuses the login")
  void throwingHook_refuses() {
    TwoFactorLoginView.answer = null;
    TwoFactorLoginView view = navigate(ThrowingHookLoginView.class);

    submitEndingTheSession("alice", PASSWORD);

    assertTrue(boundSubject().isEmpty());
    assertFalse(view.navigated);
    assertEquals(1, view.failedReactions);
    assertEquals(List.of(LoginView.REASON_REFUSED_AFTER_CHECK_PREFIX
        + LoginContinuation.CONTINUATION_FAILED), loginFailures());
  }

  @Test
  @DisplayName("a hook that answers null refuses the login")
  void nullHook_refuses() {
    NullHookLoginView view = navigate(NullHookLoginView.class);

    submitEndingTheSession("alice", PASSWORD);

    assertTrue(boundSubject().isEmpty());
    assertFalse(view.navigated);
    assertEquals(1, view.failedReactions);
  }

  @Test
  @DisplayName("a second factor for a check that bound no subject refuses the login")
  void secondFactorWithoutSubject_refuses() {
    TwoFactorLoginView.answer = LoginContinuation.secondFactor(TestSecondFactorView.class,
        Set.of(ProofMethod.TOTP));
    TwoFactorLoginView.bindsSubject = false;
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);

    submitEndingTheSession("alice", PASSWORD);

    assertFalse(view.navigated);
    assertEquals(1, view.failedReactions);
    assertEquals(List.of(LoginView.REASON_REFUSED_AFTER_CHECK_PREFIX
        + SecondFactorLogin.NO_SUBJECT), loginFailures());
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("a second-factor timeout beyond MAX_TIMEOUT refuses the login")
  void tooLongTimeout_refuses() {
    TwoFactorLoginView.answer = LoginContinuation.secondFactor(TestSecondFactorView.class,
        Set.of(ProofMethod.TOTP));
    TwoFactorLoginView.timeout = Duration.ofHours(1);
    TwoFactorLoginView view = navigate(TwoFactorLoginView.class);

    submitEndingTheSession("alice", PASSWORD);

    assertTrue(boundSubject().isEmpty());
    assertFalse(view.navigated);
    assertEquals(1, view.failedReactions);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  @Test
  @DisplayName("an Error of the hook undoes the login before it propagates: nothing stays bound on the pre-login id")
  void hookError_undoesTheLoginAndPropagates() {
    ErrorHookLoginView view = navigate(ErrorHookLoginView.class);

    assertThrows(NoClassDefFoundError.class,
        () -> submitEndingTheSession("alice", PASSWORD));

    assertTrue(boundSubject().isEmpty());
    assertFalse(view.navigated);
    assertEquals(List.of(LoginView.REASON_REFUSED_AFTER_CHECK_PREFIX
        + LoginContinuation.CONTINUATION_FAILED), loginFailures());
    assertEquals(List.of(LoginView.REASON_LOGIN_NOT_CONFIRMED), invalidations());
  }

  @Test
  @DisplayName("a second-factor view that cannot be shown: LoginFailed audited, session ended, a throwing reaction does not escape")
  void navigationFailure_refusesLikeARefusal() {
    TwoFactorLoginView.answer = ALL_FACTORS;
    NavigationFailingLoginView view = navigate(NavigationFailingLoginView.class);

    submitEndingTheSession("alice", PASSWORD);

    assertTrue(boundSubject().isEmpty());
    assertFalse(view.navigated);
    assertEquals(1, view.failedReactions);
    assertEquals(List.of(LoginView.REASON_REFUSED_AFTER_CHECK_PREFIX
        + LoginContinuation.SECOND_FACTOR_VIEW_FAILED), loginFailures());
    assertEquals(List.of(LoginView.REASON_LOGIN_NOT_CONFIRMED), invalidations());
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
  }

  // ── fixtures ──

  // ── SC020: the security version is bound at the password step ──

  @Test
  @DisplayName("SC020 a version raised after the credential check refuses the second factor: nothing bound, no navigation")
  void versionRaisedAfterTheCheck_refusesTheSecondFactor() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versions);
    VersionRaisingLoginView.versions = versions;
    TwoFactorLoginView.answer = ALL_FACTORS;
    navigate(VersionRaisingLoginView.class);
    submit("alice", PASSWORD);
    String before = liveId();
    TestSecondFactorView secondFactor = (TestSecondFactorView) getCurrentView();
    secondFactor.selectFactor(ProofMethod.TOTP);

    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertEquals(List.of(SecondFactorLogin.CREDENTIAL_CHANGED), secondFactor.refusals);
    assertFalse(secondFactor.navigated, "the application must not be reached");
    assertTrue(boundSubject().isEmpty(), "nothing may be bound");
    assertEquals(before, liveId(), "no rotation");
  }

  @Test
  @DisplayName("SC020 a password reset while the second factor is pending refuses it end to end")
  void passwordResetWhilePending_refusesTheSecondFactor() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versions);
    TwoFactorLoginView.answer = ALL_FACTORS;
    navigate(TwoFactorLoginView.class);
    submit("alice", PASSWORD);
    TestSecondFactorView secondFactor = (TestSecondFactorView) getCurrentView();
    secondFactor.selectFactor(ProofMethod.TOTP);

    RevokingCredentialChangeListener.builder().versionStore(versions).build()
        .credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET, Instant.now());
    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertEquals(List.of(SecondFactorLogin.CREDENTIAL_CHANGED), secondFactor.refusals);
    assertFalse(secondFactor.navigated);
    assertTrue(boundSubject().isEmpty());
  }

  @Test
  @DisplayName("SC020 control: without a change the second factor completes and the snapshot is the version of the password step")
  void withoutChange_snapshotIsTheVersionOfThePasswordStep() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    versions.increment(new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of("alice")));
    JCustosServiceResolver.setJCustosVersionStore(versions);
    TwoFactorLoginView.answer = ALL_FACTORS;
    navigate(TwoFactorLoginView.class);
    submit("alice", PASSWORD);
    TestSecondFactorView secondFactor = (TestSecondFactorView) getCurrentView();
    secondFactor.selectFactor(ProofMethod.TOTP);

    test($view(Button.class).id(CONFIRM_TOTP_ID)).click();

    assertTrue(secondFactor.navigated, String.valueOf(secondFactor.refusals));
    assertEquals(new JCustosVersion(1),
        VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).orElseThrow().snapshot());
  }

  @Test
  @DisplayName("SC020 refreshBoundSubject answering false ends the session instead of entering the application")
  void refreshRefused_endsTheSession() {
    TestSecondFactorView.refreshAnswer = false;
    TwoFactorLoginView.answer = ALL_FACTORS;
    navigate(TwoFactorLoginView.class);
    submit("alice", PASSWORD);
    TestSecondFactorView secondFactor = (TestSecondFactorView) getCurrentView();
    secondFactor.selectFactor(ProofMethod.TOTP);

    $view(Button.class).id(CONFIRM_TOTP_ID).click();

    assertFalse(secondFactor.navigated, "the application must not be reached");
    assertEquals(List.of(SecondFactorView.SUBJECT_REFRESH_REFUSED), secondFactor.refusals);
    assertTrue(invalidations().contains(SecondFactorView.REASON_REFRESH_REFUSED), invalidations().toString());
  }

  /** SC020: a view whose hook raises the security version - a reset right after the check. */
  @Route("test/sc020-raising-login")
  public static class VersionRaisingLoginView extends TwoFactorLoginView {
    static InMemoryJCustosVersionStore versions;

    @Override protected LoginContinuation afterCredentialsVerified() {
      versions.increment(new JCustosVersionKey(TenantId.DEFAULT, SubjectId.of(username())));
      return super.afterCredentialsVerified();
    }
  }

  /** A view written before 00.86.00: no hook. */
  @Route("test/s4a-plain-login")
  public static class PlainLoginView extends LoginView {
    boolean navigated;

    @Override public boolean checkCredentials() {
      boolean ok = PASSWORD.equals(password());
      if (ok) {
        SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      }
      return ok;
    }

    @Override public void navigateToApp() {
      navigated = true;
    }

    @Override public void reactOnFailedLogin() {
      // not counted here
    }
  }

  /**
   * A view with the hook. Without a fixed {@link #answer} it asks the real evaluator and the
   * real stores: alice holds EDITOR (second factor required) and an active TOTP credential, bob
   * holds no role, carol holds ADMIN (hardware requirement) and an active TOTP credential, dave
   * holds ADMIN and no factor. {@link ThrowingHookLoginView} throws instead.
   */
  @Route("test/s4a-login")
  public static class TwoFactorLoginView extends LoginView {
    static LoginContinuation answer;
    static Duration timeout = SecondFactorLogin.DEFAULT_TIMEOUT;
    static boolean bindsSubject = true;

    private static final RoleName EDITOR = new RoleName("EDITOR");
    private static final RoleName ADMIN = new RoleName("ADMIN");
    private static final UUID NITROKEY = UUID.fromString("ec99db19-cd1f-4c06-a2a9-940f17a6a30b");
    private static final SecurityKeyPolicyEvaluator EVALUATOR = SecurityKeyPolicyEvaluator.of(
        SecurityKeyPolicy.of(List.of(RoleSecurityKeyRule.requiredSecondFactor(EDITOR),
            RoleSecurityKeyRule.required(ADMIN, Set.of(NITROKEY)))));
    private static final Map<String, Set<RoleName>> ROLES = Map.of("alice", Set.of(EDITOR),
        "bob", Set.of(), "carol", Set.of(ADMIN), "dave", Set.of(ADMIN));
    private static final InMemoryTotpCredentialStore TOTP = new InMemoryTotpCredentialStore();
    private static final StoreSecondFactorInventorySource INVENTORY =
        new StoreSecondFactorInventorySource(new InMemoryWebAuthnCredentialStore(),
            "login.example.test", TOTP);

    static {
      activateTotp("alice");
      activateTotp("carol");
    }

    /** An active TOTP credential; only its existence counts, the sealed secret is a stand-in. */
    private static void activateTotp(String user) {
      byte[] nonce = new byte[AesGcmTotpSecretCipher.NONCE_BYTES];
      Arrays.fill(nonce, (byte) 7);
      byte[] ciphertext = new byte[36];
      Arrays.fill(ciphertext, (byte) 0x3c);
      TOTP.activate(TotpCredentialRecord.activated(TenantId.DEFAULT, SubjectId.of(user),
          new TotpCredentialId("totp-" + user), TotpParameters.DEFAULT,
          new EncryptedSecret("fixture-key", nonce, ciphertext), TotpVerifier.NO_ACCEPTED_STEP,
          Instant.now())).getOrThrow();
    }

    int hookCalls;
    int failedReactions;
    boolean navigated;
    boolean subjectBoundDuringHook;

    @Override public boolean checkCredentials() {
      boolean ok = PASSWORD.equals(password());
      if (ok && bindsSubject) {
        SubjectStores.subjectStore().setCurrentSubject(username(), String.class);
      }
      return ok;
    }

    @Override protected LoginContinuation afterCredentialsVerified() {
      hookCalls++;
      subjectBoundDuringHook = CurrentSubject.current().isPresent();
      if (answer != null) {
        return answer;
      }
      if (this instanceof ThrowingHookLoginView) {
        throw new IllegalStateException("rule store unreachable");
      }
      String user = username();
      return LoginContinuation.forAccount(EVALUATOR, INVENTORY,
          VaadinAuthenticationAssurance.boundSubject().orElseThrow().tenant(),
          SubjectId.of(user), ROLES.get(user), TestSecondFactorView.class);
    }

    @Override protected Duration secondFactorTimeout() {
      return timeout;
    }

    @Override public void navigateToApp() {
      navigated = true;
    }

    @Override public void reactOnFailedLogin() {
      failedReactions++;
    }
  }

  /** The hook throws. */
  @Route("test/s4a-throwing-login")
  public static class ThrowingHookLoginView extends TwoFactorLoginView {
  }

  /** The hook throws an {@link Error}. */
  @Route("test/s4a-error-login")
  public static class ErrorHookLoginView extends TwoFactorLoginView {
    @Override protected LoginContinuation afterCredentialsVerified() {
      throw new NoClassDefFoundError("simulated linkage failure");
    }
  }

  /** The second-factor view cannot be shown, and the failure reaction cannot render either. */
  @Route("test/s4a-navigation-failing-login")
  public static class NavigationFailingLoginView extends TwoFactorLoginView {
    @Override protected void navigateToSecondFactor(
        LoginContinuation.SecondFactorRequired required) {
      throw new IllegalStateException("route not registered");
    }

    @Override public void reactOnFailedLogin() {
      super.reactOnFailedLogin();
      throw new IllegalStateException("the ended session cannot render");
    }
  }

  /** The hook answers null. */
  @Route("test/s4a-null-login")
  public static class NullHookLoginView extends TwoFactorLoginView {
    @Override protected LoginContinuation afterCredentialsVerified() {
      return null;
    }
  }

  /**
   * The second-factor view of the tests. Its components stand in for the factor adapters of
   * S4b/T4: the buttons complete the login with a proof as a verified factor would. The
   * recovery code has no component here.
   */
  @Route("test/s4a-second-factor")
  public static class TestSecondFactorView extends SecondFactorView {
    static boolean refreshAnswer = true;
    boolean navigated;
    final List<String> rotations = new ArrayList<>();
    final List<String> refusals = new ArrayList<>();

    SubjectId componentAccount;

    @Override protected Optional<Component> factorComponent(ProofMethod factor,
                                                            PendingSecondFactor pending) {
      // an adapter verifies the factor against this account only
      componentAccount = pending.subject();
      return switch (factor) {
        case TOTP -> Optional.of(confirm(CONFIRM_TOTP_ID,
            () -> completeLogin(AuthenticationProof.totp(Instant.now()))));
        case SECURITY_KEY -> Optional.of(confirm(CONFIRM_KEY_ID,
            () -> completeLogin(AuthenticationProof.deviceBoundKey(Instant.now(), true))));
        default -> Optional.empty();
      };
    }

    private static Button confirm(String id, Runnable action) {
      Button button = new Button("confirm", event -> action.run());
      button.setId(id);
      return button;
    }

    void fail() {
      reportFailedFactor(ProofMethod.TOTP, "totp/code-invalid");
    }

    @Override protected Class<? extends Component> loginNavigationTarget() {
      return TwoFactorLoginView.class;
    }

    @Override protected void reactOnSecondFactorRefused(String code) {
      refusals.add(code);
      super.reactOnSecondFactorRefused(code);
    }

    @Override protected boolean refreshBoundSubject() {
      return refreshAnswer;
    }

    @Override protected void onSessionRotated(String previousSessionId, String currentSessionId) {
      rotations.add(previousSessionId);
      rotations.add(currentSessionId);
    }

    @Override public void navigateToApp() {
      navigated = true;
    }
  }

  /** Records the protocol of the password path. */
  private static final class RecordingPolicy implements LoginAttemptPolicy {
    final List<String> calls = new ArrayList<>();

    @Override public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      calls.add("beforeAttempt");
      return LoginAttemptDecision.allowed();
    }

    @Override public void recordSuccess(LoginAttemptContext context) {
      calls.add("recordSuccess");
    }

    @Override public void recordFailure(LoginAttemptContext context) {
      calls.add("recordFailure");
    }

    @Override public LoginAttemptDecision confirmSuccess(LoginAttemptContext context) {
      calls.add("confirmSuccess");
      return LoginAttemptDecision.allowed();
    }

    @Override public void abandonAttempt(LoginAttemptContext context) {
      calls.add("abandonAttempt");
    }
  }
}
