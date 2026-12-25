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
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.audit.TotpVerified;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.LoginViewSecondFactorBrowserlessTest.TwoFactorLoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin.RecoveryCodeSecondFactor;
import eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin.RecoveryCodesTestKit;
import eu.jsentinel.jcustos.credential.change.CredentialChangeListener;
import eu.jsentinel.jcustos.credential.change.RevokingCredentialChangeListener;
import eu.jsentinel.jcustos.credential.propagation.vaadin.VaadinSessionTokenCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.totp.vaadin.TotpSecondFactor;
import eu.jsentinel.jcustos.totp.vaadin.TotpTestKit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00, TOTP concept A.5, A.6): the TOTP factor of the {@link SecondFactorView} -
 * {@link SecondFactorView#totpComponent} completes the login with a code from the app, refuses a
 * wrong code and a replayed one, counts the failures against the pending login and on the TOTP
 * path, refuses an account with a hardware requirement, and switches to the recovery code.
 * Browserless over real routes, the real {@link SecondFactorLogin}, the real TOTP services of
 * {@link TotpTestKit} and the real recovery-code service of {@link RecoveryCodesTestKit}. No
 * mocks.
 */
@DisplayName("T4 - TOTP as second factor")
class TotpSecondFactorBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final Set<ProofMethod> TOTP_OR_RECOVERY =
      Set.of(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE);

  private TotpTestKit kit;
  private RecoveryCodesTestKit recovery;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    kit = new TotpTestKit();
    recovery = new RecoveryCodesTestKit();
    JCustosServiceResolver.setJCustosAuditService(kit.audit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    VaadinAuthenticationAssurance.useStore(kit.assurances);
    // the test classpath carries the REST adapter's token store too, which a Vaadin session
    // cannot clear; a Vaadin application has the Vaadin one (the class failed when run alone)
    JCustosServiceResolver.setTokenCredentialStore(new VaadinSessionTokenCredentialStore());
    TwoFactorLoginView.answer = null;
    TotpTestSecondFactorView.totp = kit.verification;
    TotpTestSecondFactorView.recoveryCodes = recovery.service;
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private static void pendingLogin(Set<ProofMethod> factors) {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    SecondFactorLogin.begin("alice", factors, SecondFactorLogin.DEFAULT_TIMEOUT).getOrThrow();
  }

  /** A pending login that expires one second after it began (RF06). */
  private static PendingSecondFactor shortLivedLogin(Set<ProofMethod> factors) {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    return SecondFactorLogin.begin("alice", factors, Duration.ofSeconds(1)).getOrThrow();
  }

  private static void waitUntilExpired(PendingSecondFactor pending) throws InterruptedException {
    while (!Instant.now().isAfter(pending.expiresAt())) {
      Thread.sleep(20);
    }
  }

  private long lastAcceptedStep() {
    return kit.credentials.find(TenantId.DEFAULT, ALICE).orElseThrow().lastAcceptedStep();
  }

  private TotpTestSecondFactorView open() {
    UI.getCurrent().navigate(TotpTestSecondFactorView.class);
    return assertInstanceOf(TotpTestSecondFactorView.class, getCurrentView());
  }

  private void enter(String code) {
    test($view(TextField.class).id(TotpSecondFactor.TF_CODE_ID)).setValue(code);
    test($view(Button.class).id(TotpSecondFactor.BTN_CONFIRM_ID)).click();
  }

  private String message() {
    return $view(Span.class).id(TotpSecondFactor.MESSAGE_ID).getText();
  }

  private boolean visible(String id) {
    return !$view(Component.class).withId(id).all().isEmpty();
  }

  @Test
  @DisplayName("sign-in: a code from the app completes the login with {PASSWORD, TOTP}")
  void codeCompletesTheLogin() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();
    assertEquals(Optional.of(ProofMethod.TOTP), view.selectedFactor());

    enter(app.code(kit.clock.instant()));

    assertTrue(view.navigated);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
    assertEquals(1, kit.audit.all(TotpVerified.class).size());
    assertTrue(VaadinAuthenticationAssurance.current().orElseThrow()
        .proof(ProofMethod.TOTP).isPresent(), "the TOTP proof is recorded");
    assertTrue(VaadinAuthenticationAssurance.current().orElseThrow()
        .proof(ProofMethod.PASSWORD).isPresent());
  }

  @Test
  @DisplayName("SC020: a password reset between the password step and a valid TOTP code refuses the login")
  void credentialChangedBetweenTheSteps_refusesTheLogin() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    JCustosServiceResolver.setJCustosVersionStore(versions);
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();
    String sessionId = VaadinSession.getCurrent().getSession().getId();

    // the administrator resets the password while the person types the code
    RevokingCredentialChangeListener.builder().versionStore(versions).build()
        .credentialChanged("alice", CredentialChangeListener.Cause.PASSWORD_RESET, Instant.now());
    enter(app.code(kit.clock.instant()));

    assertEquals(List.of(SecondFactorLogin.CREDENTIAL_CHANGED), view.refusals);
    assertFalse(view.navigated, "the application is not reached");
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty(),
        "nothing is bound");
    assertEquals(sessionId, VaadinSession.getCurrent().getSession().getId(), "no rotation");
    assertTrue(VaadinAuthenticationAssurance.current()
        .flatMap(assurance -> assurance.proof(ProofMethod.TOTP)).isEmpty(), "no TOTP proof is recorded");
    assertTrue(VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).isEmpty(),
        "no snapshot is recorded");
    assertEquals(SecondFactorLogin.CREDENTIAL_CHANGED,
        kit.audit.single(SecondFactorFailedAfterPassword.class).failureCode());
    assertEquals(Optional.empty(), SecondFactorLogin.pending(), "the pending login is used up");
  }

  @Test
  @DisplayName("SC020: without a change the TOTP login records the version of the password step")
  void unchangedVersion_completesWithThePasswordStepVersion() {
    InMemoryJCustosVersionStore versions = new InMemoryJCustosVersionStore();
    versions.increment(new JCustosVersionKey(TenantId.DEFAULT, ALICE));
    JCustosServiceResolver.setJCustosVersionStore(versions);
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();

    enter(app.code(kit.clock.instant()));

    assertTrue(view.navigated);
    assertEquals(new JCustosVersion(1L),
        VaadinJCustosVersionContext.current(VaadinSession.getCurrent()).orElseThrow().snapshot());
  }

  @Test
  @DisplayName("RF06: an expired pending login checks no code - the last accepted step stays, no TotpVerified")
  void expiredLoginChecksNoCode() throws InterruptedException {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    long stepBefore = lastAcceptedStep();
    PendingSecondFactor started = shortLivedLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();
    assertTrue(view.pendingLogin().isPresent(), "precondition: the view shows the login");
    waitUntilExpired(started);
    String code = app.code(kit.clock.instant());

    enter(code);

    assertEquals(List.of(SecondFactorLogin.NOT_PENDING), view.refusals);
    assertFalse(view.navigated);
    assertEquals(stepBefore, lastAcceptedStep(), "the time step is not used up");
    assertTrue(kit.audit.all(TotpVerified.class).isEmpty());
    assertTrue(kit.audit.all(TotpRejected.class).isEmpty(), "the code was not checked");
    assertTrue(kit.audit.all(SecondFactorFailedAfterPassword.class).isEmpty());
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());

    // the same code still completes the next login within its time step
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView next = open();
    enter(code);
    assertTrue(next.navigated);
  }

  @Test
  @DisplayName("RF06: a login replaced by another tab checks no code; the replacing login is dropped")
  void replacedLoginChecksNoCode() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    long stepBefore = lastAcceptedStep();
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();
    // another tab of the same session signs in again and replaces the pending login
    pendingLogin(TOTP_OR_RECOVERY);

    enter(app.code(kit.clock.instant()));

    assertEquals(List.of(SecondFactorLogin.PENDING_MISMATCH), view.refusals);
    assertFalse(view.navigated);
    assertEquals(stepBefore, lastAcceptedStep(), "the time step is not used up");
    assertTrue(kit.audit.all(TotpVerified.class).isEmpty());
    assertTrue(kit.audit.all(TotpRejected.class).isEmpty(), "the code was not checked");
    assertEquals(Optional.empty(), SecondFactorLogin.pending(),
        "the replacing login is dropped, as completeLogin would drop it");
  }

  @Test
  @DisplayName("RF06: the component created without the view checks the live login itself")
  void standaloneComponentChecksTheLiveLogin() throws InterruptedException {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    long stepBefore = lastAcceptedStep();
    PendingSecondFactor started = shortLivedLogin(TOTP_OR_RECOVERY);
    List<Object> calls = new ArrayList<>();
    TotpSecondFactor component = new TotpSecondFactor(kit.verification, started,
        proof -> calls.add(proof), (factor, failure) -> calls.add(failure), calls::add);
    UI.getCurrent().add(component);
    waitUntilExpired(started);

    test($(TextField.class).id(TotpSecondFactor.TF_CODE_ID))
        .setValue(app.code(kit.clock.instant()));
    test($(Button.class).id(TotpSecondFactor.BTN_CONFIRM_ID)).click();

    assertTrue(calls.isEmpty());
    assertEquals(stepBefore, lastAcceptedStep());
    assertTrue(kit.audit.all(TotpVerified.class).isEmpty());
    assertEquals("The sign-in has expired. Please sign in again.",
        $(Span.class).id(TotpSecondFactor.MESSAGE_ID).getText());
  }

  @Test
  @DisplayName("a wrong code: one generic message, counted against the pending login and audited")
  void wrongCodeCounts() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();

    enter(kit.wrongCode(app));

    assertFalse(view.navigated);
    assertEquals("The code was not accepted.", message());
    assertEquals("", $view(TextField.class).id(TotpSecondFactor.TF_CODE_ID).getValue());
    assertEquals(1, view.pendingLogin().orElseThrow().failures());
    assertEquals(ProofMethod.TOTP, kit.audit.single(SecondFactorFailedAfterPassword.class)
        .factor());
    assertEquals(TotpRejected.Reason.WRONG_CODE, kit.audit.single(TotpRejected.class).reason());
    assertTrue(SecondFactorLogin.pending().isPresent(), "the login is still pending");
  }

  @Test
  @DisplayName("replay: the code of a completed login is refused in the next login")
  void replayIsRefused() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    String code = app.code(kit.clock.instant());
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView first = open();
    enter(code);
    assertTrue(first.navigated);

    // an attacker who watched the code signs in with the password within the same 30 seconds
    UI.getCurrent().navigate(TwoFactorLoginView.class);
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView second = open();
    enter(code);

    assertFalse(second == first, "a new view for the new login");
    assertFalse(second.navigated);
    assertEquals("The code was not accepted.", message());
    assertEquals(1, second.pendingLogin().orElseThrow().failures());
    assertEquals(TotpRejected.Reason.REPLAY, kit.audit.all(TotpRejected.class).getLast().reason());
    assertTrue(SecondFactorLogin.pending().isPresent(), "the second login is not completed");

    kit.nextStep();
    enter(app.code(kit.clock.instant()));
    assertTrue(second.navigated, "the next code of the app completes it");
  }

  @Test
  @DisplayName("lost app: the switch leads to the recovery code, which completes the login")
  void switchToRecoveryCode() {
    kit.enrolOutsideTheUi(ALICE);
    IssuedRecoveryCodes issued = recovery.issueFor(ALICE);
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();
    assertEquals("Lost your app? Use a recovery code",
        $view(Button.class).id(TotpSecondFactor.BTN_USE_RECOVERY_CODE_ID).getText());

    test($view(Button.class).id(TotpSecondFactor.BTN_USE_RECOVERY_CODE_ID)).click();

    assertEquals(Optional.of(ProofMethod.RECOVERY_CODE), view.selectedFactor());
    assertFalse(visible(TotpSecondFactor.TF_CODE_ID));
    test($view(TextField.class).id(RecoveryCodeSecondFactor.TF_CODE_ID))
        .setValue(new String(issued.codes().getFirst().asChars()));
    test($view(Button.class).id(RecoveryCodeSecondFactor.BTN_CONFIRM_ID)).click();

    assertTrue(view.navigated);
    assertEquals(Optional.of("alice"), SubjectStores.subjectStore().currentSubject(String.class));
  }

  @Test
  @DisplayName("without a recovery code on offer there is no switch")
  void noSwitchWithoutRecoveryCode() {
    kit.enrolOutsideTheUi(ALICE);
    pendingLogin(Set.of(ProofMethod.TOTP));

    open();

    assertTrue(visible(TotpSecondFactor.TF_CODE_ID));
    assertFalse(visible(TotpSecondFactor.BTN_USE_RECOVERY_CODE_ID));
  }

  @Test
  @DisplayName("five failures drop the pending login and lock the TOTP path; the right code is then refused without counting")
  void failuresLockThePath() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView view = open();
    for (int i = 0; i < SecondFactorLogin.MAX_FAILURES; i++) {
      enter(kit.wrongCode(app));
    }
    assertEquals(List.of(SecondFactorLogin.TOO_MANY_FAILURES), view.refusals);
    assertInstanceOf(TwoFactorLoginView.class, getCurrentView());

    pendingLogin(TOTP_OR_RECOVERY);
    TotpTestSecondFactorView next = open();
    enter(app.code(kit.clock.instant()));

    assertFalse(next.navigated);
    assertEquals("Too many attempts. Please try again later.", message());
    assertEquals(0, next.pendingLogin().orElseThrow().failures(),
        "a locked path counts nothing against the pending login");
    assertEquals(TotpRejected.Reason.LOCKED, kit.audit.all(TotpRejected.class).getLast().reason());
  }

  @Test
  @DisplayName("an account with a hardware requirement: even the right code is refused")
  void hardwareRequirementRefusesTotp() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.hardware.add(ALICE);
    kit.nextStep();
    pendingLogin(Set.of(ProofMethod.TOTP));
    TotpTestSecondFactorView view = open();

    enter(app.code(kit.clock.instant()));

    assertFalse(view.navigated);
    assertEquals("The code was not accepted.", message());
    assertEquals(TotpRejected.Reason.NOT_ALLOWED, kit.audit.single(TotpRejected.class).reason());
    assertFalse(kit.verification.offers(TenantId.DEFAULT, ALICE));
  }

  @Test
  @DisplayName("German from translations_de.properties")
  void germanTranslation() {
    kit.enrolOutsideTheUi(ALICE);
    UI.getCurrent().setLocale(Locale.GERMAN);
    pendingLogin(TOTP_OR_RECOVERY);
    open();

    assertEquals("Code aus Ihrer Authenticator-App",
        $view(TextField.class).id(TotpSecondFactor.TF_CODE_ID).getLabel());
    assertEquals("App verloren? Wiederherstellungscode verwenden",
        $view(Button.class).id(TotpSecondFactor.BTN_USE_RECOVERY_CODE_ID).getText());
  }

  /** The second-factor view of the tests with the TOTP and the recovery-code component. */
  @Route("test/t4-second-factor")
  public static class TotpTestSecondFactorView extends SecondFactorView {
    static TotpVerificationService totp;
    static RecoveryCodeService recoveryCodes;
    boolean navigated;
    final List<String> refusals = new ArrayList<>();

    @Override
    protected Optional<Component> factorComponent(ProofMethod factor,
                                                  PendingSecondFactor pending) {
      return switch (factor) {
        case TOTP -> Optional.of(totpComponent(totp, pending));
        case RECOVERY_CODE -> Optional.of(recoveryCodeComponent(recoveryCodes, pending));
        default -> Optional.empty();
      };
    }

    @Override
    protected void reactOnSecondFactorRefused(String code) {
      refusals.add(code);
      super.reactOnSecondFactorRefused(code);
    }

    @Override
    protected Class<? extends Component> loginNavigationTarget() {
      return TwoFactorLoginView.class;
    }

    @Override
    public void navigateToApp() {
      navigated = true;
    }
  }
}
