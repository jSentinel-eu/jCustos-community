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
import eu.jsentinel.jcustos.audit.RecoveryCodeRejected;
import eu.jsentinel.jcustos.audit.RecoveryCodeUsed;
import eu.jsentinel.jcustos.audit.SecondFactorFailedAfterPassword;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.LoginViewSecondFactorBrowserlessTest.TwoFactorLoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryRedemption;
import eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin.RecoveryCodeSecondFactor;
import eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin.RecoveryCodesTestKit;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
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
 * S8 (00.86.00, Architecture 5.7, 7.1): the recovery-code factor of the {@link SecondFactorView}
 * - {@link SecondFactorView#recoveryCodeComponent} completes the login with a code, refuses a
 * wrong, used or retired one, counts the failure against the pending login, and refuses every
 * code of an account with a hardware requirement. Browserless over real routes, the real
 * {@link SecondFactorLogin} and the real recovery-code service of {@link RecoveryCodesTestKit}.
 * No mocks.
 */
@DisplayName("S8 - recovery code as second factor")
class RecoveryCodeSecondFactorBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");

  private final RecordingAuditSink loginAudit = new RecordingAuditSink();
  private RecoveryCodesTestKit kit;

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.setJCustosAuditService(loginAudit);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    TwoFactorLoginView.answer = null;
    kit = new RecoveryCodesTestKit();
    RecoveryCodeTestSecondFactorView.service = kit.service;
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  @AfterEach
  void cleanUp() {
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

  private RecoveryCodeTestSecondFactorView open() {
    UI.getCurrent().navigate(RecoveryCodeTestSecondFactorView.class);
    return assertInstanceOf(RecoveryCodeTestSecondFactorView.class, getCurrentView());
  }

  private void enter(String code) {
    test($view(TextField.class).id(RecoveryCodeSecondFactor.TF_CODE_ID)).setValue(code);
    test($view(Button.class).id(RecoveryCodeSecondFactor.BTN_CONFIRM_ID)).click();
  }

  private static String code(IssuedRecoveryCodes issued, int index) {
    return new String(issued.codes().get(index).asChars());
  }

  @Test
  @DisplayName("a valid code completes the login with the RECOVERY_CODE proof; the code is used up")
  void validCodeCompletesTheLogin() {
    IssuedRecoveryCodes issued = kit.issueFor(ALICE);
    pendingLogin(Set.of(ProofMethod.SECURITY_KEY, ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView view = open();
    view.selectFactor(ProofMethod.RECOVERY_CODE);

    enter(code(issued, 0).toLowerCase(Locale.ROOT));

    assertTrue(view.navigated);
    assertEquals(Optional.empty(), SecondFactorLogin.pending());
    assertEquals(Optional.of("alice"),
        SubjectStores.subjectStore().currentSubject(String.class));
    assertEquals(1, view.redemptions.size());
    assertEquals(9, view.redemptions.getFirst().remaining());
    assertEquals(9, kit.service.remaining(TenantId.DEFAULT, ALICE));
    assertEquals(1, kit.audit.all(RecoveryCodeUsed.class).size());
  }

  @Test
  @DisplayName("RF06: an expired pending login does not use up a valid code; the view reacts with not-pending")
  void expiredLoginConsumesNoCode() throws InterruptedException {
    IssuedRecoveryCodes issued = kit.issueFor(ALICE);
    PendingSecondFactor started = shortLivedLogin(Set.of(ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView view = open();
    assertTrue(view.pendingLogin().isPresent(), "precondition: the view shows the login");
    waitUntilExpired(started);

    enter(code(issued, 0));

    assertEquals(List.of(SecondFactorLogin.NOT_PENDING), view.refusals);
    assertFalse(view.navigated);
    assertEquals(10, kit.service.remaining(TenantId.DEFAULT, ALICE), "the code is not used up");
    assertTrue(kit.audit.all(RecoveryCodeUsed.class).isEmpty());
    assertTrue(kit.audit.all(RecoveryCodeRejected.class).isEmpty(), "the code was not checked");
    assertTrue(view.redemptions.isEmpty());
    assertTrue(loginAudit.all(SecondFactorFailedAfterPassword.class).isEmpty(),
        "no failure is counted");
    assertTrue(view.pendingLogin().isEmpty());
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());

    // the same code still completes the next login
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView next = open();
    enter(code(issued, 0));
    assertTrue(next.navigated);
    assertEquals(9, kit.service.remaining(TenantId.DEFAULT, ALICE));
  }

  @Test
  @DisplayName("RF06: a login replaced by another tab does not use up a valid code; the replacing login is dropped")
  void replacedLoginConsumesNoCode() {
    IssuedRecoveryCodes issued = kit.issueFor(ALICE);
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView view = open();
    // another tab of the same session signs in again and replaces the pending login
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));

    enter(code(issued, 0));

    assertEquals(List.of(SecondFactorLogin.PENDING_MISMATCH), view.refusals);
    assertFalse(view.navigated);
    assertEquals(10, kit.service.remaining(TenantId.DEFAULT, ALICE), "the code is not used up");
    assertTrue(kit.audit.all(RecoveryCodeUsed.class).isEmpty());
    assertTrue(kit.audit.all(RecoveryCodeRejected.class).isEmpty(), "the code was not checked");
    assertTrue(loginAudit.all(SecondFactorFailedAfterPassword.class).isEmpty());
    assertEquals(Optional.empty(), SecondFactorLogin.pending(),
        "the replacing login is dropped, as completeLogin would drop it");
    assertTrue(SubjectStores.subjectStore().currentSubject(String.class).isEmpty());
  }

  @Test
  @DisplayName("RF06: the component created without the view checks the live login itself")
  void standaloneComponentChecksTheLiveLogin() throws InterruptedException {
    IssuedRecoveryCodes issued = kit.issueFor(ALICE);
    PendingSecondFactor started = shortLivedLogin(Set.of(ProofMethod.RECOVERY_CODE));
    List<Object> completed = new ArrayList<>();
    List<String> failures = new ArrayList<>();
    RecoveryCodeSecondFactor component = new RecoveryCodeSecondFactor(kit.service, started,
        proof -> completed.add(proof),
        (factor, failure) -> failures.add(failure),
        redemption -> completed.add(redemption));
    UI.getCurrent().add(component);
    waitUntilExpired(started);

    test($(TextField.class).id(RecoveryCodeSecondFactor.TF_CODE_ID)).setValue(code(issued, 0));
    test($(Button.class).id(RecoveryCodeSecondFactor.BTN_CONFIRM_ID)).click();

    assertTrue(completed.isEmpty());
    assertTrue(failures.isEmpty());
    assertEquals(10, kit.service.remaining(TenantId.DEFAULT, ALICE));
    assertTrue(kit.audit.all(RecoveryCodeUsed.class).isEmpty());
    assertEquals("The sign-in has expired. Please sign in again.",
        $(Span.class).id(RecoveryCodeSecondFactor.MESSAGE_ID).getText());
  }

  @Test
  @DisplayName("a wrong code: one generic message, the failure counts against the pending login")
  void wrongCodeCounts() {
    kit.issueFor(ALICE);
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView view = open();

    enter("ZZZZ-ZZZZ-ZZZZ-ZZZZ");

    assertFalse(view.navigated);
    assertEquals("The recovery code was not accepted.",
        $view(Span.class).id(RecoveryCodeSecondFactor.MESSAGE_ID).getText());
    assertEquals("", $view(TextField.class).id(RecoveryCodeSecondFactor.TF_CODE_ID).getValue(),
        "the field is cleared");
    assertEquals(1, view.pendingLogin().orElseThrow().failures());
    SecondFactorFailedAfterPassword failed = loginAudit.single(SecondFactorFailedAfterPassword.class);
    assertEquals(ProofMethod.RECOVERY_CODE, failed.factor());
    assertEquals(RecoveryCodeRejected.Reason.UNKNOWN_CODE,
        kit.audit.single(RecoveryCodeRejected.class).reason());
    assertEquals(10, kit.service.remaining(TenantId.DEFAULT, ALICE));
  }

  @Test
  @DisplayName("a code of an older generation is refused")
  void retiredCodeIsRefused() {
    IssuedRecoveryCodes old = kit.issueFor(ALICE);
    kit.issueFor(ALICE);
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView view = open();

    enter(code(old, 0));

    assertFalse(view.navigated);
    assertEquals(RecoveryCodeRejected.Reason.RETIRED,
        kit.audit.single(RecoveryCodeRejected.class).reason());
  }

  @Test
  @DisplayName("an account with a hardware requirement: even a valid code is refused and not consumed")
  void hardwareRequirementRefusesCodes() {
    IssuedRecoveryCodes issued = kit.issueFor(ALICE);
    kit.hardware.add(ALICE);
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView view = open();

    enter(code(issued, 0));

    assertFalse(view.navigated);
    assertEquals("The recovery code was not accepted.",
        $view(Span.class).id(RecoveryCodeSecondFactor.MESSAGE_ID).getText());
    assertEquals(RecoveryCodeRejected.Reason.NOT_ALLOWED,
        kit.audit.single(RecoveryCodeRejected.class).reason());
    assertEquals(10, kit.service.remaining(TenantId.DEFAULT, ALICE));
  }

  @Test
  @DisplayName("with few codes left the redemption hook runs before the login completes")
  void runningLow() {
    IssuedRecoveryCodes issued = kit.issueFor(ALICE);
    for (int i = 0; i < 8; i++) {
      kit.service.redeem(TenantId.DEFAULT, ALICE,
          LoginAttemptContext.now("alice", "198.51.100.7", null), issued.codes().get(i))
          .getOrThrow();
    }
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));
    RecoveryCodeTestSecondFactorView view = open();

    enter(code(issued, 8));

    assertTrue(view.navigated);
    RecoveryRedemption redemption = view.redemptions.getFirst();
    assertEquals(1, redemption.remaining());
    assertTrue(redemption.runningLow());
  }

  @Test
  @DisplayName("German labels from translations_de.properties")
  void translations() {
    kit.issueFor(ALICE);
    UI.getCurrent().setLocale(Locale.GERMAN);
    pendingLogin(Set.of(ProofMethod.RECOVERY_CODE));
    open();

    assertEquals("Wiederherstellungscode",
        $view(TextField.class).id(RecoveryCodeSecondFactor.TF_CODE_ID).getLabel());
    enter("ZZZZ-ZZZZ-ZZZZ-ZZZZ");
    assertEquals("Der Wiederherstellungscode wurde nicht angenommen.",
        $view(Span.class).id(RecoveryCodeSecondFactor.MESSAGE_ID).getText());
  }

  /** The second-factor view of the tests with the shipped recovery-code component. */
  @Route("test/s8-second-factor")
  public static class RecoveryCodeTestSecondFactorView extends SecondFactorView {
    static RecoveryCodeService service;
    boolean navigated;
    final List<RecoveryRedemption> redemptions = new ArrayList<>();
    final List<String> refusals = new ArrayList<>();

    @Override
    protected Optional<Component> factorComponent(ProofMethod factor,
                                                  PendingSecondFactor pending) {
      return factor == ProofMethod.RECOVERY_CODE
          ? Optional.of(recoveryCodeComponent(service, pending))
          : Optional.empty();
    }

    @Override
    protected void onRecoveryCodeRedeemed(RecoveryRedemption redemption) {
      redemptions.add(redemption);
      super.onRecoveryCodeRedeemed(redemption);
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
