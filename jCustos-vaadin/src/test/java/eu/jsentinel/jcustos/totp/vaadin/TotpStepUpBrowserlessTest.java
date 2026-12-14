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
package eu.jsentinel.jcustos.totp.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.audit.StepUpSatisfied;
import eu.jsentinel.jcustos.audit.TotpRejected;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceLevel;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import eu.jsentinel.jcustos.bruteforce.SignInPath;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00, TOTP concept A.1, A.5; Architecture 5.4): the step-up with a TOTP code -
 * {@link TotpStepUpDialog} and its {@link TotpStepUpForm}. A code completes the requirement of
 * the signed-in session; a wrong or replayed code is refused; the failure that locks the TOTP
 * path ends the session, a check deferred under load does not; a requirement above multi-factor
 * and an account without TOTP are never asked for a code. Browserless with the real services of
 * {@link TotpTestKit}. No mocks.
 */
@DisplayName("T4 - TOTP step-up")
class TotpStepUpBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final StepUpRequirement SECOND_FACTOR =
      StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE);

  private TotpTestKit kit;
  private final AtomicInteger satisfied = new AtomicInteger();
  private final AtomicInteger canceled = new AtomicInteger();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    useKit(new TotpTestKit());
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    UI.getCurrent().setLocale(Locale.ENGLISH);
  }

  private void useKit(TotpTestKit next) {
    kit = next;
    JCustosServiceResolver.setJCustosAuditService(kit.audit);
    VaadinAuthenticationAssurance.useStore(kit.assurances);
  }

  /** A TOTP path that locks after {@code failures} and checks {@code concurrent} codes at once. */
  private void useTotpPath(int failures, int concurrent) {
    LoginAttemptConfiguration perAccount = new LoginAttemptConfiguration(failures,
        Duration.ofMinutes(15), Duration.ofMinutes(15), Duration.ofHours(1));
    useKit(new TotpTestKit(new LoginAttemptLimits(perAccount, Optional.empty(), concurrent,
        Duration.ZERO, LoginAttemptLimits.DEFAULT_GATE_RETRY_AFTER)));
  }

  @AfterEach
  void cleanUp() {
    VaadinAuthenticationAssurance.reset();
    JCustosServiceResolver.resetAll();
  }

  private void signInWithPassword() {
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    assertTrue(VaadinAuthenticationAssurance.recordProof(
        AuthenticationProof.password(kit.clock.instant()), kit.clock).isSuccess());
  }

  private SessionId session() {
    return VaadinAuthenticationAssurance.sessionIdOf(VaadinSession.getCurrent()).orElseThrow();
  }

  private TotpStepUpDialog openDialog(StepUpRequirement requirement) {
    TotpStepUpDialog dialog = new TotpStepUpDialog(kit.verification, requirement, "test-route",
        satisfied::incrementAndGet, canceled::incrementAndGet);
    dialog.open();
    roundTrip();
    return dialog;
  }

  private void enter(String code) {
    test(find(TextField.class, TotpStepUpForm.TF_CODE_ID).orElseThrow()).setValue(code);
    test(find(Button.class, TotpStepUpForm.BTN_CONFIRM_ID).orElseThrow()).click();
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
        root.getChildren().flatMap(TotpStepUpBrowserlessTest::descendants));
  }

  private boolean sessionEnded() {
    return kit.audit.all(SessionInvalidated.class).stream()
        .anyMatch(ended -> TotpStepUpForm.REASON_LOCKED_OUT.equals(ended.reason()));
  }

  @Test
  @DisplayName("a code from the app meets the requirement: the proof is recorded, the dialog closes, onSatisfied runs once")
  void codeSatisfies() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    signInWithPassword();
    TotpStepUpDialog dialog = openDialog(SECOND_FACTOR);
    assertTrue(dialog.form().isOffered());

    enter(app.code(kit.clock.instant()));

    assertEquals(1, satisfied.get());
    assertEquals(0, canceled.get());
    assertFalse(dialog.isOpened());
    assertInstanceOf(StepUpCheck.Satisfied.class,
        kit.stepUp.check(session(), TenantId.DEFAULT, ALICE, SECOND_FACTOR));
    assertEquals(1, kit.audit.all(StepUpSatisfied.class).size());
  }

  @Test
  @DisplayName("a wrong code and a replayed code are refused; the session stays and may try again")
  void wrongAndReplayedCodes() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    signInWithPassword();
    // the code that confirmed the enrolment in this very time step is used up
    String usedUp = app.code(kit.clock.instant());
    TotpStepUpDialog dialog = openDialog(SECOND_FACTOR);

    enter(kit.wrongCode(app));
    assertEquals("The code was not accepted.", text(TotpStepUpForm.MESSAGE_ID));
    enter(usedUp);
    assertEquals(TotpRejected.Reason.REPLAY, kit.audit.all(TotpRejected.class).getLast().reason());

    assertEquals(0, satisfied.get());
    assertTrue(dialog.isOpened());
    assertFalse(sessionEnded());
    kit.nextStep();
    enter(app.code(kit.clock.instant()));
    assertEquals(1, satisfied.get());
  }

  @Test
  @DisplayName("the failure that locks the TOTP path ends the session at once")
  void lockoutEndsTheSession() {
    useTotpPath(2, LoginAttemptLimits.UNBOUNDED_CREDENTIAL_CHECKS);
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    signInWithPassword();
    TotpStepUpDialog dialog = openDialog(SECOND_FACTOR);

    enter(kit.wrongCode(app));
    assertFalse(sessionEnded(), "below the limit the session stays");
    assertTrue(dialog.isOpened());
    // the confirming call ends the Vaadin session; it runs without the tester's round trip,
    // which would need the session afterwards
    test(find(TextField.class, TotpStepUpForm.TF_CODE_ID).orElseThrow())
        .setValue(kit.wrongCode(app));
    dialog.form().confirm();

    assertTrue(sessionEnded(), "Architecture 5.4 step 5: the limit reached ends the session");
    assertEquals(0, satisfied.get());
    assertEquals(1, canceled.get());
    assertFalse(dialog.isOpened());
  }

  @Test
  @DisplayName("a check deferred by the credential-check gate is a load signal, not a lockout: the session stays")
  void deferredCheckKeepsTheSession() {
    useTotpPath(1, 1);
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    signInWithPassword();
    TotpStepUpDialog dialog = openDialog(SECOND_FACTOR);
    CredentialCheckGate.Admission held = kit.paths.credentialCheckGate(SignInPath.TOTP).enter();
    assertInstanceOf(CredentialCheckGate.Admission.Entered.class, held,
        "precondition: the only permit is taken by a concurrent check");
    try (CredentialCheckGate.Admission.Entered ignored =
             (CredentialCheckGate.Admission.Entered) held) {
      enter(app.code(kit.clock.instant()));
    }

    assertEquals("Too many attempts. Please try again later.", text(TotpStepUpForm.MESSAGE_ID));
    assertFalse(sessionEnded());
    assertTrue(VaadinAuthenticationAssurance.boundSubject().isPresent(), "still signed in");
    assertTrue(dialog.isOpened());

    enter(app.code(kit.clock.instant()));
    assertEquals(1, satisfied.get(), "with a free permit the same code confirms");
  }

  @Test
  @DisplayName("a requirement above multi-factor, one without TOTP and an account without TOTP are never asked for a code")
  void notOffered() {
    kit.enrolOutsideTheUi(ALICE);
    signInWithPassword();

    TotpStepUpDialog phishingResistant =
        openDialog(SECOND_FACTOR.withMinimumLevel(AssuranceLevel.PHISHING_RESISTANT));
    assertFalse(phishingResistant.form().isOffered());
    assertFalse(find(TextField.class, TotpStepUpForm.TF_CODE_ID).orElseThrow().isVisible());
    assertEquals("This step cannot be confirmed with your authenticator app.",
        text(TotpStepUpForm.MESSAGE_ID));
    phishingResistant.cancel();

    TotpStepUpDialog keyOnly = openDialog(new StepUpRequirement(Duration.ofMinutes(5),
        EnumSet.of(ProofMethod.SECURITY_KEY), false, "key"));
    assertFalse(keyOnly.form().isOffered());
    keyOnly.cancel();

    SubjectStores.subjectStore().setCurrentSubject("bob", String.class);
    TotpStepUpDialog withoutTotp = openDialog(SECOND_FACTOR);
    assertFalse(withoutTotp.form().isOffered());
    withoutTotp.cancel();

    assertEquals(0, satisfied.get());
    assertEquals(3, canceled.get());
    assertTrue(kit.audit.all(TotpRejected.class).isEmpty(), "nothing was checked or counted");
  }

  @Test
  @DisplayName("cancel records nothing and reports once")
  void cancel() {
    kit.enrolOutsideTheUi(ALICE);
    signInWithPassword();
    TotpStepUpDialog dialog = openDialog(SECOND_FACTOR);

    test(find(Button.class, TotpStepUpDialog.BTN_CANCEL_ID).orElseThrow()).click();
    dialog.cancel();

    assertEquals(1, canceled.get());
    assertFalse(dialog.isOpened());
    assertInstanceOf(StepUpCheck.Required.class,
        kit.stepUp.check(session(), TenantId.DEFAULT, ALICE, SECOND_FACTOR));
  }

  @Test
  @DisplayName("German from translations_de.properties")
  void germanTranslation() {
    kit.enrolOutsideTheUi(ALICE);
    signInWithPassword();
    UI.getCurrent().setLocale(Locale.GERMAN);

    openDialog(SECOND_FACTOR);

    assertEquals("Bestätigung erforderlich",
        find(H3.class, TotpStepUpDialog.TITLE_ID).orElseThrow().getText());
    assertEquals("Mit Code bestätigen",
        find(Button.class, TotpStepUpForm.BTN_CONFIRM_ID).orElseThrow().getText());
  }
}
