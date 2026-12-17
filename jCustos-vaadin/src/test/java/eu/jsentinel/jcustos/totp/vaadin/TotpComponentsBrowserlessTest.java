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

import com.svenruppert.functional.result.Result;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.ComponentUtil;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEligibility;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.PendingSecondFactor;
import eu.jsentinel.jcustos.authorization.SecondFactorLogin;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T4 (00.86.00): the TOTP components {@link TotpStepUpDialog}, {@link TotpStepUpForm} and
 * {@link TotpSecondFactor} as built - texts, styles and hidden parts before anything is shown -
 * and their answers to a lost sign-in, an account that may no longer use TOTP, a path locked
 * before the attempt and a switch of the locale. Browserless with the real services of
 * {@link TotpTestKit}. No mocks.
 */
@DisplayName("T4 - TOTP components")
class TotpComponentsBrowserlessTest extends BrowserlessTest {

  private static final SubjectId ALICE = SubjectId.of("alice");
  private static final StepUpRequirement SECOND_FACTOR =
      StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE);

  private TotpTestKit kit;
  /** Switches the eligibility of {@link #undecided} to a failure of the directory behind it. */
  private final AtomicBoolean directoryDown = new AtomicBoolean();
  /** The verification of the kit over an eligibility that may fail to decide. */
  private TotpVerificationService undecided;
  private final AtomicInteger satisfied = new AtomicInteger();
  private final AtomicInteger canceled = new AtomicInteger();

  @BeforeEach
  void wire() {
    JCustosServiceResolver.resetAll();
    VaadinAuthenticationAssurance.reset();
    kit = new TotpTestKit();
    JCustosServiceResolver.setJCustosAuditService(kit.audit);
    VaadinAuthenticationAssurance.useStore(kit.assurances);
    JCustosServiceResolver.setSubjectIdResolver((SubjectIdResolver<String>) SubjectId::of);
    UI.getCurrent().setLocale(Locale.ENGLISH);
    TotpEligibility eligibility = new TotpEligibility() {
      @Override
      public Result<Boolean, String> allows(TenantId tenant, SubjectId subject) {
        return directoryDown.get() ? Result.failure("directory down") : Result.success(true);
      }

      @Override
      public Result<Boolean, String> mayRemove(TenantId tenant, SubjectId subject) {
        return Result.success(true);
      }
    };
    undecided = new TotpVerificationService(kit.credentials, kit.cipher, eligibility, kit.stepUp,
        kit.paths).withClock(kit.clock).withAudit(kit.audit);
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

  private TotpStepUpDialog dialog(StepUpRequirement requirement) {
    return dialog(kit.verification, requirement);
  }

  private TotpStepUpDialog dialog(TotpVerificationService service,
                                  StepUpRequirement requirement) {
    return new TotpStepUpDialog(service, requirement, "test-route",
        satisfied::incrementAndGet, canceled::incrementAndGet);
  }

  @SuppressWarnings("unchecked")
  private static <T extends Component> T find(Component root, String id) {
    if (root.getId().filter(id::equals).isPresent()) {
      return (T) root;
    }
    return (T) root.getChildren().map(child -> (Component) find(child, id))
        .filter(Objects::nonNull).findFirst().orElse(null);
  }

  private static void type(Component root, String id, String value) {
    TextField field = find(root, id);
    field.setValue(value);
  }

  @Test
  @DisplayName("the step-up dialog as built: modal, closes on Esc only, texts and styles of dialog and form")
  void stepUpAsBuilt() {
    kit.enrolOutsideTheUi(ALICE);
    signInWithPassword();
    TotpStepUpDialog dialog = dialog(SECOND_FACTOR);

    assertEquals(TotpStepUpDialog.DIALOG_ID, dialog.getId().orElseThrow());
    assertTrue(dialog.isModal());
    assertFalse(dialog.isCloseOnOutsideClick());
    assertTrue(dialog.isCloseOnEsc());
    assertEquals("Confirmation required", this.<H3>find(dialog, TotpStepUpDialog.TITLE_ID)
        .getText());
    assertEquals("Confirm this step with a code from your authenticator app.",
        this.<Span>find(dialog, TotpStepUpDialog.PROMPT_ID).getText());
    Button cancel = find(dialog, TotpStepUpDialog.BTN_CANCEL_ID);
    assertEquals("Cancel", cancel.getText());
    VerticalLayout layout = (VerticalLayout) cancel.getParent().orElseThrow();
    assertTrue(layout.hasClassName("jcustos-totp-step-up"));
    assertFalse(layout.isPadding());

    TotpStepUpForm form = dialog.form();
    assertSame(SECOND_FACTOR, form.requirement());
    TextField code = find(form, TotpStepUpForm.TF_CODE_ID);
    Button confirm = find(form, TotpStepUpForm.BTN_CONFIRM_ID);
    Span message = find(form, TotpStepUpForm.MESSAGE_ID);
    assertEquals("Code from your authenticator app", code.getLabel());
    assertEquals("Confirm with code", confirm.getText());
    assertEquals("100%", code.getWidth());
    assertTrue(confirm.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertTrue(confirm.isVisible());
    assertFalse(message.isVisible(), "no message before an answer");
    VerticalLayout formLayout = (VerticalLayout) code.getParent().orElseThrow();
    assertTrue(formLayout.hasClassName("totp-step-up"));
    assertFalse(formLayout.isPadding());
    // the code field of every TOTP component takes digits and blanks, at most a few
    assertEquals("[0-9 ]", code.getAllowedCharPattern());
    assertTrue(code.getMaxLength() > 6 && code.getMaxLength() < 20, "" + code.getMaxLength());
  }

  @Test
  @DisplayName("a form that is not offered hides field and button")
  void notOfferedHidesTheButton() {
    signInWithPassword();
    TotpStepUpDialog dialog = dialog(new StepUpRequirement(Duration.ofMinutes(5),
        EnumSet.of(ProofMethod.SECURITY_KEY), false, "key"));

    assertFalse(this.<Button>find(dialog.form(), TotpStepUpForm.BTN_CONFIRM_ID).isVisible());
    assertFalse(dialog.form().isOffered());
  }

  @Test
  @DisplayName("Esc and the cancel button each cancel once and close the dialog")
  void escAndCancel() {
    kit.enrolOutsideTheUi(ALICE);
    signInWithPassword();
    TotpStepUpDialog byEsc = dialog(SECOND_FACTOR);
    byEsc.open();
    roundTrip();

    ComponentUtil.fireEvent(byEsc, new Dialog.DialogCloseActionEvent(byEsc, true));

    assertEquals(1, canceled.get());
    assertFalse(byEsc.isOpened());

    TotpStepUpDialog byButton = dialog(SECOND_FACTOR);
    byButton.open();
    roundTrip();
    test(this.<Button>find(byButton, TotpStepUpDialog.BTN_CANCEL_ID)).click();

    assertEquals(2, canceled.get());
    assertFalse(byButton.isOpened());
  }

  @Test
  @DisplayName("the step-up clears the typed code and reports an undecided account and a lost sign-in")
  void stepUpRefusals() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    signInWithPassword();
    TotpStepUpDialog dialog = dialog(undecided, SECOND_FACTOR);
    dialog.open();
    roundTrip();
    TotpStepUpForm form = dialog.form();
    TextField code = find(form, TotpStepUpForm.TF_CODE_ID);
    Span message = find(form, TotpStepUpForm.MESSAGE_ID);

    directoryDown.set(true);
    type(form, TotpStepUpForm.TF_CODE_ID, app.code(kit.clock.instant()));
    form.confirm();

    assertEquals("", code.getValue(), "the typed code does not stay in the field");
    assertTrue(message.isVisible());
    assertEquals("The code cannot be checked at the moment. Please try again later.",
        message.getText());

    directoryDown.set(false);
    type(form, TotpStepUpForm.TF_CODE_ID, kit.wrongCode(app));
    form.confirm();
    assertEquals("The code was not accepted.", message.getText());

    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    type(form, TotpStepUpForm.TF_CODE_ID, app.code(kit.clock.instant()));
    form.confirm();

    assertEquals("The code cannot be checked at the moment. Please try again later.",
        message.getText());
    assertEquals(0, satisfied.get());

    UI.getCurrent().setLocale(Locale.GERMAN);

    assertEquals("Der Code kann derzeit nicht geprüft werden. Bitte versuchen Sie es später "
        + "erneut.", message.getText());
    assertEquals("Code aus Ihrer Authenticator-App", code.getLabel());
    assertEquals("Bestätigung erforderlich",
        this.<H3>find(dialog, TotpStepUpDialog.TITLE_ID).getText());
    assertEquals("Abbrechen", this.<Button>find(dialog, TotpStepUpDialog.BTN_CANCEL_ID)
        .getText());
  }

  @Test
  @DisplayName("a TOTP path locked before the attempt ends the session at the next code")
  void lockedBeforeTheAttempt() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    signInWithPassword();
    TotpStepUpDialog dialog = dialog(SECOND_FACTOR);
    dialog.open();
    roundTrip();
    String wrong = kit.wrongCode(app);
    for (int i = 0; i < 10 && kit.verification.lockout(TotpUi.attempt(ALICE, null))
        .getOrThrow().isEmpty(); i++) {
      kit.verification.verifySecondFactor(TenantId.DEFAULT, ALICE, TotpUi.attempt(ALICE, null),
          SecretValue.ofString(wrong));
    }
    assertTrue(kit.verification.lockout(TotpUi.attempt(ALICE, null)).getOrThrow().isPresent(),
        "precondition: the path is locked");

    type(dialog.form(), TotpStepUpForm.TF_CODE_ID, app.code(kit.clock.instant()));
    dialog.form().confirm();

    assertTrue(kit.audit.all(SessionInvalidated.class).stream()
        .anyMatch(ended -> TotpStepUpForm.REASON_LOCKED_OUT.equals(ended.reason())));
    assertEquals(1, canceled.get());
    assertEquals(0, satisfied.get());
  }

  @Test
  @DisplayName("the second-factor component as built; with a live login a code completes it")
  void secondFactorAsBuilt() {
    TotpTestKit.App app = kit.enrolOutsideTheUi(ALICE);
    kit.nextStep();
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);
    PendingSecondFactor pending = SecondFactorLogin.begin("alice",
        Set.of(ProofMethod.TOTP, ProofMethod.RECOVERY_CODE), SecondFactorLogin.DEFAULT_TIMEOUT)
        .getOrThrow();
    List<Object> completed = new ArrayList<>();
    List<Object> failures = new ArrayList<>();
    TotpSecondFactor component = new TotpSecondFactor(undecided, pending,
        completed::add, (factor, failure) -> failures.add(failure), factor -> { });

    TextField code = find(component, TotpSecondFactor.TF_CODE_ID);
    Button confirm = find(component, TotpSecondFactor.BTN_CONFIRM_ID);
    Button recovery = find(component, TotpSecondFactor.BTN_USE_RECOVERY_CODE_ID);
    Span message = find(component, TotpSecondFactor.MESSAGE_ID);
    assertEquals("Code from your authenticator app", code.getLabel());
    assertEquals("Confirm", confirm.getText());
    assertEquals("Lost your app? Use a recovery code", recovery.getText());
    assertEquals("100%", code.getWidth());
    assertTrue(confirm.hasThemeName(ButtonVariant.LUMO_PRIMARY.getVariantName()));
    assertTrue(recovery.hasThemeName(ButtonVariant.LUMO_TERTIARY.getVariantName()));
    assertFalse(message.isVisible());
    VerticalLayout layout = (VerticalLayout) code.getParent().orElseThrow();
    assertTrue(layout.hasClassName("totp-second-factor"));
    assertFalse(layout.isPadding());

    UI.getCurrent().add(component);
    directoryDown.set(true);
    type(component, TotpSecondFactor.TF_CODE_ID, app.code(kit.clock.instant()));
    component.confirm();
    assertEquals("The code cannot be checked at the moment. Please try again later.",
        message.getText());
    UI.getCurrent().setLocale(Locale.GERMAN);
    assertEquals("Der Code kann derzeit nicht geprüft werden. Bitte versuchen Sie es später "
        + "erneut.", message.getText());
    assertEquals("Bestätigen", confirm.getText());
    UI.getCurrent().setLocale(Locale.ENGLISH);

    directoryDown.set(false);
    type(component, TotpSecondFactor.TF_CODE_ID, app.code(kit.clock.instant()));
    component.confirm();

    assertEquals(1, completed.size(), "the live login is completed: " + failures);
    assertInstanceOf(AuthenticationProof.class, completed.getFirst());
  }
}
