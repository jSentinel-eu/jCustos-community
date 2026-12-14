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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.AssuranceStoreRefusal;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.StepUpService;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.BoundSubject;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.totp.vaadin.TotpStepUpForm;

import java.io.Serial;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

/**
 * The step-up dialog with a security key (00.86.00, S5b; Architecture-WebAuthn 5.4, 7.1): asks
 * the signed-in user for a fresh assertion of one of their keys, records it as the proof of a
 * {@link StepUpRequirement} and reports the outcome to the caller - normally the
 * {@code StepUpGuard} of {@code jCustos-vaadin-starter}, which then repeats the navigation or the
 * action:
 * <pre>
 * StepUpGuard.installForEveryUi(service, (requirement, route, onSatisfied, onCancelled) -&gt;
 *     new StepUpDialog(ceremonies, stepUpService, requirement, route, onSatisfied, onCancelled)
 *         .open());
 * </pre>
 * The lambda captures the ceremony and step-up services and is not serialisable; the guard
 * does not write it with the session and takes it from the service again after
 * deserialisation (see {@code StepUpGuard}).
 *
 * <ol>
 *   <li>The confirm button starts an {@link AuthenticationRequest.StepUp} ceremony for the
 *       subject bound to the session - never another one - with the account's usable keys as
 *       {@code allowCredentials} and user verification as the requirement asks. The challenge is
 *       bound to the HTTP session id and the UI ({@link SecurityKeyCeremonies#binding(String)}).</li>
 *   <li>The {@link WebAuthnBridge} runs {@code navigator.credentials.get()}; the answer goes to
 *       {@code finishAuthentication}, which checks the signature on the security-key path of
 *       the account (lockout counter, account gate).</li>
 *   <li>Verified, and of the bound account: the proof goes to
 *       {@link StepUpService#completeStepUp}, which records it in the session's assurance and
 *       audits {@code StepUpSatisfied}. Only when the session now meets the requirement does the
 *       dialog close and call {@code onSatisfied}; a key without the user verification the
 *       requirement asks for leaves it open with {@link #KEY_NOT_ENOUGH}.</li>
 *   <li>A refused key shows one generic message ({@link SecurityKeyMessages#REJECTED}); the
 *       precise reason is in the audit trail. Failures count on the account's security-key
 *       path. After every refused key the dialog asks the path whether it is locked now
 *       ({@link eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService#securityKeyLockout}):
 *       when the failure just counted reached the threshold, or the path was locked already,
 *       the session is ended ({@link #REASON_LOCKED_OUT}) and the dialog reports
 *       {@code onCancelled}. A {@link CeremonyError.Throttled} of a credential-check gate that
 *       deferred the check under load is no lockout: it shows
 *       {@link SecurityKeyMessages#THROTTLED} and the session stays.</li>
 *   <li>Cancel, Escape, a requirement that does not accept a security key, or a missing
 *       session: {@code onCancelled}, nothing recorded.</li>
 * </ol>
 *
 * <p><strong>TOTP next to the key</strong> (T4 of 00.86.00; TOTP concept A.1).
 * {@link #withTotp(TotpVerificationService)} adds a {@link TotpStepUpForm} below the key button
 * when the requirement accepts a TOTP code (not above multi-factor) and the signed-in account has
 * an authenticator app its rule accepts. An accepted code closes the dialog and calls
 * {@code onSatisfied}; a locked TOTP path ends the session and calls {@code onCancelled}. A
 * requirement that accepts only TOTP then shows no "cannot be confirmed with a security key"
 * message, and the prompt asks for the code ({@link #KEY_PROMPT_TOTP}) instead of the key:</p>
 * <pre>
 * new StepUpDialog(ceremonies, stepUpService, requirement, route, onSatisfied, onCancelled)
 *     .withTotp(totpVerification)
 *     .open();
 * </pre>
 *
 * <p><strong>Translations.</strong> The {@code KEY_…} constants under
 * {@code jcustos.webauthn.step-up.*} and the keys of {@link SecurityKeyMessages}, through
 * {@link VaadinTranslations} with an English fallback.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class StepUpDialog extends Dialog implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Scope of the step-up binding within the session. */
  static final String STEP_UP_SCOPE = "step-up-dialog";

  /**
   * Audit reason of the session ended because the security-key path locked during a step-up;
   * the same value as {@link TotpStepUpForm#REASON_LOCKED_OUT}, so that both step-up paths
   * report a lockout under one reason.
   */
  public static final String REASON_LOCKED_OUT = TotpStepUpForm.REASON_LOCKED_OUT;

  /** Test ID of the dialog. */
  public static final String DIALOG_ID = "step-up-dialog";
  /** Test ID of the title. */
  public static final String TITLE_ID = "step-up-title";
  /** Test ID of the prompt. */
  public static final String PROMPT_ID = "step-up-prompt";
  /** Test ID of the confirm button. */
  public static final String BTN_CONFIRM_ID = "step-up-btn-confirm";
  /** Test ID of the cancel button. */
  public static final String BTN_CANCEL_ID = "step-up-btn-cancel";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "step-up-message";

  /** Translation key of the title; fallback "Confirmation required". */
  public static final String KEY_TITLE = "jcustos.webauthn.step-up.title";
  /** Translation key of the prompt; fallback "Confirm this step with your security key.". */
  public static final String KEY_PROMPT = "jcustos.webauthn.step-up.prompt";
  /** Translation key of the confirm button; fallback "Confirm with security key". */
  public static final String KEY_CONFIRM = "jcustos.webauthn.step-up.confirm";
  /** Translation key of the cancel button; fallback "Cancel". */
  public static final String KEY_CANCEL = "jcustos.webauthn.step-up.cancel";
  /**
   * Translation key when the step cannot be confirmed with a key; fallback "This step cannot
   * be confirmed with a security key.".
   */
  public static final String KEY_NOT_OFFERED = "jcustos.webauthn.step-up.not-offered";
  /**
   * Translation key when the key does not meet the requirement, for example without user
   * verification; fallback "Confirm with your PIN or fingerprint on the security key.".
   */
  public static final String KEY_NOT_ENOUGH = "jcustos.webauthn.step-up.not-enough";
  /**
   * Translation key of the line above the TOTP form; fallback "Or enter a code from your
   * authenticator app.".
   *
   * @since 00.86.00
   */
  public static final String KEY_OR_TOTP = "jcustos.webauthn.step-up.or-totp";
  /** Test ID of the line above the TOTP form. */
  public static final String OR_TOTP_ID = "step-up-or-totp";
  /**
   * Translation key of the prompt when only a TOTP code can confirm the step, after
   * {@link #withTotp}; fallback "Confirm this step with a code from your authenticator app.".
   *
   * @since 00.86.00
   */
  public static final String KEY_PROMPT_TOTP = "jcustos.webauthn.step-up.prompt-totp";

  private static final String FALLBACK_TITLE = "Confirmation required";
  private static final String FALLBACK_PROMPT = "Confirm this step with your security key.";
  private static final String FALLBACK_CONFIRM = "Confirm with security key";
  private static final String FALLBACK_CANCEL = "Cancel";
  private static final String FALLBACK_NOT_OFFERED =
      "This step cannot be confirmed with a security key.";
  private static final String FALLBACK_NOT_ENOUGH =
      "Confirm with your PIN or fingerprint on the security key.";
  private static final String FALLBACK_OR_TOTP = "Or enter a code from your authenticator app.";
  private static final String FALLBACK_PROMPT_TOTP =
      "Confirm this step with a code from your authenticator app.";

  private final transient SecurityKeyCeremonies ceremonies;
  private final transient StepUpService stepUps;
  private final transient StepUpRequirement requirement;
  private final String route;
  private final transient Runnable onSatisfied;
  private final transient Runnable onCancelled;
  private final WebAuthnBridge bridge = new WebAuthnBridge();
  private final H3 title = new H3();
  private final Span prompt = new Span();
  private final Button btnConfirm = new Button();
  private final Button btnCancel = new Button();
  private final Span message = new Span();
  private final Span orTotp = new Span();
  private final VerticalLayout layout;
  private TotpStepUpForm totpForm;
  /** Whether the TOTP form is the only way to confirm the step; the prompt then asks for it. */
  private boolean totpOnly;
  private Message shown;
  private boolean answered;

  /**
   * The dialog for one step-up; call {@link #open()} to show it.
   *
   * @param ceremonies  the ceremony service, tenant and origin; non-null
   * @param stepUps     records the proof and checks the requirement; non-null
   * @param requirement the proof to ask for; non-null
   * @param route       the route or action that asked, for the audit; non-null
   * @param onSatisfied called once after the session met the requirement; non-null
   * @param onCancelled called once when it did not; non-null
   */
  public StepUpDialog(SecurityKeyCeremonies ceremonies, StepUpService stepUps,
                      StepUpRequirement requirement, String route, Runnable onSatisfied,
                      Runnable onCancelled) {
    this.ceremonies = Objects.requireNonNull(ceremonies, "ceremonies must not be null");
    this.stepUps = Objects.requireNonNull(stepUps, "stepUps must not be null");
    this.requirement = Objects.requireNonNull(requirement, "requirement must not be null");
    this.route = Objects.requireNonNull(route, "route must not be null");
    this.onSatisfied = Objects.requireNonNull(onSatisfied, "onSatisfied must not be null");
    this.onCancelled = Objects.requireNonNull(onCancelled, "onCancelled must not be null");
    setId(DIALOG_ID);
    setModal(true);
    setCloseOnOutsideClick(false);
    setCloseOnEsc(true);
    addDialogCloseActionListener(event -> cancel());
    title.setId(TITLE_ID);
    prompt.setId(PROMPT_ID);
    btnConfirm.setId(BTN_CONFIRM_ID);
    btnConfirm.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnConfirm.setDisableOnClick(true);
    btnConfirm.addClickListener(event -> confirm());
    btnCancel.setId(BTN_CANCEL_ID);
    btnCancel.addClickListener(event -> cancel());
    message.setId(MESSAGE_ID);
    message.setVisible(false);
    orTotp.setId(OR_TOTP_ID);
    layout = new VerticalLayout(title, prompt, btnConfirm, btnCancel, message, bridge);
    layout.addClassName("jcustos-step-up");
    layout.setPadding(false);
    add(layout);
    if (!requirement.accepted().contains(ProofMethod.SECURITY_KEY)) {
      btnConfirm.setVisible(false);
      show(new Message(KEY_NOT_OFFERED, FALLBACK_NOT_OFFERED));
    }
    applyTexts();
  }

  /** The requirement the dialog asks for. */
  public StepUpRequirement requirement() {
    return requirement;
  }

  /**
   * Offers a TOTP code next to the security key (T4 of 00.86.00): adds a {@link TotpStepUpForm}
   * when it can confirm this step for the signed-in account - the requirement accepts TOTP at
   * multi-factor and the account has an authenticator app its rule accepts. Otherwise the dialog
   * stays as it is. Call it once, before {@link #open()}.
   *
   * @param totp the TOTP verification service; non-null
   * @return this dialog
   * @since 00.86.00
   */
  public StepUpDialog withTotp(TotpVerificationService totp) {
    Objects.requireNonNull(totp, "totp must not be null");
    if (totpForm != null) {
      throw new IllegalStateException("withTotp was called already");
    }
    TotpStepUpForm form = new TotpStepUpForm(totp, requirement, route, this::totpSatisfied,
        this::totpLockedOut);
    if (!form.isOffered()) {
      return this;
    }
    totpForm = form;
    layout.addComponentAtIndex(layout.indexOf(btnCancel), orTotp);
    layout.addComponentAtIndex(layout.indexOf(btnCancel), form);
    if (!requirement.accepted().contains(ProofMethod.SECURITY_KEY)) {
      // the code is the way to confirm; no "cannot be confirmed with a key" message, and the
      // prompt asks for the code rather than the key
      totpOnly = true;
      orTotp.setVisible(false);
      shown = null;
      message.setVisible(false);
    }
    applyTexts();
    return this;
  }

  /** @return the TOTP form when {@link #withTotp} added one */
  public Optional<TotpStepUpForm> totpForm() {
    return Optional.ofNullable(totpForm);
  }

  private void totpSatisfied() {
    if (answered) {
      return;
    }
    answered = true;
    close();
    onSatisfied.run();
  }

  /** The TOTP form ended the session for a locked TOTP path (Architecture 5.4, step 5). */
  private void totpLockedOut() {
    if (answered) {
      return;
    }
    answered = true;
    close();
    onCancelled.run();
  }

  /** Starts the ceremony, as the confirm button does. */
  public void confirm() {
    if (answered) {
      return;
    }
    message.setVisible(false);
    if (!requirement.accepted().contains(ProofMethod.SECURITY_KEY)) {
      finished(new Message(KEY_NOT_OFFERED, FALLBACK_NOT_OFFERED));
      return;
    }
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    VaadinSession session = VaadinSession.getCurrent();
    Optional<SessionId> sessionId = session == null
        ? Optional.empty()
        : VaadinAuthenticationAssurance.sessionIdOf(session);
    if (bound.isEmpty() || sessionId.isEmpty()) {
      logger().warn("The step-up cannot run without a signed-in session");
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    Result<CeremonyBinding, String> binding = ceremonies.binding(STEP_UP_SCOPE);
    if (binding instanceof Result.Failure<CeremonyBinding, String> failure) {
      logger().warn("The step-up cannot run without a session: {}", failure.error());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    CeremonyBinding bindingOfCeremony = binding.getOrThrow();
    UserVerification userVerification = requirement.userVerification()
        ? UserVerification.REQUIRED
        : UserVerification.PREFERRED;
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = ceremonies.service().startAuthentication(new AuthenticationRequest.StepUp(
          bound.get().tenant(), bound.get().subject(), bindingOfCeremony, userVerification));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The step-up could not be started: {}", serviceFailure.getClass().getName());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refused) {
      logger().info("The step-up was not started: {}", refused.error().code());
      finished(refused.error() instanceof CeremonyError.CredentialUnknown
          ? SecurityKeyMessages.NOT_REGISTERED
          : SecurityKeyMessages.of(refused.error()));
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    bridge.get(options.publicKeyOptionsJson(),
        outcome -> answered(bound.get(), sessionId.get(), options, bindingOfCeremony, outcome));
  }

  private void answered(BoundSubject bound, SessionId sessionId, CeremonyOptions options,
                        CeremonyBinding binding, WebAuthnClientOutcome outcome) {
    if (answered) {
      return;
    }
    if (!(outcome instanceof WebAuthnClientOutcome.Credential credential)) {
      logger().info("The browser answered the step-up without a key: {}", outcome);
      finished(SecurityKeyMessages.of(outcome));
      return;
    }
    Result<VerifiedAssertion, CeremonyError> verified;
    try {
      verified = ceremonies.service().finishAuthentication(options.id(), credential.json(),
          binding);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The step-up could not be checked: {}", serviceFailure.getClass().getName());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (verified instanceof Result.Failure<VerifiedAssertion, CeremonyError> refused) {
      logger().info("The step-up key was refused: {}", refused.error().code());
      if (pathLocked(bound, binding)) {
        lockedOut();
        return;
      }
      finished(SecurityKeyMessages.of(refused.error()));
      return;
    }
    VerifiedAssertion assertion = verified.getOrThrow();
    if (!assertion.tenant().equals(bound.tenant())
        || !assertion.subject().equals(bound.subject())) {
      // CWE-287: a key of another account never confirms this session
      logger().warn("A security key of another account answered the step-up; refused");
      finished(SecurityKeyMessages.REJECTED);
      return;
    }
    Result<StepUpCheck, AssuranceStoreRefusal> recorded;
    try {
      recorded = stepUps.completeStepUp(sessionId, bound.tenant(), bound.subject(),
          assertion.toProof(), requirement, route);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The step-up proof could not be recorded: {}",
          serviceFailure.getClass().getName());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (recorded instanceof Result.Failure<StepUpCheck, AssuranceStoreRefusal> failure) {
      logger().warn("The step-up proof was not recorded: {}", failure.error().code());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (!(recorded.getOrThrow() instanceof StepUpCheck.Satisfied)) {
      finished(new Message(KEY_NOT_ENOUGH, FALLBACK_NOT_ENOUGH));
      return;
    }
    answered = true;
    close();
    onSatisfied.run();
  }

  /**
   * Architecture 5.4 step 5: after a refused assertion, whether the account's security-key
   * path is locked now - by the failure just counted, which reached the threshold, or earlier.
   * The answer of {@code finishAuthentication} alone does not tell: its
   * {@link CeremonyError.Throttled} also stands for a credential-check gate that deferred the
   * check under load (JS-SEC-063), which is no lockout and must not end the session. A counter
   * that does not answer ends nothing; the path itself still refuses the next key.
   */
  private boolean pathLocked(BoundSubject bound, CeremonyBinding binding) {
    Result<Optional<Duration>, CeremonyError> lockout;
    try {
      lockout = ceremonies.service().securityKeyLockout(bound.subject(), binding);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The lockout of the security-key path could not be read: {}",
          serviceFailure.getClass().getName());
      return false;
    }
    if (lockout instanceof Result.Failure<Optional<Duration>, CeremonyError> failure) {
      logger().warn("The lockout of the security-key path could not be read: {}",
          failure.error().code());
      return false;
    }
    return lockout.getOrThrow().isPresent();
  }

  /**
   * Architecture 5.4 step 5: the failures of the step-up count on the account's security-key
   * path; once it is locked, the session ends.
   */
  private void lockedOut() {
    logger().warn("The security-key path is locked during a step-up; the session is ended");
    answered = true;
    close();
    try {
      if (!VaadinSessionRevocation.endCurrentSession(REASON_LOCKED_OUT)) {
        VaadinAuthenticationAssurance.forgetCurrent();
      }
    } catch (RuntimeException endFailure) {
      logger().warn("The session could not be ended after the step-up lockout: {}",
          endFailure.getClass().getName());
    }
    onCancelled.run();
  }

  /** Gives up, as the cancel button and Escape do; nothing is recorded. */
  public void cancel() {
    if (answered) {
      return;
    }
    answered = true;
    close();
    onCancelled.run();
  }

  private void finished(SecurityKeyMessages messages) {
    finished(new Message(messages.key(), messages.fallback()));
  }

  private void finished(Message text) {
    show(text);
    btnConfirm.setEnabled(true);
  }

  private void show(Message text) {
    shown = text;
    message.setText(VaadinTranslations.tr(this, text.key(), text.fallback()));
    message.setVisible(true);
  }

  private void applyTexts() {
    title.setText(VaadinTranslations.tr(this, KEY_TITLE, FALLBACK_TITLE));
    prompt.setText(totpOnly
        ? VaadinTranslations.tr(this, KEY_PROMPT_TOTP, FALLBACK_PROMPT_TOTP)
        : VaadinTranslations.tr(this, KEY_PROMPT, FALLBACK_PROMPT));
    btnConfirm.setText(VaadinTranslations.tr(this, KEY_CONFIRM, FALLBACK_CONFIRM));
    btnCancel.setText(VaadinTranslations.tr(this, KEY_CANCEL, FALLBACK_CANCEL));
    orTotp.setText(VaadinTranslations.tr(this, KEY_OR_TOTP, FALLBACK_OR_TOTP));
    if (shown != null) {
      message.setText(VaadinTranslations.tr(this, shown.key(), shown.fallback()));
    }
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }

  /** A translation key with its English fallback. */
  private record Message(String key, String fallback) {
  }
}
