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

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.BoundSubject;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerification;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;

import java.io.Serial;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

/**
 * Confirms a step-up with a TOTP code (T4 of 00.86.00; TOTP concept A.1, A.5; Architecture 5.4):
 * a field and a confirm button that complete the {@link StepUpRequirement} of the signed-in
 * session through {@link TotpVerificationService#stepUp}. {@link TotpStepUpDialog} wraps it in a
 * dialog of its own; {@code StepUpDialog.withTotp(...)} of {@code jCustos-webauthn-vaadin} shows
 * it next to the security key.
 *
 * <ol>
 *   <li>The code is checked for the subject bound to the session - never another one - on the
 *       TOTP path with its own counter (keyed on the subject id and the client address).</li>
 *   <li>Accepted: the service records the {@code TOTP} proof in the session's assurance and audits
 *       {@code StepUpSatisfied}; {@code onSatisfied} runs.</li>
 *   <li>A requirement that a TOTP code cannot meet - one without {@code TOTP}, or with a minimum
 *       level above multi-factor such as {@code PHISHING_RESISTANT} - is never asked: the form
 *       shows {@link #KEY_NOT_OFFERED} and checks nothing ({@link #isOffered()} is
 *       {@code false}), and so is an account without an active TOTP credential or whose rule
 *       does not accept TOTP.</li>
 *   <li>A refused code shows one generic message. After every refused code, and after a
 *       {@link TotpVerificationError.Throttled} answer, the form asks the path whether it is
 *       locked now ({@link TotpVerificationService#lockout}): a lockout ends the session
 *       ({@link #REASON_LOCKED_OUT}) and runs {@code onLockedOut}; a check deferred under load
 *       only shows {@link #KEY_THROTTLED}, and the session stays.</li>
 * </ol>
 *
 * <p><strong>Translations.</strong> Keys {@code jcustos.totp.step-up.*} named by the
 * {@code KEY_…} constants, with English fallbacks, through {@link VaadinTranslations}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class TotpStepUpForm extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Audit reason of the session ended because the TOTP path locked during a step-up. */
  public static final String REASON_LOCKED_OUT = "StepUpLockedOut";

  /** Test ID of the code field. */
  public static final String TF_CODE_ID = "totp-step-up-code";
  /** Test ID of the confirm button. */
  public static final String BTN_CONFIRM_ID = "totp-step-up-btn-confirm";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "totp-step-up-message";

  /** Translation key of the field label; fallback "Code from your authenticator app". */
  public static final String KEY_CODE = "jcustos.totp.step-up.code";
  /** Translation key of the confirm button; fallback "Confirm with code". */
  public static final String KEY_CONFIRM = "jcustos.totp.step-up.confirm";
  /** Translation key of a refused code; fallback "The code was not accepted.". */
  public static final String KEY_REJECTED = "jcustos.totp.step-up.rejected";
  /**
   * Translation key when the check was deferred; fallback "Too many attempts. Please try again
   * later.".
   */
  public static final String KEY_THROTTLED = "jcustos.totp.step-up.throttled";
  /**
   * Translation key when the step cannot be confirmed with a code; fallback "This step cannot be
   * confirmed with your authenticator app.".
   */
  public static final String KEY_NOT_OFFERED = "jcustos.totp.step-up.not-offered";
  /**
   * Translation key when the code cannot be checked; fallback "The code cannot be checked at the
   * moment. Please try again later.".
   */
  public static final String KEY_UNAVAILABLE = "jcustos.totp.step-up.unavailable";

  private static final String FALLBACK_CODE = "Code from your authenticator app";
  private static final String FALLBACK_CONFIRM = "Confirm with code";
  private static final String FALLBACK_REJECTED = "The code was not accepted.";
  private static final String FALLBACK_THROTTLED = "Too many attempts. Please try again later.";
  private static final String FALLBACK_NOT_OFFERED =
      "This step cannot be confirmed with your authenticator app.";
  private static final String FALLBACK_UNAVAILABLE =
      "The code cannot be checked at the moment. Please try again later.";

  private final transient TotpVerificationService service;
  private final transient StepUpRequirement requirement;
  private final String route;
  private final transient Runnable onSatisfied;
  private final transient Runnable onLockedOut;
  private final TextField code = TotpUi.codeField(TF_CODE_ID);
  private final Button btnConfirm = new Button();
  private final Span message = new Span();
  private String messageKey;
  private String messageFallback;
  private boolean finished;

  /**
   * The form for one step-up.
   *
   * @param service     the TOTP verification service; non-null
   * @param requirement the proof to ask for; non-null
   * @param route       the route or action that asked, for the audit; non-null
   * @param onSatisfied called once after the session met the requirement; non-null
   * @param onLockedOut called once after the session was ended for a locked TOTP path; non-null
   */
  public TotpStepUpForm(TotpVerificationService service, StepUpRequirement requirement,
                        String route, Runnable onSatisfied, Runnable onLockedOut) {
    this.service = Objects.requireNonNull(service, "service must not be null");
    this.requirement = Objects.requireNonNull(requirement, "requirement must not be null");
    this.route = Objects.requireNonNull(route, "route must not be null");
    this.onSatisfied = Objects.requireNonNull(onSatisfied, "onSatisfied must not be null");
    this.onLockedOut = Objects.requireNonNull(onLockedOut, "onLockedOut must not be null");
    code.setWidthFull();
    btnConfirm.setId(BTN_CONFIRM_ID);
    btnConfirm.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnConfirm.addClickListener(event -> confirm());
    message.setId(MESSAGE_ID);
    message.setVisible(false);
    VerticalLayout layout = getContent();
    layout.addClassName("totp-step-up");
    layout.setPadding(false);
    layout.add(code, btnConfirm, message);
    if (!isOffered()) {
      code.setVisible(false);
      btnConfirm.setVisible(false);
      show(KEY_NOT_OFFERED, FALLBACK_NOT_OFFERED);
    }
    applyTexts();
  }

  /**
   * Whether a TOTP code can confirm this step for the subject bound to the session: the
   * requirement accepts it ({@link TotpVerificationService#acceptsTotp}) and the account holds an
   * active credential its rule accepts ({@link TotpVerificationService#offers}).
   *
   * @return {@code true} when the form asks for a code
   */
  public boolean isOffered() {
    if (!TotpVerificationService.acceptsTotp(requirement)) {
      return false;
    }
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    try {
      return bound.isPresent() && service.offers(bound.get().tenant(), bound.get().subject());
    } catch (RuntimeException serviceFailure) {
      logger().warn("Whether TOTP is offered could not be decided: {}",
          serviceFailure.getClass().getName());
      return false;
    }
  }

  /** The requirement the form asks for. */
  public StepUpRequirement requirement() {
    return requirement;
  }

  /** Checks the entered code, as the button does. */
  public void confirm() {
    String typed = code.getValue();
    code.clear();
    if (finished) {
      return;
    }
    if (!TotpVerificationService.acceptsTotp(requirement)) {
      show(KEY_NOT_OFFERED, FALLBACK_NOT_OFFERED);
      return;
    }
    Optional<SecretValue> entered = TotpUi.codeOf(typed);
    if (entered.isEmpty()) {
      return;
    }
    SecretValue presented = entered.get();
    try {
      Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
      Optional<SessionId> session = TotpUi.currentSession();
      if (bound.isEmpty() || session.isEmpty()) {
        logger().warn("The TOTP step-up cannot run without a signed-in session");
        show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
        return;
      }
      // SC008 (CWE-307, CWE-639): the counter and the lockout query are keyed on the tenant
      LoginAttemptContext attempt = TotpUi.attempt(bound.get().subject(), session.get().value())
          .withTenant(bound.get().tenant());
      Result<TotpVerification, TotpVerificationError> verified;
      try {
        verified = service.stepUp(session.get(), bound.get().tenant(), bound.get().subject(),
            attempt, presented, requirement, route);
      } catch (RuntimeException serviceFailure) {
        logger().warn("The TOTP step-up could not be checked: {}",
            serviceFailure.getClass().getName());
        show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
        return;
      }
      if (verified instanceof Result.Failure<TotpVerification, TotpVerificationError> refused) {
        react(refused.error(), attempt);
        return;
      }
      finished = true;
      onSatisfied.run();
    } finally {
      presented.destroy();
    }
  }

  private void react(TotpVerificationError error, LoginAttemptContext attempt) {
    logger().info("The TOTP step-up was refused: {}", error.code());
    switch (error) {
      case TotpVerificationError.Rejected ignored -> {
        if (pathLocked(attempt)) {
          lockedOut();
        } else {
          show(KEY_REJECTED, FALLBACK_REJECTED);
        }
      }
      case TotpVerificationError.Throttled ignored -> {
        if (pathLocked(attempt)) {
          lockedOut();
        } else {
          show(KEY_THROTTLED, FALLBACK_THROTTLED);
        }
      }
      case TotpVerificationError.NotAccepted ignored -> show(KEY_NOT_OFFERED, FALLBACK_NOT_OFFERED);
      case TotpVerificationError.Unavailable ignored -> show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
    }
  }

  /**
   * Architecture 5.4 step 5: whether the TOTP path of the account is locked now. A counter that
   * does not answer ends nothing; the path itself still refuses the next code.
   */
  private boolean pathLocked(LoginAttemptContext attempt) {
    Result<Optional<Duration>, TotpVerificationError> lockout;
    try {
      lockout = service.lockout(attempt.tenant(), attempt);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The lockout of the TOTP path could not be read: {}",
          serviceFailure.getClass().getName());
      return false;
    }
    return lockout.isSuccess() && lockout.getOrThrow().isPresent();
  }

  private void lockedOut() {
    logger().warn("The TOTP path is locked during a step-up; the session is ended");
    finished = true;
    try {
      if (!VaadinSessionRevocation.endCurrentSession(REASON_LOCKED_OUT)) {
        VaadinAuthenticationAssurance.forgetCurrent();
      }
    } catch (RuntimeException endFailure) {
      logger().warn("The session could not be ended after the step-up lockout: {}",
          endFailure.getClass().getName());
    }
    onLockedOut.run();
  }

  private void show(String key, String fallback) {
    messageKey = key;
    messageFallback = fallback;
    message.setText(VaadinTranslations.tr(this, key, fallback));
    message.setVisible(true);
  }

  private void applyTexts() {
    code.setLabel(VaadinTranslations.tr(this, KEY_CODE, FALLBACK_CODE));
    btnConfirm.setText(VaadinTranslations.tr(this, KEY_CONFIRM, FALLBACK_CONFIRM));
    if (messageKey != null) {
      message.setText(VaadinTranslations.tr(this, messageKey, messageFallback));
    }
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
