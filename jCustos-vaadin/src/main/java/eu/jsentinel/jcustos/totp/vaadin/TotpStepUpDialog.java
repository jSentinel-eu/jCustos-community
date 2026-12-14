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

import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.dialog.Dialog;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;

import java.io.Serial;
import java.util.Objects;

/**
 * The step-up dialog with a TOTP code (T4 of 00.86.00; TOTP concept A.1, A.5; Architecture 5.4,
 * 7.1) for applications without security keys. It asks the signed-in user for a code of their
 * authenticator app through a {@link TotpStepUpForm} and reports the outcome to the caller -
 * normally the {@code StepUpGuard} of {@code jCustos-vaadin-starter}, which then repeats the
 * navigation or the action:
 * <pre>
 * StepUpGuard.installForEveryUi(service, (requirement, route, onSatisfied, onCancelled) -&gt;
 *     new TotpStepUpDialog(totpVerification, requirement, route, onSatisfied, onCancelled)
 *         .open());
 * </pre>
 * Applications with security keys use {@code StepUpDialog.withTotp(...)} of
 * {@code jCustos-webauthn-vaadin}, which offers both.
 *
 * <ul>
 *   <li>Accepted code: the dialog closes and calls {@code onSatisfied} once.</li>
 *   <li>A locked TOTP path ends the session ({@link TotpStepUpForm#REASON_LOCKED_OUT}); the
 *       dialog closes and calls {@code onCancelled}.</li>
 *   <li>Cancel or Escape: {@code onCancelled}, nothing recorded.</li>
 *   <li>A requirement a TOTP code cannot meet, or an account without TOTP: the dialog says so
 *       and offers only cancel.</li>
 * </ul>
 *
 * <p><strong>Translations.</strong> Keys {@code jcustos.totp.step-up.*} named by the
 * {@code KEY_…} constants here and in {@link TotpStepUpForm}, with English fallbacks.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class TotpStepUpDialog extends Dialog implements LocaleChangeObserver {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Test ID of the dialog. */
  public static final String DIALOG_ID = "totp-step-up-dialog";
  /** Test ID of the title. */
  public static final String TITLE_ID = "totp-step-up-title";
  /** Test ID of the prompt. */
  public static final String PROMPT_ID = "totp-step-up-prompt";
  /** Test ID of the cancel button. */
  public static final String BTN_CANCEL_ID = "totp-step-up-btn-cancel";

  /** Translation key of the title; fallback "Confirmation required". */
  public static final String KEY_TITLE = "jcustos.totp.step-up.title";
  /**
   * Translation key of the prompt; fallback "Confirm this step with a code from your
   * authenticator app.".
   */
  public static final String KEY_PROMPT = "jcustos.totp.step-up.prompt";
  /** Translation key of the cancel button; fallback "Cancel". */
  public static final String KEY_CANCEL = "jcustos.totp.step-up.cancel";

  private static final String FALLBACK_TITLE = "Confirmation required";
  private static final String FALLBACK_PROMPT =
      "Confirm this step with a code from your authenticator app.";
  private static final String FALLBACK_CANCEL = "Cancel";

  private final transient Runnable onSatisfied;
  private final transient Runnable onCancelled;
  private final TotpStepUpForm form;
  private final H3 title = new H3();
  private final Span prompt = new Span();
  private final Button btnCancel = new Button();
  private boolean answered;

  /**
   * The dialog for one step-up; call {@link #open()} to show it.
   *
   * @param service     the TOTP verification service; non-null
   * @param requirement the proof to ask for; non-null
   * @param route       the route or action that asked, for the audit; non-null
   * @param onSatisfied called once after the session met the requirement; non-null
   * @param onCancelled called once when it did not; non-null
   */
  public TotpStepUpDialog(TotpVerificationService service, StepUpRequirement requirement,
                          String route, Runnable onSatisfied, Runnable onCancelled) {
    this.onSatisfied = Objects.requireNonNull(onSatisfied, "onSatisfied must not be null");
    this.onCancelled = Objects.requireNonNull(onCancelled, "onCancelled must not be null");
    this.form = new TotpStepUpForm(service, requirement, route, this::satisfied,
        this::lockedOut);
    setId(DIALOG_ID);
    setModal(true);
    setCloseOnOutsideClick(false);
    setCloseOnEsc(true);
    addDialogCloseActionListener(event -> cancel());
    title.setId(TITLE_ID);
    prompt.setId(PROMPT_ID);
    btnCancel.setId(BTN_CANCEL_ID);
    btnCancel.addClickListener(event -> cancel());
    VerticalLayout layout = new VerticalLayout(title, prompt, form, btnCancel);
    layout.addClassName("jcustos-totp-step-up");
    layout.setPadding(false);
    add(layout);
    applyTexts();
  }

  /** @return the form inside the dialog */
  public TotpStepUpForm form() {
    return form;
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

  private void satisfied() {
    if (answered) {
      return;
    }
    answered = true;
    close();
    onSatisfied.run();
  }

  private void lockedOut() {
    if (answered) {
      return;
    }
    answered = true;
    close();
    onCancelled.run();
  }

  private void applyTexts() {
    title.setText(VaadinTranslations.tr(this, KEY_TITLE, FALLBACK_TITLE));
    prompt.setText(VaadinTranslations.tr(this, KEY_PROMPT, FALLBACK_PROMPT));
    btnCancel.setText(VaadinTranslations.tr(this, KEY_CANCEL, FALLBACK_CANCEL));
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
