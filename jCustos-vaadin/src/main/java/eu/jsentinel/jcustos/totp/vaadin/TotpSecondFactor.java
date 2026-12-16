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
import com.vaadin.flow.component.Key;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerification;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.PendingSecondFactor;
import eu.jsentinel.jcustos.authorization.SecondFactorLogin;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;

import java.io.Serial;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The TOTP factor of the second-factor view (T4 of 00.86.00; TOTP concept A.5, A.6): a field for
 * the code of the authenticator app, a confirm button and - when the pending login offers it - a
 * switch to the recovery code. {@code SecondFactorView} creates it through
 * {@code totpComponent(...)} for {@link ProofMethod#TOTP}.
 *
 * <p>The code is checked for the account of the {@link PendingSecondFactor} the view showed -
 * never for another one - through {@link TotpVerificationService#verifySecondFactor}, on the
 * TOTP path with its own attempt counter, keyed on the account's subject id and the client
 * address. Blanks in the input are ignored. The field is cleared before the code is checked.</p>
 *
 * <ul>
 *   <li>Accepted: the login completes with the {@link ProofMethod#TOTP} proof
 *       ({@code {PASSWORD, TOTP}}, multi-factor).</li>
 *   <li>{@link TotpVerificationError.Rejected} - a wrong code, a code used before (replay), a
 *       code of an account without TOTP or with a hardware requirement: one generic message, and
 *       the failure is reported to the pending login (which publishes
 *       {@code SecondFactorFailedAfterPassword} and drops the login after
 *       {@code SecondFactorLogin.MAX_FAILURES}). The precise reason is in the audit trail
 *       ({@code TotpRejected}).</li>
 *   <li>{@link TotpVerificationError.Throttled}: a message; nothing is counted against the
 *       pending login, the TOTP path itself refuses.</li>
 *   <li>Anything else: a message that the code cannot be checked; nothing is counted.</li>
 * </ul>
 *
 * <p><strong>Live login first (RF06).</strong> Before the code is checked, the component asks
 * whether the pending login is still the session's live one - not expired, not replaced by
 * another tab ({@code SecondFactorView.confirmStillPending()}, or
 * {@link SecondFactorLogin#stillPending(PendingSecondFactor)} for a component created without
 * the view). If it is not, the code is not checked: the account's last accepted time step does
 * not advance and no {@code TotpVerified} is audited for a login that cannot complete. The view
 * returns to the login, and the component shows {@link #KEY_EXPIRED}.</p>
 *
 * <p><strong>Lost app.</strong> When the pending login also offers
 * {@link ProofMethod#RECOVERY_CODE}, the button {@link #BTN_USE_RECOVERY_CODE_ID} switches the
 * view to it.</p>
 *
 * <p><strong>Translations.</strong> Keys {@code jcustos.totp.second-factor.*} named by the
 * {@code KEY_…} constants, with English fallbacks, through {@link VaadinTranslations}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class TotpSecondFactor extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Test ID of the code field. */
  public static final String TF_CODE_ID = "totp-second-factor-code";
  /** Test ID of the confirm button. */
  public static final String BTN_CONFIRM_ID = "totp-second-factor-btn-confirm";
  /** Test ID of the button that switches to the recovery code. */
  public static final String BTN_USE_RECOVERY_CODE_ID = "totp-second-factor-btn-recovery";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "totp-second-factor-message";

  /** Translation key of the field label; fallback "Code from your authenticator app". */
  public static final String KEY_CODE = "jcustos.totp.second-factor.code";
  /** Translation key of the confirm button; fallback "Confirm". */
  public static final String KEY_CONFIRM = "jcustos.totp.second-factor.confirm";
  /**
   * Translation key of the switch to the recovery code; fallback "Lost your app? Use a recovery
   * code".
   */
  public static final String KEY_USE_RECOVERY_CODE = "jcustos.totp.second-factor.use-recovery-code";
  /** Translation key of a refused code; fallback "The code was not accepted.". */
  public static final String KEY_REJECTED = "jcustos.totp.second-factor.rejected";
  /**
   * Translation key when the path is locked; fallback "Too many attempts. Please try again
   * later.".
   */
  public static final String KEY_THROTTLED = "jcustos.totp.second-factor.throttled";
  /**
   * Translation key when the code cannot be checked; fallback "The code cannot be checked at the
   * moment. Please try again later.".
   */
  public static final String KEY_UNAVAILABLE = "jcustos.totp.second-factor.unavailable";
  /**
   * Translation key when the pending login is no longer valid and the code was not checked;
   * fallback "The sign-in has expired. Please sign in again.".
   *
   * @since 00.86.00
   */
  public static final String KEY_EXPIRED = "jcustos.totp.second-factor.login-expired";

  private static final String FALLBACK_CODE = "Code from your authenticator app";
  private static final String FALLBACK_CONFIRM = "Confirm";
  private static final String FALLBACK_USE_RECOVERY_CODE = "Lost your app? Use a recovery code";
  private static final String FALLBACK_REJECTED = "The code was not accepted.";
  private static final String FALLBACK_THROTTLED = "Too many attempts. Please try again later.";
  private static final String FALLBACK_UNAVAILABLE =
      "The code cannot be checked at the moment. Please try again later.";
  private static final String FALLBACK_EXPIRED = "The sign-in has expired. Please sign in again.";

  private final transient TotpVerificationService service;
  private final transient PendingSecondFactor pending;
  private final transient Function<AuthenticationProof, ?> complete;
  private final transient BiFunction<ProofMethod, String, ?> reportFailure;
  private final transient Consumer<ProofMethod> switchTo;
  private final transient BooleanSupplier stillPending;
  private final TextField code = TotpUi.codeField(TF_CODE_ID);
  private final Button btnConfirm = new Button();
  private final Button btnUseRecoveryCode = new Button();
  private final Span message = new Span();
  private String messageKey;
  private String messageFallback;

  /**
   * The factor for one pending login.
   *
   * @param service       the TOTP verification service; non-null
   * @param pending       the pending login the view shows; non-null
   * @param complete      completes the login with the proof - the view's
   *                      {@code completeLogin}; non-null
   * @param reportFailure reports a refused code - the view's {@code reportFailedFactor};
   *                      non-null
   * @param switchTo      switches the view to another offered factor - the view's
   *                      {@code selectFactor}; non-null
   */
  public TotpSecondFactor(TotpVerificationService service, PendingSecondFactor pending,
                          Function<AuthenticationProof, ?> complete,
                          BiFunction<ProofMethod, String, ?> reportFailure,
                          Consumer<ProofMethod> switchTo) {
    this(service, pending, complete, reportFailure, switchTo,
        () -> SecondFactorLogin.stillPending(pending).isSuccess());
  }

  /**
   * The factor for one pending login, with the check that runs before a code is checked.
   *
   * @param service       the TOTP verification service; non-null
   * @param pending       the pending login the view shows; non-null
   * @param complete      completes the login with the proof - the view's
   *                      {@code completeLogin}; non-null
   * @param reportFailure reports a refused code - the view's {@code reportFailedFactor};
   *                      non-null
   * @param switchTo      switches the view to another offered factor - the view's
   *                      {@code selectFactor}; non-null
   * @param stillPending  answers whether {@code pending} is still the session's live pending
   *                      login and reacts when it is not - the view's
   *                      {@code confirmStillPending}; non-null. On {@code false} no code is
   *                      checked
   * @since 00.86.00
   */
  public TotpSecondFactor(TotpVerificationService service, PendingSecondFactor pending,
                          Function<AuthenticationProof, ?> complete,
                          BiFunction<ProofMethod, String, ?> reportFailure,
                          Consumer<ProofMethod> switchTo, BooleanSupplier stillPending) {
    this.service = Objects.requireNonNull(service, "service must not be null");
    this.pending = Objects.requireNonNull(pending, "pending must not be null");
    this.complete = Objects.requireNonNull(complete, "complete must not be null");
    this.reportFailure = Objects.requireNonNull(reportFailure, "reportFailure must not be null");
    this.switchTo = Objects.requireNonNull(switchTo, "switchTo must not be null");
    this.stillPending = Objects.requireNonNull(stillPending, "stillPending must not be null");
    code.setWidthFull();
    btnConfirm.setId(BTN_CONFIRM_ID);
    btnConfirm.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnConfirm.addClickShortcut(Key.ENTER);
    btnConfirm.addClickListener(event -> confirm());
    btnUseRecoveryCode.setId(BTN_USE_RECOVERY_CODE_ID);
    btnUseRecoveryCode.addThemeVariants(ButtonVariant.LUMO_TERTIARY);
    btnUseRecoveryCode.addClickListener(event -> useRecoveryCode());
    btnUseRecoveryCode.setVisible(pending.offers(ProofMethod.RECOVERY_CODE));
    message.setId(MESSAGE_ID);
    message.setVisible(false);
    VerticalLayout layout = getContent();
    layout.addClassName("totp-second-factor");
    layout.setPadding(false);
    layout.add(code, btnConfirm, message, btnUseRecoveryCode);
    applyTexts();
  }

  /**
   * Checks the entered code, as the button does - but only while the pending login is still the
   * session's live one; otherwise the code is not checked.
   */
  public void confirm() {
    String typed = code.getValue();
    code.clear();
    Optional<SecretValue> entered = TotpUi.codeOf(typed);
    if (entered.isEmpty()) {
      return;
    }
    SecretValue presented = entered.get();
    if (!stillPending.getAsBoolean()) {
      // RF06: a check would advance the last accepted step for a login that cannot complete
      presented.destroy();
      show(KEY_EXPIRED, FALLBACK_EXPIRED);
      return;
    }
    Result<TotpVerification, TotpVerificationError> verified;
    try {
      verified = service.verifySecondFactor(pending.tenant(), pending.subject(),
          TotpUi.attempt(pending.subject(), null), presented);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The TOTP code could not be checked: {}",
          serviceFailure.getClass().getName());
      show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
      return;
    } finally {
      presented.destroy();
    }
    if (verified instanceof Result.Failure<TotpVerification, TotpVerificationError> refused) {
      switch (refused.error()) {
        case TotpVerificationError.Rejected rejected -> {
          show(KEY_REJECTED, FALLBACK_REJECTED);
          reportFailure.apply(ProofMethod.TOTP, rejected.code());
        }
        case TotpVerificationError.Throttled throttled -> show(KEY_THROTTLED, FALLBACK_THROTTLED);
        default -> show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
      }
      return;
    }
    complete.apply(verified.getOrThrow().proof());
  }

  /** Switches the view to the recovery code, as the button does. */
  public void useRecoveryCode() {
    if (pending.offers(ProofMethod.RECOVERY_CODE)) {
      switchTo.accept(ProofMethod.RECOVERY_CODE);
    }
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
    btnUseRecoveryCode.setText(
        VaadinTranslations.tr(this, KEY_USE_RECOVERY_CODE, FALLBACK_USE_RECOVERY_CODE));
    if (messageKey != null) {
      message.setText(VaadinTranslations.tr(this, messageKey, messageFallback));
    }
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
