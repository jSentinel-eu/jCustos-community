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
package eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.Key;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.Autocomplete;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.PendingSecondFactor;
import eu.jsentinel.jcustos.authorization.SecondFactorLogin;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryRedemption;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;

import java.io.Serial;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The recovery-code factor of the second-factor view (S8 of 00.86.00; Architecture 5.7, 7.1):
 * a field for the code and a confirm button. {@code SecondFactorView} creates it through
 * {@code recoveryCodeComponent(...)} for {@link ProofMethod#RECOVERY_CODE}.
 *
 * <p>The code is redeemed for the account of the {@link PendingSecondFactor} the view showed -
 * never for another one - through {@link RecoveryCodeService#redeem}, which runs the
 * recovery-code path with its own attempt counter. The user name of the pending login and the
 * client address ({@link VaadinClientAddress}) key that counter. The field is cleared before the
 * code is checked.</p>
 *
 * <ul>
 *   <li>Redeemed: the redemption goes to the {@code afterRedemption} hook (the view's default
 *       points to the few codes left), then the login completes with the
 *       {@link ProofMethod#RECOVERY_CODE} proof.</li>
 *   <li>{@link RecoveryCodeError.Rejected}: one generic message, and the failure is reported to
 *       the pending login (which publishes {@code SecondFactorFailedAfterPassword} and drops the
 *       login after {@code SecondFactorLogin.MAX_FAILURES}).</li>
 *   <li>{@link RecoveryCodeError.Throttled} and {@link RecoveryCodeError.Unavailable}: a message;
 *       nothing is counted against the pending login.</li>
 * </ul>
 *
 * <p><strong>Live login first (RF06).</strong> Before the code is checked, the component asks
 * whether the pending login is still the session's live one - not expired, not replaced by
 * another tab ({@code SecondFactorView.confirmStillPending()}, or
 * {@link SecondFactorLogin#stillPending(PendingSecondFactor)} for a component created without
 * the view). If it is not, the code is not checked and therefore not used up: the view returns
 * to the login, and the component shows {@link #KEY_EXPIRED}.</p>
 *
 * <p>The code is consumed when the service accepts it. Should the login then still not
 * complete - it expired or was replaced in the instant between the check and the redemption,
 * the binding failed - the code stays used and the holder signs in again with another one
 * (fail closed).</p>
 *
 * <p><strong>Translations.</strong> Keys {@link #KEY_CODE}, {@link #KEY_CONFIRM},
 * {@link #KEY_REJECTED}, {@link #KEY_THROTTLED}, {@link #KEY_UNAVAILABLE}, {@link #KEY_EXPIRED}
 * and {@link #KEY_RUNNING_LOW} with English
 * fallbacks, through {@link VaadinTranslations}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class RecoveryCodeSecondFactor extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Test ID of the code field. */
  public static final String TF_CODE_ID = "recovery-code-field";
  /** Test ID of the confirm button. */
  public static final String BTN_CONFIRM_ID = "recovery-code-btn-confirm";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "recovery-code-message";

  /** Translation key of the field label; fallback "Recovery code". */
  public static final String KEY_CODE = "jcustos.webauthn.recovery.code";
  /** Translation key of the confirm button; fallback "Confirm". */
  public static final String KEY_CONFIRM = "jcustos.webauthn.recovery.confirm";
  /** Translation key of a refused code; fallback "The recovery code was not accepted.". */
  public static final String KEY_REJECTED = "jcustos.webauthn.recovery.rejected";
  /**
   * Translation key when the path is locked; fallback "Too many attempts. Please try again
   * later.".
   */
  public static final String KEY_THROTTLED = "jcustos.webauthn.recovery.throttled";
  /**
   * Translation key when the code cannot be checked; fallback "The recovery code cannot be
   * checked at the moment. Please try again later.".
   */
  public static final String KEY_UNAVAILABLE = "jcustos.webauthn.recovery.check-unavailable";
  /**
   * Translation key when the pending login is no longer valid and the code was not checked;
   * fallback "The sign-in has expired. Please sign in again.".
   *
   * @since 00.86.00
   */
  public static final String KEY_EXPIRED = "jcustos.webauthn.recovery.login-expired";
  /**
   * Translation key of the hint after a redemption that left few codes, parameter {0};
   * fallback "Only {0} recovery codes are left. Create new ones on your account page.".
   */
  public static final String KEY_RUNNING_LOW = "jcustos.webauthn.recovery.running-low";
  /** English fallback of {@link #KEY_RUNNING_LOW}. */
  public static final String FALLBACK_RUNNING_LOW =
      "Only {0} recovery codes are left. Create new ones on your account page.";

  private static final String FALLBACK_CODE = "Recovery code";
  private static final String FALLBACK_CONFIRM = "Confirm";
  private static final String FALLBACK_REJECTED = "The recovery code was not accepted.";
  private static final String FALLBACK_THROTTLED = "Too many attempts. Please try again later.";
  private static final String FALLBACK_UNAVAILABLE = "The recovery code cannot be checked at the "
      + "moment. Please try again later.";
  private static final String FALLBACK_EXPIRED = "The sign-in has expired. Please sign in again.";

  private final transient RecoveryCodeService service;
  private final transient PendingSecondFactor pending;
  private final transient Function<AuthenticationProof, ?> complete;
  private final transient BiFunction<ProofMethod, String, ?> reportFailure;
  private final transient Consumer<RecoveryRedemption> afterRedemption;
  private final transient BooleanSupplier stillPending;
  private final TextField code = new TextField();
  private final Button btnConfirm = new Button();
  private final Span message = new Span();
  private String messageKey;
  private String messageFallback;

  /**
   * The factor for one pending login.
   *
   * @param service         the recovery-code service; non-null
   * @param pending         the pending login the view shows; non-null
   * @param complete        completes the login with the proof - the view's
   *                        {@code completeLogin}; non-null
   * @param reportFailure   reports a refused code - the view's {@code reportFailedFactor};
   *                        non-null
   * @param afterRedemption called with the redemption before the login completes; non-null
   */
  public RecoveryCodeSecondFactor(RecoveryCodeService service, PendingSecondFactor pending,
                                  Function<AuthenticationProof, ?> complete,
                                  BiFunction<ProofMethod, String, ?> reportFailure,
                                  Consumer<RecoveryRedemption> afterRedemption) {
    this(service, pending, complete, reportFailure, afterRedemption,
        () -> SecondFactorLogin.stillPending(pending).isSuccess());
  }

  /**
   * The factor for one pending login, with the check that runs before a code is redeemed.
   *
   * @param service         the recovery-code service; non-null
   * @param pending         the pending login the view shows; non-null
   * @param complete        completes the login with the proof - the view's
   *                        {@code completeLogin}; non-null
   * @param reportFailure   reports a refused code - the view's {@code reportFailedFactor};
   *                        non-null
   * @param afterRedemption called with the redemption before the login completes; non-null
   * @param stillPending    answers whether {@code pending} is still the session's live pending
   *                        login and reacts when it is not - the view's
   *                        {@code confirmStillPending}; non-null. On {@code false} no code is
   *                        checked
   * @since 00.86.00
   */
  public RecoveryCodeSecondFactor(RecoveryCodeService service, PendingSecondFactor pending,
                                  Function<AuthenticationProof, ?> complete,
                                  BiFunction<ProofMethod, String, ?> reportFailure,
                                  Consumer<RecoveryRedemption> afterRedemption,
                                  BooleanSupplier stillPending) {
    this.service = Objects.requireNonNull(service, "service must not be null");
    this.pending = Objects.requireNonNull(pending, "pending must not be null");
    this.complete = Objects.requireNonNull(complete, "complete must not be null");
    this.reportFailure = Objects.requireNonNull(reportFailure, "reportFailure must not be null");
    this.afterRedemption =
        Objects.requireNonNull(afterRedemption, "afterRedemption must not be null");
    this.stillPending = Objects.requireNonNull(stillPending, "stillPending must not be null");
    code.setId(TF_CODE_ID);
    code.setAutocomplete(Autocomplete.OFF);
    code.getElement().setAttribute("spellcheck", "false");
    code.setWidthFull();
    btnConfirm.setId(BTN_CONFIRM_ID);
    btnConfirm.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnConfirm.addClickShortcut(Key.ENTER);
    btnConfirm.addClickListener(event -> confirm());
    message.setId(MESSAGE_ID);
    message.setVisible(false);
    VerticalLayout layout = getContent();
    layout.addClassName("recovery-code-second-factor");
    layout.setPadding(false);
    layout.add(code, btnConfirm, message);
    applyTexts();
  }

  /**
   * Redeems the entered code, as the button does - but only while the pending login is still
   * the session's live one; otherwise the code is not checked and stays unused.
   */
  public void confirm() {
    String entered = code.getValue();
    code.clear();
    if (entered == null || entered.isBlank()) {
      return;
    }
    if (!stillPending.getAsBoolean()) {
      // RF06: a redemption would use the code up for a login that can no longer complete
      show(KEY_EXPIRED, FALLBACK_EXPIRED);
      return;
    }
    Result<RecoveryRedemption, RecoveryCodeError> redeemed;
    SecretValue presented = SecretValue.ofString(entered);
    try {
      redeemed = service.redeem(pending.tenant(), pending.subject(),
          LoginAttemptContext.now(pending.username(),
              VaadinClientAddress.current().orElse(null), null),
          presented);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The recovery code could not be checked: {}",
          serviceFailure.getClass().getName());
      show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
      return;
    } finally {
      presented.destroy();
    }
    if (redeemed instanceof Result.Failure<RecoveryRedemption, RecoveryCodeError> refused) {
      switch (refused.error()) {
        case RecoveryCodeError.Rejected rejected -> {
          show(KEY_REJECTED, FALLBACK_REJECTED);
          reportFailure.apply(ProofMethod.RECOVERY_CODE, rejected.code());
        }
        case RecoveryCodeError.Throttled throttled -> show(KEY_THROTTLED, FALLBACK_THROTTLED);
        default -> show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
      }
      return;
    }
    RecoveryRedemption redemption = redeemed.getOrThrow();
    try {
      afterRedemption.accept(redemption);
    } catch (RuntimeException hookFailure) {
      logger().warn("The recovery-code hook failed: {}", hookFailure.getClass().getName());
    }
    complete.apply(redemption.proof());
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
