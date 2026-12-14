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
import com.vaadin.flow.component.AttachEvent;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.DetachEvent;
import com.vaadin.flow.component.Svg;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.function.SerializableFunction;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.BoundSubject;
import eu.jsentinel.jcustos.authentication.totp.service.TotpActivation;
import eu.jsentinel.jcustos.authentication.totp.service.TotpCredentialSummary;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolment;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.io.Serial;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * The TOTP entry of the account page (T4 of 00.86.00; TOTP concept A.4, A.6), next to the
 * security keys and the recovery codes: set up an authenticator app with a QR code, set it up
 * again on a new device, or remove it.
 *
 * <ol>
 *   <li><strong>Set up.</strong> {@link #BTN_START_ID} starts an enrolment for the subject bound
 *       to the session ({@link TotpEnrolmentService#start}). The panel shows the {@code otpauth}
 *       URI as a QR code ({@link QrCode}, SVG, error correction level M - no third-party
 *       library, decision TOTP-2 a), the key for manual entry in groups of four, and until when
 *       the set-up is valid. The service's {@link SecretValue} copies of the URI and the key are
 *       destroyed once rendered, and the URI is encoded from its characters without becoming a
 *       {@link String} ({@link QrCode#encode(char[], QrCode.Ecc)}). What the page has to show
 *       stays until the set-up closes: the QR code as SVG markup and the grouped key as a
 *       {@link String} in the panel and in the text of its element - Java strings cannot be
 *       overwritten, so these copies are left to the garbage collector.</li>
 *   <li><strong>Confirm.</strong> The holder types the code the app shows; the enrolment is
 *       confirmed with it ({@link TotpEnrolmentService#confirm}) on the TOTP path. A wrong code
 *       keeps the set-up open; a correct one activates the credential and removes the QR code
 *       and the key from the page.</li>
 *   <li><strong>Set up again</strong> replaces the credential atomically on confirmation;
 *       <strong>Remove</strong> asks once more and removes it. Both need a fresh second factor,
 *       as does every start of an account that holds one; the first set-up of an account without
 *       any second factor accepts a fresh password.</li>
 * </ol>
 *
 * <p><strong>Fresh proof.</strong> When the session holds no fresh proof, the panel says so and
 * calls {@link #onFreshProofRequired(StepUpRequirement)} - the place for the application's
 * step-up dialog ({@link TotpStepUpDialog} or {@code StepUpDialog} of
 * {@code jCustos-webauthn-vaadin}); after the proof, {@link #retryPending()} repeats the start or
 * the removal.</p>
 *
 * <p><strong>Secret on the page.</strong> The QR code and the manual key carry the TOTP secret.
 * They are shown only to the signed-in holder, never logged, and taken off the page once the
 * set-up is confirmed or cancelled, or the panel is detached; the enrolment token is kept in a
 * transient field and destroyed with them. Like every Vaadin component state, the shown key is
 * part of the session while it is displayed - an application that serialises or replicates
 * sessions holds it for that time.</p>
 *
 * <p><strong>Account name.</strong> The app lists the credential under the issuer of the
 * service and the account name the application gives the constructor - the user name or e-mail
 * address, never the internal subject id (TOTP concept A.4): the label ends up in a third-party,
 * often cloud-synchronised app. There is deliberately no default. A subclass may refine it with
 * {@link #accountNameOf(BoundSubject)}. A name that is blank, contains a colon or a control
 * character starts nothing; the panel logs the configuration error and shows
 * {@link #KEY_UNAVAILABLE}.</p>
 *
 * <p><strong>Translations.</strong> Keys {@code jcustos.totp.enrolment.*} named by the
 * {@code KEY_…} constants, with English fallbacks, through {@link VaadinTranslations}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class TotpEnrolmentPanel extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Test ID of the title. */
  public static final String TITLE_ID = "totp-enrolment-title";
  /** Test ID of the line on the account's state. */
  public static final String STATUS_ID = "totp-enrolment-status";
  /** Test ID of the button that starts a set-up. */
  public static final String BTN_START_ID = "totp-enrolment-btn-start";
  /** Test ID of the button that asks to remove the app. */
  public static final String BTN_REMOVE_ID = "totp-enrolment-btn-remove";
  /** Test ID of the container of the open set-up. */
  public static final String SETUP_ID = "totp-enrolment-setup";
  /** Test ID of the instructions. */
  public static final String INSTRUCTIONS_ID = "totp-enrolment-instructions";
  /** Test ID of the QR code. */
  public static final String QR_ID = "totp-enrolment-qr";
  /** Test ID of the key for manual entry. */
  public static final String MANUAL_KEY_ID = "totp-enrolment-manual-key";
  /** Test ID of the line on the validity of the set-up. */
  public static final String EXPIRES_ID = "totp-enrolment-expires";
  /** Test ID of the code field. */
  public static final String TF_CODE_ID = "totp-enrolment-code";
  /** Test ID of the button that confirms the set-up. */
  public static final String BTN_CONFIRM_ID = "totp-enrolment-btn-confirm";
  /** Test ID of the button that cancels the set-up. */
  public static final String BTN_CANCEL_ID = "totp-enrolment-btn-cancel";
  /** Test ID of the question before a removal. */
  public static final String REMOVE_QUESTION_ID = "totp-enrolment-remove-question";
  /** Test ID of the button that confirms the removal. */
  public static final String BTN_CONFIRM_REMOVE_ID = "totp-enrolment-btn-confirm-remove";
  /** Test ID of the button that keeps the app. */
  public static final String BTN_KEEP_ID = "totp-enrolment-btn-keep";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "totp-enrolment-message";

  /** Log code of an account name the {@code otpauth} label cannot carry. */
  static final String ACCOUNT_NAME_INVALID = "totp/account-name-invalid";

  /** The quiet zone around the QR code, in modules. */
  static final int QR_BORDER = QrCode.DEFAULT_BORDER;

  /** Translation key of the title; fallback "Authenticator app". */
  public static final String KEY_TITLE = "jcustos.totp.enrolment.title";
  /** Translation key without a credential; fallback "No authenticator app is set up.". */
  public static final String KEY_STATUS_NONE = "jcustos.totp.enrolment.status-none";
  /**
   * Translation key with a credential, parameter {0} the date of the set-up; fallback "An
   * authenticator app is set up (since {0}).".
   */
  public static final String KEY_STATUS_ACTIVE = "jcustos.totp.enrolment.status-active";
  /** Translation key of the start button; fallback "Set up authenticator app". */
  public static final String KEY_START = "jcustos.totp.enrolment.start";
  /** Translation key of the start button with a credential; fallback "Set up again". */
  public static final String KEY_START_AGAIN = "jcustos.totp.enrolment.start-again";
  /** Translation key of the remove button; fallback "Remove". */
  public static final String KEY_REMOVE = "jcustos.totp.enrolment.remove";
  /**
   * Translation key of the instructions; fallback "Scan the QR code with your authenticator app
   * or enter the key by hand. Then enter the code the app shows.".
   */
  public static final String KEY_INSTRUCTIONS = "jcustos.totp.enrolment.instructions";
  /** Translation key of the label of the QR code; fallback "QR code for your authenticator app". */
  public static final String KEY_QR_LABEL = "jcustos.totp.enrolment.qr-label";
  /** Translation key before the manual key, parameter {0} the key; fallback "Key: {0}". */
  public static final String KEY_MANUAL_KEY = "jcustos.totp.enrolment.manual-key";
  /**
   * Translation key of the validity, parameter {0} the time; fallback "Complete the set-up by
   * {0}.".
   */
  public static final String KEY_EXPIRES = "jcustos.totp.enrolment.expires";
  /** Translation key of the code field; fallback "Code from the app". */
  public static final String KEY_CODE = "jcustos.totp.enrolment.code";
  /** Translation key of the confirm button; fallback "Activate". */
  public static final String KEY_CONFIRM = "jcustos.totp.enrolment.confirm";
  /** Translation key of the cancel button; fallback "Cancel". */
  public static final String KEY_CANCEL = "jcustos.totp.enrolment.cancel";
  /**
   * Translation key of the removal question; fallback "Remove the authenticator app? Codes from
   * it will no longer be accepted.".
   */
  public static final String KEY_REMOVE_QUESTION = "jcustos.totp.enrolment.remove-question";
  /** Translation key of the button that confirms the removal; fallback "Remove app". */
  public static final String KEY_CONFIRM_REMOVE = "jcustos.totp.enrolment.confirm-remove";
  /** Translation key of the button that keeps the app; fallback "Keep". */
  public static final String KEY_KEEP = "jcustos.totp.enrolment.keep";
  /** Translation key after activation; fallback "The authenticator app is set up.". */
  public static final String KEY_ACTIVATED = "jcustos.totp.enrolment.activated";
  /** Translation key after removal; fallback "The authenticator app was removed.". */
  public static final String KEY_REMOVED = "jcustos.totp.enrolment.removed";
  /**
   * Translation key of a refused code; fallback "The code was not accepted. Check the time on
   * your device and try again.".
   */
  public static final String KEY_CODE_REJECTED = "jcustos.totp.enrolment.code-rejected";
  /**
   * Translation key of an expired or unknown set-up; fallback "The set-up has expired. Please
   * start again.".
   */
  public static final String KEY_EXPIRED = "jcustos.totp.enrolment.expired";
  /**
   * Translation key when a fresh proof is missing; fallback "Confirm your sign-in first, then try
   * again.".
   */
  public static final String KEY_FRESH_PROOF = "jcustos.totp.enrolment.fresh-proof";
  /**
   * Translation key when the account may not use TOTP; fallback "An authenticator app cannot be
   * used for this account.".
   */
  public static final String KEY_NOT_ALLOWED = "jcustos.totp.enrolment.not-allowed";
  /**
   * Translation key when the rule needs the app; fallback "The authenticator app cannot be
   * removed: your account needs a second factor.".
   */
  public static final String KEY_REMOVAL_REFUSED = "jcustos.totp.enrolment.removal-refused";
  /** Translation key when locked; fallback "Too many attempts. Please try again later.". */
  public static final String KEY_THROTTLED = "jcustos.totp.enrolment.throttled";
  /**
   * Translation key when the service cannot answer; fallback "The authenticator app cannot be
   * changed at the moment. Please try again later.".
   */
  public static final String KEY_UNAVAILABLE = "jcustos.totp.enrolment.unavailable";
  /** Translation key without a signed-in session; fallback "Please sign in first.". */
  public static final String KEY_NOT_SIGNED_IN = "jcustos.totp.enrolment.not-signed-in";

  private static final String FALLBACK_TITLE = "Authenticator app";
  private static final String FALLBACK_STATUS_NONE = "No authenticator app is set up.";
  private static final String FALLBACK_STATUS_ACTIVE =
      "An authenticator app is set up (since {0}).";
  private static final String FALLBACK_START = "Set up authenticator app";
  private static final String FALLBACK_START_AGAIN = "Set up again";
  private static final String FALLBACK_REMOVE = "Remove";
  private static final String FALLBACK_INSTRUCTIONS = "Scan the QR code with your authenticator "
      + "app or enter the key by hand. Then enter the code the app shows.";
  private static final String FALLBACK_QR_LABEL = "QR code for your authenticator app";
  private static final String FALLBACK_MANUAL_KEY = "Key: {0}";
  private static final String FALLBACK_EXPIRES = "Complete the set-up by {0}.";
  private static final String FALLBACK_CODE = "Code from the app";
  private static final String FALLBACK_CONFIRM = "Activate";
  private static final String FALLBACK_CANCEL = "Cancel";
  private static final String FALLBACK_REMOVE_QUESTION =
      "Remove the authenticator app? Codes from it will no longer be accepted.";
  private static final String FALLBACK_CONFIRM_REMOVE = "Remove app";
  private static final String FALLBACK_KEEP = "Keep";
  private static final String FALLBACK_ACTIVATED = "The authenticator app is set up.";
  private static final String FALLBACK_REMOVED = "The authenticator app was removed.";
  private static final String FALLBACK_CODE_REJECTED =
      "The code was not accepted. Check the time on your device and try again.";
  private static final String FALLBACK_EXPIRED = "The set-up has expired. Please start again.";
  private static final String FALLBACK_FRESH_PROOF = "Confirm your sign-in first, then try again.";
  private static final String FALLBACK_NOT_ALLOWED =
      "An authenticator app cannot be used for this account.";
  private static final String FALLBACK_REMOVAL_REFUSED =
      "The authenticator app cannot be removed: your account needs a second factor.";
  private static final String FALLBACK_THROTTLED = "Too many attempts. Please try again later.";
  private static final String FALLBACK_UNAVAILABLE =
      "The authenticator app cannot be changed at the moment. Please try again later.";
  private static final String FALLBACK_NOT_SIGNED_IN = "Please sign in first.";

  /** What waits for a fresh proof. */
  private enum Pending { NONE, START, REMOVE }

  /** A translation key with its English fallback and parameters. */
  private record Text(String key, String fallback, Object... params) {
  }

  /**
   * The open set-up: the account it belongs to, its token and the grouped key shown, never
   * serialised. {@link #toString()} masks the key (JS-SEC-127, CWE-532); the token masks itself.
   */
  private record OpenSetUp(TenantId tenant, SubjectId subject, SecretValue token,
                           Instant expiresAt, String manualKey) {
    @Override
    public String toString() {
      return "OpenSetUp[tenant=" + tenant + ", subject=" + subject + ", token=" + token
          + ", expiresAt=" + expiresAt + ", manualKey=***]";
    }
  }

  private final transient TotpEnrolmentService service;
  private final SerializableFunction<BoundSubject, String> accountNames;
  private final H3 title = new H3();
  private final Span status = new Span();
  private final Button btnStart = new Button();
  private final Button btnRemove = new Button();
  private final VerticalLayout setup = new VerticalLayout();
  private final Paragraph instructions = new Paragraph();
  private final Svg qr = new Svg();
  private final Span manualKey = new Span();
  private final Span expires = new Span();
  private final TextField code = TotpUi.codeField(TF_CODE_ID);
  private final Button btnConfirm = new Button();
  private final Button btnCancel = new Button();
  private final Span removeQuestion = new Span();
  private final Button btnConfirmRemove = new Button();
  private final Button btnKeep = new Button();
  private final HorizontalLayout removal;
  private final Span message = new Span();

  private transient OpenSetUp open;
  /** The account's credential as last read; {@code null} when it has none. */
  private transient TotpCredentialSummary credential;
  private Pending pending = Pending.NONE;
  private Text shownMessage;

  /**
   * A panel for the subject bound to the current session.
   *
   * @param service      the enrolment service; non-null
   * @param accountNames the name the authenticator app shows for the account, next to the
   *                     issuer - the user name or e-mail address of the bound subject, not its
   *                     internal subject id (TOTP concept A.4); non-blank, without a colon or a
   *                     control character; non-null
   */
  public TotpEnrolmentPanel(TotpEnrolmentService service,
                            SerializableFunction<BoundSubject, String> accountNames) {
    this.service = Objects.requireNonNull(service, "service must not be null");
    this.accountNames = Objects.requireNonNull(accountNames, "accountNames must not be null");
    title.setId(TITLE_ID);
    status.setId(STATUS_ID);
    btnStart.setId(BTN_START_ID);
    btnStart.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnStart.addClickListener(event -> start());
    btnRemove.setId(BTN_REMOVE_ID);
    btnRemove.addThemeVariants(ButtonVariant.LUMO_ERROR);
    btnRemove.addClickListener(event -> askRemoval());
    setup.setId(SETUP_ID);
    setup.setPadding(false);
    instructions.setId(INSTRUCTIONS_ID);
    qr.setId(QR_ID);
    qr.getElement().setAttribute("role", "img");
    qr.getStyle().set("width", "12em").set("max-width", "100%");
    manualKey.setId(MANUAL_KEY_ID);
    manualKey.getStyle().set("font-family", "monospace");
    expires.setId(EXPIRES_ID);
    code.setWidth("12em");
    btnConfirm.setId(BTN_CONFIRM_ID);
    btnConfirm.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnConfirm.addClickListener(event -> confirm());
    btnCancel.setId(BTN_CANCEL_ID);
    btnCancel.addThemeVariants(ButtonVariant.LUMO_TERTIARY);
    btnCancel.addClickListener(event -> cancel());
    HorizontalLayout confirmation = new HorizontalLayout(code, btnConfirm, btnCancel);
    confirmation.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    setup.add(instructions, new Div(qr), manualKey, expires, confirmation);
    removeQuestion.setId(REMOVE_QUESTION_ID);
    btnConfirmRemove.setId(BTN_CONFIRM_REMOVE_ID);
    btnConfirmRemove.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_PRIMARY);
    btnConfirmRemove.addClickListener(event -> remove());
    btnKeep.setId(BTN_KEEP_ID);
    btnKeep.addClickListener(event -> closeRemoval());
    removal = new HorizontalLayout(removeQuestion, btnConfirmRemove, btnKeep);
    removal.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    message.setId(MESSAGE_ID);

    VerticalLayout layout = getContent();
    layout.addClassName("totp-enrolment-panel");
    layout.setPadding(false);
    layout.add(title, status, new HorizontalLayout(btnStart, btnRemove), setup, removal, message);
    closeSetUp();
    closeRemoval();
    clearMessage();
    applyTexts();
  }

  // ---------------------------------------------------------------------------------------
  // hooks

  /**
   * The name the authenticator app shows for the account, next to the issuer.
   *
   * @param bound the subject bound to the session; non-null
   * @return a user name or e-mail address, not the internal subject id; non-blank, without a
   *     colon or a control character. The default asks the function given to the constructor
   */
  protected String accountNameOf(BoundSubject bound) {
    return accountNames.apply(bound);
  }

  /**
   * Called when a start or a removal needs a fresh proof first - the place for an application's
   * step-up dialog. The panel has shown its message already; the default does nothing else.
   * After the application recorded a proof, {@link #retryPending()} repeats the action.
   *
   * @param requirement the proof to meet; non-null
   */
  protected void onFreshProofRequired(StepUpRequirement requirement) {
    // default: the message is enough
  }

  /**
   * Called after a set-up was confirmed and the credential is active - for instance to offer
   * recovery codes next. The default does nothing.
   *
   * @param activation the activation; non-null
   */
  protected void onActivated(TotpActivation activation) {
    // default: nothing
  }

  /**
   * The time zone the dates are shown in.
   *
   * @return the zone; the default is UTC
   */
  protected ZoneId displayZone() {
    return ZoneOffset.UTC;
  }

  // ---------------------------------------------------------------------------------------
  // actions

  /** Reads the account's state again. */
  public void refresh() {
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    try {
      credential = bound.flatMap(subject ->
          service.credentialOf(subject.tenant(), subject.subject())).orElse(null);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The TOTP credential could not be read: {}",
          serviceFailure.getClass().getName());
      credential = null;
    }
    btnStart.setEnabled(bound.isPresent() && open == null);
    btnRemove.setVisible(credential != null);
    renderStatus();
  }

  /** Starts a set-up, as the start button does. */
  public void start() {
    clearMessage();
    closeRemoval();
    closeSetUp();
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    Optional<SessionId> session = TotpUi.currentSession();
    if (bound.isEmpty() || session.isEmpty()) {
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    Result<String, String> accountName = accountName(bound.get());
    if (accountName instanceof Result.Failure<String, String> invalid) {
      logger().warn("{}: the TOTP set-up was not started", invalid.error());
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      return;
    }
    Result<TotpEnrolment, TotpEnrolmentError> started;
    try {
      started = service.start(bound.get().tenant(), bound.get().subject(), session.get(),
          accountName.getOrThrow());
    } catch (RuntimeException serviceFailure) {
      logger().warn("The TOTP set-up could not be started: {}",
          serviceFailure.getClass().getName());
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      return;
    }
    if (started instanceof Result.Failure<TotpEnrolment, TotpEnrolmentError> refused) {
      react(refused.error(), Pending.START);
      return;
    }
    TotpEnrolment enrolment = started.getOrThrow();
    try {
      render(bound.get(), enrolment);
    } finally {
      // the token lives on in the open set-up; the QR code and the grouped key are on the page
      enrolment.otpauthUri().destroy();
      enrolment.manualKey().destroy();
    }
  }

  /**
   * The account name of the hook, checked as the {@code otpauth} label needs it. The failure is
   * {@code totp/account-name-invalid}; the name itself is never logged.
   */
  private Result<String, String> accountName(BoundSubject bound) {
    String name;
    try {
      name = accountNameOf(bound);
    } catch (RuntimeException hookFailure) {
      return Result.failure(ACCOUNT_NAME_INVALID + " (the hook failed with "
          + hookFailure.getClass().getName() + ")");
    }
    if (name == null || name.isBlank()) {
      return Result.failure(ACCOUNT_NAME_INVALID + " (blank)");
    }
    for (int i = 0; i < name.length(); i++) {
      char c = name.charAt(i);
      if (c == ':' || Character.isISOControl(c)) {
        return Result.failure(ACCOUNT_NAME_INVALID + " (contains a colon or a control character)");
      }
    }
    return Result.success(name);
  }

  /** Confirms the open set-up with the typed code, as the activate button does. */
  public void confirm() {
    String typed = code.getValue();
    code.clear();
    OpenSetUp setUp = open;
    if (setUp == null) {
      return;
    }
    Optional<SecretValue> entered = TotpUi.codeOf(typed);
    if (entered.isEmpty()) {
      return;
    }
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    if (bound.isEmpty() || !bound.get().tenant().equals(setUp.tenant())
        || !bound.get().subject().equals(setUp.subject())) {
      // CWE-367: the session no longer belongs to the account the set-up was started for
      entered.get().destroy();
      closeSetUp();
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    SecretValue presented = entered.get();
    Result<TotpActivation, TotpEnrolmentError> confirmed;
    try {
      confirmed = service.confirm(setUp.tenant(), setUp.subject(),
          TotpUi.attempt(setUp.subject(), TotpUi.currentSession().map(SessionId::value)
              .orElse(null)), setUp.token(), presented);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The TOTP set-up could not be confirmed: {}",
          serviceFailure.getClass().getName());
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      return;
    } finally {
      presented.destroy();
    }
    if (confirmed instanceof Result.Failure<TotpActivation, TotpEnrolmentError> refused) {
      react(refused.error(), Pending.NONE);
      return;
    }
    closeSetUp();
    refresh();
    show(new Text(KEY_ACTIVATED, FALLBACK_ACTIVATED));
    try {
      onActivated(confirmed.getOrThrow());
    } catch (RuntimeException hookFailure) {
      logger().warn("The activation hook failed: {}", hookFailure.getClass().getName());
    }
  }

  /** Cancels the open set-up, as the cancel button does; it expires on its own. */
  public void cancel() {
    closeSetUp();
    clearMessage();
  }

  /** Removes the app after the question, as the confirm button does. */
  public void remove() {
    closeRemoval();
    clearMessage();
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    Optional<SessionId> session = TotpUi.currentSession();
    if (bound.isEmpty() || session.isEmpty()) {
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    Result<Boolean, TotpEnrolmentError> removed;
    try {
      removed = service.remove(bound.get().tenant(), bound.get().subject(), session.get());
    } catch (RuntimeException serviceFailure) {
      logger().warn("The TOTP credential could not be removed: {}",
          serviceFailure.getClass().getName());
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      return;
    }
    if (removed instanceof Result.Failure<Boolean, TotpEnrolmentError> refused) {
      react(refused.error(), Pending.REMOVE);
      return;
    }
    closeSetUp();
    refresh();
    show(new Text(KEY_REMOVED, FALLBACK_REMOVED));
  }

  /** Repeats the start or the removal that waited for a fresh proof. */
  public void retryPending() {
    Pending action = pending;
    pending = Pending.NONE;
    if (action == Pending.START) {
      start();
    } else if (action == Pending.REMOVE) {
      remove();
    }
  }

  private void react(TotpEnrolmentError error, Pending retry) {
    switch (error) {
      case TotpEnrolmentError.FreshProofRequired required -> {
        pending = retry;
        show(new Text(KEY_FRESH_PROOF, FALLBACK_FRESH_PROOF));
        try {
          onFreshProofRequired(required.requirement());
        } catch (RuntimeException hookFailure) {
          logger().warn("The fresh-proof hook failed: {}", hookFailure.getClass().getName());
        }
      }
      case TotpEnrolmentError.CodeRejected ignored ->
          show(new Text(KEY_CODE_REJECTED, FALLBACK_CODE_REJECTED));
      case TotpEnrolmentError.EnrolmentInvalid ignored -> {
        closeSetUp();
        show(new Text(KEY_EXPIRED, FALLBACK_EXPIRED));
      }
      case TotpEnrolmentError.NotAllowedForAccount ignored -> {
        closeSetUp();
        show(new Text(KEY_NOT_ALLOWED, FALLBACK_NOT_ALLOWED));
      }
      case TotpEnrolmentError.RemovalRefused ignored ->
          show(new Text(KEY_REMOVAL_REFUSED, FALLBACK_REMOVAL_REFUSED));
      case TotpEnrolmentError.NotEnrolled ignored -> refresh();
      case TotpEnrolmentError.Throttled ignored ->
          show(new Text(KEY_THROTTLED, FALLBACK_THROTTLED));
      case TotpEnrolmentError.Unavailable ignored ->
          show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
    }
  }

  private void askRemoval() {
    clearMessage();
    removal.setVisible(true);
  }

  // ---------------------------------------------------------------------------------------
  // rendering

  /** Shows the QR code, the grouped key and the validity of a fresh set-up. */
  private void render(BoundSubject bound, TotpEnrolment enrolment) {
    char[] uri = enrolment.otpauthUri().asChars();
    char[] key = enrolment.manualKey().asChars();
    try {
      Result<QrCode, String> encoded = QrCode.encode(uri, QrCode.Ecc.MEDIUM);
      if (encoded.isFailure()) {
        logger().warn("The otpauth URI does not fit into a QR code");
        enrolment.enrolmentToken().destroy();
        show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
        return;
      }
      qr.setSvg(encoded.getOrThrow().toSvg(QR_BORDER));
      open = new OpenSetUp(bound.tenant(), bound.subject(), enrolment.enrolmentToken(),
          enrolment.expiresAt(), grouped(key));
      setup.setVisible(true);
      btnStart.setEnabled(false);
      renderSetUpTexts();
      code.focus();
    } finally {
      Arrays.fill(uri, '\0');
      Arrays.fill(key, '\0');
    }
  }

  /** The key in groups of four, as authenticator apps accept it. */
  private static String grouped(char[] key) {
    StringBuilder text = new StringBuilder(key.length + key.length / 4);
    for (int i = 0; i < key.length; i++) {
      if (i > 0 && i % 4 == 0) {
        text.append(' ');
      }
      text.append(key[i]);
    }
    return text.toString();
  }

  private void closeSetUp() {
    OpenSetUp closing = open;
    open = null;
    if (closing != null) {
      closing.token().destroy();
    }
    qr.setSvg("");
    manualKey.setText("");
    expires.setText("");
    code.clear();
    setup.setVisible(false);
    btnStart.setEnabled(true);
  }

  private void closeRemoval() {
    removal.setVisible(false);
  }

  private void renderStatus() {
    if (credential != null) {
      status.setText(tr(KEY_STATUS_ACTIVE, FALLBACK_STATUS_ACTIVE,
          format(credential.createdAt())));
      btnStart.setText(tr(KEY_START_AGAIN, FALLBACK_START_AGAIN));
    } else {
      status.setText(tr(KEY_STATUS_NONE, FALLBACK_STATUS_NONE));
      btnStart.setText(tr(KEY_START, FALLBACK_START));
    }
  }

  private void renderSetUpTexts() {
    instructions.setText(tr(KEY_INSTRUCTIONS, FALLBACK_INSTRUCTIONS));
    qr.getElement().setAttribute("aria-label", tr(KEY_QR_LABEL, FALLBACK_QR_LABEL));
    if (open != null) {
      manualKey.setText(tr(KEY_MANUAL_KEY, FALLBACK_MANUAL_KEY, open.manualKey()));
      expires.setText(tr(KEY_EXPIRES, FALLBACK_EXPIRES, formatTime(open.expiresAt())));
    }
  }

  private void show(Text text) {
    shownMessage = text;
    message.setText(tr(text.key(), text.fallback(), text.params()));
    message.setVisible(true);
  }

  private void clearMessage() {
    shownMessage = null;
    message.setText("");
    message.setVisible(false);
  }

  private String format(Instant instant) {
    return DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale())
        .withZone(displayZone()).format(instant);
  }

  private String formatTime(Instant instant) {
    return DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT).withLocale(locale())
        .withZone(displayZone()).format(instant);
  }

  private Locale locale() {
    Locale locale = getLocale();
    return locale == null ? Locale.ENGLISH : locale;
  }

  private String tr(String key, String fallback, Object... params) {
    return VaadinTranslations.tr(this, key, fallback, params);
  }

  private void applyTexts() {
    title.setText(tr(KEY_TITLE, FALLBACK_TITLE));
    btnRemove.setText(tr(KEY_REMOVE, FALLBACK_REMOVE));
    code.setLabel(tr(KEY_CODE, FALLBACK_CODE));
    btnConfirm.setText(tr(KEY_CONFIRM, FALLBACK_CONFIRM));
    btnCancel.setText(tr(KEY_CANCEL, FALLBACK_CANCEL));
    removeQuestion.setText(tr(KEY_REMOVE_QUESTION, FALLBACK_REMOVE_QUESTION));
    btnConfirmRemove.setText(tr(KEY_CONFIRM_REMOVE, FALLBACK_CONFIRM_REMOVE));
    btnKeep.setText(tr(KEY_KEEP, FALLBACK_KEEP));
    renderStatus();
    renderSetUpTexts();
    if (shownMessage != null) {
      message.setText(tr(shownMessage.key(), shownMessage.fallback(), shownMessage.params()));
    }
  }

  @Override
  protected void onAttach(AttachEvent attachEvent) {
    super.onAttach(attachEvent);
    refresh();
  }

  @Override
  protected void onDetach(DetachEvent detachEvent) {
    closeSetUp();
    super.onDetach(detachEvent);
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
