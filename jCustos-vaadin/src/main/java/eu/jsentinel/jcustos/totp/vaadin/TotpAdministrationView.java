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
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.BoundSubject;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdminAction;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration;
import eu.jsentinel.jcustos.authentication.totp.service.TotpAdministrationError;
import eu.jsentinel.jcustos.authentication.totp.service.TotpCredentialSummary;
import eu.jsentinel.jcustos.authentication.totp.service.TotpResetOutcome;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.components.SecuredVisibility;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.io.Serial;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * The administrative reset of another account's authenticator app (T4 of 00.86.00; TOTP concept
 * A.5, A.6): look an account up, see whether it has TOTP set up, and reset it with a reason when
 * the holder lost the app and has no recovery code left, or when the secret may have leaked.
 *
 * <p>Applications integrate by subclassing, annotating with {@code @Route(...)} and the
 * permission {@link TotpAdministration#PERMISSION}:</p>
 * <pre>{@code
 *   @Route("admin/second-factors")
 *   @RequiresPermission(TotpAdministration.PERMISSION)
 *   public class AdminSecondFactorsView extends TotpAdministrationView {
 *     public AdminSecondFactorsView() {
 *       super(TOTP_ADMINISTRATION);
 *     }
 *     @Override protected void onFreshProofRequired(StepUpRequirement requirement) {
 *       new TotpStepUpDialog(TOTP_VERIFICATION, requirement, "admin/second-factors",
 *           this::retryPending, () -> { }).open();
 *     }
 *   }
 * }</pre>
 *
 * <ul>
 *   <li><strong>Who may read and reset.</strong> A hidden button is no security boundary. Every
 *       lookup and every reset re-checks the current subject against a {@link Requirement} - by
 *       default the permission {@value TotpAdministration#PERMISSION} - and audits a refused
 *       attempt as {@link AccessDenied}. The administration itself refuses the administrator's
 *       own account (four-eyes rule) and asks for a fresh second factor.</li>
 *   <li><strong>Bound to the account.</strong> A reset is asked for the shown account and carried
 *       out only for it; showing another account drops a reset that waits for confirmation or
 *       for a fresh proof (CWE-367).</li>
 *   <li><strong>Reason.</strong> The reset needs the reason typed into the reason field; it goes
 *       into the audit record ({@code TotpReset}).</li>
 *   <li><strong>Fresh proof.</strong> When the administrator's session holds none, the view says
 *       so and calls {@link #onFreshProofRequired(StepUpRequirement)}; after the proof,
 *       {@link #retryPending()} repeats the reset for the same account.</li>
 * </ul>
 *
 * <p>The holder sets the app up again after the next sign-in; the reset revokes the sessions and
 * tokens of the account through the change listener of the {@link TotpAdministration}, which is
 * required (SC009, since 00.87.00): without one every reset shows the unavailable message, and
 * the constructor logs {@code totp/admin-reset-unavailable} (WARN). A revocation that fails after
 * the removal shows the same message; repeating the reset completes it. The
 * listener receives the tenant of the account (SC002, since 00.87.00), so one shared
 * administration - as in the example above - ends the sessions of the tenant that was reset. Every
 * text comes from the application's {@code I18NProvider} through {@link VaadinTranslations} under
 * {@code jcustos.totp.admin.*}, with an English fallback.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class TotpAdministrationView extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Resource name the guard audits under. */
  public static final String AUDIT_ROUTE = "totp-administration";
  /** Audit reason when the guard refuses. */
  public static final String REASON_REQUIREMENT_NOT_MET =
      "totp-administration:requirement-not-met";

  /** Test ID of the title. */
  public static final String TITLE_ID = "totp-admin-title";
  /** Test ID of the account field. */
  public static final String TF_ACCOUNT_ID = "totp-admin-tf-account";
  /** Test ID of the button that shows an account. */
  public static final String BTN_SHOW_ID = "totp-admin-btn-show";
  /** Test ID of the line on the shown account. */
  public static final String ACCOUNT_ID = "totp-admin-account";
  /** Test ID of the account's TOTP state. */
  public static final String STATUS_ID = "totp-admin-status";
  /** Test ID of the reason field. */
  public static final String TF_REASON_ID = "totp-admin-tf-reason";
  /** Test ID of the reset button. */
  public static final String BTN_RESET_ID = "totp-admin-btn-reset";
  /** Test ID of the question before a reset. */
  public static final String CONFIRM_ID = "totp-admin-confirm";
  /** Test ID of the button that confirms the reset. */
  public static final String BTN_CONFIRM_ID = "totp-admin-btn-confirm";
  /** Test ID of the button that cancels it. */
  public static final String BTN_CANCEL_ID = "totp-admin-btn-cancel";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "totp-admin-message";

  /** The longest reason the field takes. */
  public static final int MAX_REASON_LENGTH = 500;

  /** Translation key of the title; fallback "Authenticator apps". */
  public static final String KEY_TITLE = "jcustos.totp.admin.title";
  /** Translation key of the account field; fallback "Account (subject id)". */
  public static final String KEY_ACCOUNT = "jcustos.totp.admin.account";
  /** Translation key of the show button; fallback "Show". */
  public static final String KEY_SHOW = "jcustos.totp.admin.show";
  /** Translation key of the account line, parameter {0}; fallback "Account: {0}". */
  public static final String KEY_ACCOUNT_LINE = "jcustos.totp.admin.account-line";
  /**
   * Translation key of an account with TOTP, parameter {0} the date; fallback "An authenticator
   * app is set up (since {0}).".
   */
  public static final String KEY_STATUS_ACTIVE = "jcustos.totp.admin.status-active";
  /** Translation key of an account without TOTP; fallback "No authenticator app is set up.". */
  public static final String KEY_STATUS_NONE = "jcustos.totp.admin.status-none";
  /** Translation key of the reason field; fallback "Reason". */
  public static final String KEY_REASON = "jcustos.totp.admin.reason";
  /** Translation key of the reset button; fallback "Reset authenticator app". */
  public static final String KEY_RESET = "jcustos.totp.admin.reset";
  /**
   * Translation key of the question, parameter {0} the account; fallback "Reset the authenticator
   * app of {0}? The holder sets it up again after the next sign-in.".
   */
  public static final String KEY_CONFIRM_QUESTION = "jcustos.totp.admin.confirm-question";
  /** Translation key of the confirm button; fallback "Reset". */
  public static final String KEY_CONFIRM = "jcustos.totp.admin.confirm";
  /** Translation key of the cancel button; fallback "Cancel". */
  public static final String KEY_CANCEL = "jcustos.totp.admin.cancel";
  /** Translation key after a reset; fallback "The authenticator app was reset.". */
  public static final String KEY_RESET_DONE = "jcustos.totp.admin.reset-done";
  /** Translation key without a reason; fallback "Please enter a reason.". */
  public static final String KEY_REASON_REQUIRED = "jcustos.totp.admin.reason-required";
  /** Translation key without an account; fallback "Please enter an account.". */
  public static final String KEY_ACCOUNT_REQUIRED = "jcustos.totp.admin.account-required";
  /**
   * Translation key of the four-eyes rule; fallback "Your own authenticator app is reset by
   * another administrator.".
   */
  public static final String KEY_SELF_REFUSED = "jcustos.totp.admin.self-refused";
  /**
   * Translation key without a fresh proof; fallback "Confirm your sign-in with a second factor
   * first.".
   */
  public static final String KEY_FRESH_PROOF = "jcustos.totp.admin.fresh-proof";
  /**
   * Translation key of an account without TOTP at the reset; fallback "This account has no
   * authenticator app.".
   */
  public static final String KEY_NOT_ENROLLED = "jcustos.totp.admin.not-enrolled";
  /**
   * Translation key of a missing permission; fallback "You may not administer authenticator
   * apps.".
   */
  public static final String KEY_NOT_PERMITTED = "jcustos.totp.admin.not-permitted";
  /** Translation key without a signed-in session; fallback "Please sign in first.". */
  public static final String KEY_NOT_SIGNED_IN = "jcustos.totp.admin.not-signed-in";
  /**
   * Translation key when the service cannot answer; fallback "The authenticator app cannot be
   * reset at the moment. Please try again later.".
   */
  public static final String KEY_UNAVAILABLE = "jcustos.totp.admin.unavailable";

  private static final String FALLBACK_TITLE = "Authenticator apps";
  private static final String FALLBACK_ACCOUNT = "Account (subject id)";
  private static final String FALLBACK_SHOW = "Show";
  private static final String FALLBACK_ACCOUNT_LINE = "Account: {0}";
  private static final String FALLBACK_STATUS_ACTIVE =
      "An authenticator app is set up (since {0}).";
  private static final String FALLBACK_STATUS_NONE = "No authenticator app is set up.";
  private static final String FALLBACK_REASON = "Reason";
  private static final String FALLBACK_RESET = "Reset authenticator app";
  private static final String FALLBACK_CONFIRM_QUESTION =
      "Reset the authenticator app of {0}? The holder sets it up again after the next sign-in.";
  private static final String FALLBACK_CONFIRM = "Reset";
  private static final String FALLBACK_CANCEL = "Cancel";
  private static final String FALLBACK_RESET_DONE = "The authenticator app was reset.";
  private static final String FALLBACK_REASON_REQUIRED = "Please enter a reason.";
  private static final String FALLBACK_ACCOUNT_REQUIRED = "Please enter an account.";
  private static final String FALLBACK_SELF_REFUSED =
      "Your own authenticator app is reset by another administrator.";
  private static final String FALLBACK_FRESH_PROOF =
      "Confirm your sign-in with a second factor first.";
  private static final String FALLBACK_NOT_ENROLLED = "This account has no authenticator app.";
  private static final String FALLBACK_NOT_PERMITTED =
      "You may not administer authenticator apps.";
  private static final String FALLBACK_NOT_SIGNED_IN = "Please sign in first.";
  private static final String FALLBACK_UNAVAILABLE =
      "The authenticator app cannot be reset at the moment. Please try again later.";

  /** A translation key with its English fallback and parameters. */
  private record Text(String key, String fallback, Object... params) {
  }

  /** The account shown and what was read of it. */
  private record Shown(TenantId tenant, SubjectId subject, TotpCredentialSummary credential) {
  }

  /** A reset asked for one account. */
  private record PendingReset(TenantId tenant, SubjectId subject) {
    private boolean concerns(Shown shown) {
      return shown != null && shown.tenant().equals(tenant) && shown.subject().equals(subject);
    }
  }

  private final transient TotpAdministration administration;
  private final Requirement requirement;
  private final H2 title = new H2();
  private final TextField accountField = new TextField();
  private final Button btnShow = new Button();
  private final Span accountLine = new Span();
  private final Span status = new Span();
  private final TextField reasonField = new TextField();
  private final Button btnReset = new Button();
  private final Span confirm = new Span();
  private final Button btnConfirm = new Button();
  private final Button btnCancel = new Button();
  private final HorizontalLayout confirmation;
  private final Span message = new Span();

  private transient Shown shown;
  private transient PendingReset pending;
  private Text shownMessage;

  /**
   * A view whose reads and resets need the permission {@value TotpAdministration#PERMISSION} of
   * the current subject.
   *
   * @param administration the administration; non-null
   */
  public TotpAdministrationView(TotpAdministration administration) {
    this(administration,
        Requirement.permission(new PermissionName(TotpAdministration.PERMISSION)));
  }

  /**
   * A view whose reads and resets re-check {@code requirement} against the current subject.
   *
   * @param administration the administration; non-null
   * @param requirement    roles and permissions a subject needs; non-null;
   *                       {@link Requirement#none()} leaves the check to the route
   */
  public TotpAdministrationView(TotpAdministration administration, Requirement requirement) {
    this.administration = Objects.requireNonNull(administration,
        "administration must not be null");
    this.requirement = Objects.requireNonNull(requirement, "requirement must not be null");
    if (!administration.revokesSessions()) {
      // SC009: every reset would answer KEY_UNAVAILABLE; said once the view is built
      logger().warn("totp/admin-reset-unavailable: the TOTP administration has no change "
          + "listener; every reset will be refused as unavailable - configure "
          + "withChangeListener(...) with a RevokingCredentialChangeListener built with "
          + "failClosed()");
    }
    title.setId(TITLE_ID);
    accountField.setId(TF_ACCOUNT_ID);
    btnShow.setId(BTN_SHOW_ID);
    btnShow.addClickListener(event -> showAccount(accountField.getValue()));
    accountLine.setId(ACCOUNT_ID);
    status.setId(STATUS_ID);
    reasonField.setId(TF_REASON_ID);
    reasonField.setMaxLength(MAX_REASON_LENGTH);
    btnReset.setId(BTN_RESET_ID);
    btnReset.addThemeVariants(ButtonVariant.LUMO_ERROR);
    btnReset.addClickListener(event -> askReset());
    confirm.setId(CONFIRM_ID);
    btnConfirm.setId(BTN_CONFIRM_ID);
    btnConfirm.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_PRIMARY);
    btnConfirm.addClickListener(event -> confirmed());
    btnCancel.setId(BTN_CANCEL_ID);
    btnCancel.addClickListener(event -> cancel());
    message.setId(MESSAGE_ID);

    HorizontalLayout lookup = new HorizontalLayout(accountField, btnShow);
    lookup.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    HorizontalLayout actions = new HorizontalLayout(reasonField, btnReset);
    actions.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    confirmation = new HorizontalLayout(confirm, btnConfirm, btnCancel);
    confirmation.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    VerticalLayout layout = getContent();
    layout.addClassName("totp-administration-view");
    layout.add(title, lookup, accountLine, status, actions, confirmation, message);
    closeConfirmation();
    clearMessage();
    render();
    applyTexts();
  }

  // ---------------------------------------------------------------------------------------
  // hooks

  /**
   * Called when a reset needs a fresh proof of the administrator first - the place for the
   * application's step-up dialog. The view has shown its message already; the default does
   * nothing else. After the proof, {@link #retryPending()} repeats the reset.
   *
   * @param requirement the proof to meet; non-null
   */
  protected void onFreshProofRequired(StepUpRequirement requirement) {
    // default: the message is enough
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
  // reading

  /**
   * Shows an account of the administrator's tenant, as the show button does.
   *
   * @param subjectId the account's subject id; blank shows nothing
   */
  public void showAccount(String subjectId) {
    clearMessage();
    closeConfirmation();
    // a reset asked for the previous account never runs against this one
    pending = null;
    if (subjectId == null || subjectId.isBlank()) {
      shown = null;
      render();
      show(new Text(KEY_ACCOUNT_REQUIRED, FALLBACK_ACCOUNT_REQUIRED));
      return;
    }
    Optional<BoundSubject> admin = VaadinAuthenticationAssurance.boundSubject();
    if (admin.isEmpty()) {
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    accountField.setValue(subjectId.strip());
    read(admin.get().tenant(), SubjectId.of(subjectId.strip()));
  }

  /**
   * The account as last read.
   *
   * @return its subject id, or empty when none is shown
   */
  public Optional<SubjectId> shownAccount() {
    return Optional.ofNullable(shown).map(Shown::subject);
  }

  private void read(TenantId tenant, SubjectId subject) {
    if (!permitted()) {
      shown = null;
      pending = null;
      render();
      show(new Text(KEY_NOT_PERMITTED, FALLBACK_NOT_PERMITTED));
      return;
    }
    try {
      shown = new Shown(tenant, subject,
          administration.credentialOf(tenant, subject).orElse(null));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The TOTP credential of an account could not be read: {}",
          serviceFailure.getClass().getName());
      shown = null;
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
    }
    render();
  }

  // ---------------------------------------------------------------------------------------
  // reset

  private void askReset() {
    clearMessage();
    if (shown == null) {
      show(new Text(KEY_ACCOUNT_REQUIRED, FALLBACK_ACCOUNT_REQUIRED));
      return;
    }
    if (reasonField.getValue() == null || reasonField.getValue().isBlank()) {
      show(new Text(KEY_REASON_REQUIRED, FALLBACK_REASON_REQUIRED));
      reasonField.focus();
      return;
    }
    pending = new PendingReset(shown.tenant(), shown.subject());
    confirm.setText(tr(KEY_CONFIRM_QUESTION, FALLBACK_CONFIRM_QUESTION,
        shown.subject().value()));
    confirmation.setVisible(true);
  }

  /** Resets the authenticator app of the shown account, as the confirm button does. */
  public void confirmed() {
    closeConfirmation();
    carryOut();
  }

  /** Drops the reset that waits, as the cancel button does. */
  public void cancel() {
    pending = null;
    closeConfirmation();
  }

  /** Repeats the reset that waited for the administrator's fresh proof. */
  public void retryPending() {
    carryOut();
  }

  private void carryOut() {
    PendingReset reset = pending;
    if (reset == null) {
      return;
    }
    if (!reset.concerns(shown)) {
      // CWE-367: the page shows another account than the one the reset was confirmed for
      pending = null;
      logger().warn("A pending TOTP reset no longer matches the shown account; dropped");
      return;
    }
    if (!permitted()) {
      pending = null;
      show(new Text(KEY_NOT_PERMITTED, FALLBACK_NOT_PERMITTED));
      return;
    }
    Optional<TotpAdminAction> action = adminAction();
    if (action.isEmpty()) {
      return;
    }
    Result<TotpResetOutcome, TotpAdministrationError> outcome;
    try {
      outcome = administration.reset(reset.tenant(), reset.subject(), action.get());
    } catch (RuntimeException serviceFailure) {
      logger().warn("The TOTP reset failed: {}", serviceFailure.getClass().getName());
      pending = null;
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      return;
    }
    if (outcome instanceof Result.Failure<TotpResetOutcome, TotpAdministrationError> refused) {
      react(refused.error());
      return;
    }
    pending = null;
    reasonField.clear();
    read(reset.tenant(), reset.subject());
    show(new Text(KEY_RESET_DONE, FALLBACK_RESET_DONE));
  }

  private void react(TotpAdministrationError error) {
    switch (error) {
      case TotpAdministrationError.SelfResetRefused ignored -> {
        pending = null;
        show(new Text(KEY_SELF_REFUSED, FALLBACK_SELF_REFUSED));
      }
      case TotpAdministrationError.FreshProofRequired required -> {
        show(new Text(KEY_FRESH_PROOF, FALLBACK_FRESH_PROOF));
        try {
          onFreshProofRequired(required.requirement());
        } catch (RuntimeException hookFailure) {
          logger().warn("The fresh-proof hook failed: {}", hookFailure.getClass().getName());
        }
      }
      case TotpAdministrationError.NotEnrolled ignored -> {
        pending = null;
        show(new Text(KEY_NOT_ENROLLED, FALLBACK_NOT_ENROLLED));
      }
      case TotpAdministrationError.Unavailable ignored -> {
        pending = null;
        show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      }
    }
  }

  /** The administrator, the reason and the session; empty with a message when one is missing. */
  private Optional<TotpAdminAction> adminAction() {
    Optional<BoundSubject> admin = VaadinAuthenticationAssurance.boundSubject();
    Optional<SessionId> session = TotpUi.currentSession();
    if (admin.isEmpty() || session.isEmpty()) {
      pending = null;
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return Optional.empty();
    }
    String reason = reasonField.getValue() == null ? "" : reasonField.getValue().strip();
    if (reason.isEmpty()) {
      show(new Text(KEY_REASON_REQUIRED, FALLBACK_REASON_REQUIRED));
      reasonField.focus();
      return Optional.empty();
    }
    return Optional.of(new TotpAdminAction(admin.get().tenant(), admin.get().subject(), reason,
        session.get()));
  }

  /** Re-checks the requirement; a refusal is audited as {@code AccessDenied}. */
  private boolean permitted() {
    if (requirement.isEmpty()) {
      return true;
    }
    boolean allowed;
    try {
      allowed = SecuredVisibility.currentJCustosView()
          .map(view -> SecuredVisibility.isAllowed(requirement, view.roles(), view.permissions()))
          .orElse(false);
    } catch (RuntimeException lookupFailure) {
      allowed = false;
    }
    if (!allowed) {
      try {
        JCustosServiceResolver.securityAuditService().publish(new AccessDenied(
            Instant.now(Clock.systemUTC()),
            // SL216: the acting subject is resolved the same way in every administration view
            SecuredVisibility.actingSubjectId().orElse(null),
            AUDIT_ROUTE, REASON_REQUIREMENT_NOT_MET));
      } catch (RuntimeException auditFailure) {
        logger().warn("totp-administration: AccessDenied audit failed: {}",
            auditFailure.getClass().getName());
      }
    }
    return allowed;
  }

  // ---------------------------------------------------------------------------------------
  // rendering

  private void render() {
    if (shown == null) {
      accountLine.setText("");
      status.setText("");
      btnReset.setEnabled(false);
      return;
    }
    accountLine.setText(tr(KEY_ACCOUNT_LINE, FALLBACK_ACCOUNT_LINE, shown.subject().value()));
    status.setText(shown.credential() == null
        ? tr(KEY_STATUS_NONE, FALLBACK_STATUS_NONE)
        : tr(KEY_STATUS_ACTIVE, FALLBACK_STATUS_ACTIVE, format(shown.credential().createdAt())));
    // a pending enrolment without an active credential can be reset as well
    btnReset.setEnabled(true);
  }

  private void closeConfirmation() {
    confirm.setText("");
    confirmation.setVisible(false);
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
    Locale locale = getLocale() == null ? Locale.ENGLISH : getLocale();
    return DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale)
        .withZone(displayZone()).format(instant);
  }

  private String tr(String key, String fallback, Object... params) {
    return VaadinTranslations.tr(this, key, fallback, params);
  }

  private void applyTexts() {
    title.setText(tr(KEY_TITLE, FALLBACK_TITLE));
    accountField.setLabel(tr(KEY_ACCOUNT, FALLBACK_ACCOUNT));
    btnShow.setText(tr(KEY_SHOW, FALLBACK_SHOW));
    reasonField.setLabel(tr(KEY_REASON, FALLBACK_REASON));
    btnReset.setText(tr(KEY_RESET, FALLBACK_RESET));
    btnConfirm.setText(tr(KEY_CONFIRM, FALLBACK_CONFIRM));
    btnCancel.setText(tr(KEY_CANCEL, FALLBACK_CANCEL));
    if (pending != null && confirmation.isVisible()) {
      confirm.setText(tr(KEY_CONFIRM_QUESTION, FALLBACK_CONFIRM_QUESTION,
          pending.subject().value()));
    }
    render();
    if (shownMessage != null) {
      message.setText(tr(shownMessage.key(), shownMessage.fallback(), shownMessage.params()));
    }
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
