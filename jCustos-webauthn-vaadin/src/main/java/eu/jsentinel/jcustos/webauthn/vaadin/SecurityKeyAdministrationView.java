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
package eu.jsentinel.jcustos.webauthn.vaadin;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import com.vaadin.flow.component.AttachEvent;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.DetachEvent;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.BoundSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.components.SecuredVisibility;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeyOverview;
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeys;
import eu.jsentinel.jcustos.credential.webauthn.account.EnrolmentLink;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyAdministrationError;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyRemoved;
import eu.jsentinel.jcustos.credential.webauthn.account.KeysReset;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdminAction;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAdministration;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeySummary;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;

import java.io.Serial;
import java.io.Serializable;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * The administration of other accounts' security keys (00.86.00, S6; Architecture-WebAuthn 4.5,
 * 5.6, 5.8, 7.1): look up an account, see its keys and standing, remove one key, reset all keys
 * with a one-time enrolment link, or issue an enrolment link on its own.
 *
 * <p>Applications integrate by subclassing, annotating with {@code @Route(...)} and the
 * permission {@link SecurityKeyAdministration#PERMISSION}:</p>
 * <pre>{@code
 *   @Route("admin/security-keys")
 *   @RequiresPermission(SecurityKeyAdministration.PERMISSION)
 *   public class AdminSecurityKeysView extends SecurityKeyAdministrationView {
 *     public AdminSecurityKeysView() {
 *       super(ADMINISTRATION, CEREMONIES);
 *     }
 *     @Override protected Optional<String> enrolmentUrlOf(String token) {
 *       return Optional.of(EnrolmentLinkView.linkUrl("https://login.example.org/enrolment", token));
 *     }
 *   }
 * }</pre>
 *
 * <ul>
 *   <li><strong>Who may read and change.</strong> A hidden button is no security boundary. Every
 *       read of an account - the lookup, the listed accounts, the refresh - and every change
 *       re-checks the current subject against a {@link Requirement} - by default the permission
 *       {@value SecurityKeyAdministration#PERMISSION} - and audits a refused attempt as
 *       {@code AccessDenied}, so a subclass without the route annotation still shows nothing of
 *       other accounts. The administration itself refuses the administrator's own account
 *       (four-eyes rule) and asks for a fresh proof.</li>
 *   <li><strong>Bound to the account.</strong> A change is bound to the account and the key it
 *       was confirmed for. Showing another account drops it, and a change that no longer matches
 *       the shown account - for example after another account was opened while the
 *       administrator's key was still being asked - is dropped instead of carried out.</li>
 *   <li><strong>Reason.</strong> Every change needs the reason typed into the reason field; it
 *       goes into the audit record.</li>
 *   <li><strong>Fresh proof.</strong> When the administrator's session holds none, the view
 *       offers to confirm with one of the administrator's own keys (a step-up ceremony through
 *       the {@link WebAuthnBridge}), records it with
 *       {@link SecurityKeyAdministration#confirmFreshProof} and repeats the pending change.</li>
 *   <li><strong>Enrolment link.</strong> The link is shown once - as the URL of
 *       {@link #enrolmentUrlOf(String)}, or as the bare token when that hook gives none - for the
 *       administrator to pass on outside the system (a secure channel, ASVS 2.5.1, is the
 *       operator's). The destroyable secret of the link is destroyed as soon as the text is
 *       built; the text itself stays on the page - and with it in the component state of the
 *       session - until {@link #BTN_HIDE_LINK_ID} removes it or the view is detached. The view
 *       keeps no copy of it in a serialisable field, but an application that serialises or
 *       replicates sessions holds the shown text for that time.</li>
 *   <li><strong>Accounts.</strong> {@link #listedAccounts()} may name the accounts the page
 *       lists with their key count and standing; by default it names none and the administrator
 *       looks an account up by its subject id.</li>
 * </ul>
 *
 * <p>Nothing secret is shown but the link: element ids carry the hashed key reference, never the
 * credential id. Every text comes from the application's {@code I18NProvider} through
 * {@link VaadinTranslations} under the keys {@code jcustos.webauthn.admin.*} named by the
 * {@code KEY_…} constants, with an English fallback.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class SecurityKeyAdministrationView extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** The most accounts the list shows. */
  public static final int MAX_LISTED_ACCOUNTS = 200;

  /** Resource name the guard audits under. */
  static final String AUDIT_ROUTE = "security-key-administration";
  /** Audit reason when the guard refuses. */
  static final String REASON_REQUIREMENT_NOT_MET =
      "security-key-administration:requirement-not-met";
  /** Scope of the administrator's step-up binding within the session. */
  static final String STEP_UP_SCOPE = "security-key-administration-step-up";

  /** Test ID of the title. */
  public static final String TITLE_ID = "security-key-admin-title";
  /** Test ID of the account field. */
  public static final String TF_ACCOUNT_ID = "security-key-admin-tf-account";
  /** Test ID of the button that shows an account. */
  public static final String BTN_SHOW_ID = "security-key-admin-btn-show";
  /** Test ID of the list of accounts. */
  public static final String ACCOUNTS_ID = "security-key-admin-accounts";
  /** Prefix of the test ID of an account row's open button; the position in the list follows. */
  public static final String BTN_ACCOUNT_ID_PREFIX = "security-key-admin-btn-account-";
  /** Test ID of the line on the shown account. */
  public static final String ACCOUNT_ID = "security-key-admin-account";
  /** Test ID of the account's standing. */
  public static final String STATUS_ID = "security-key-admin-status";
  /** Test ID of the list of keys. */
  public static final String LIST_ID = "security-key-admin-list";
  /** Test ID of the line shown without keys. */
  public static final String EMPTY_ID = "security-key-admin-empty";
  /** Prefix of the test ID of a key row; the key reference follows. */
  public static final String ROW_ID_PREFIX = "security-key-admin-row-";
  /** Prefix of the test ID of a key row's remove button; the key reference follows. */
  public static final String BTN_REMOVE_ID_PREFIX = "security-key-admin-btn-remove-";
  /** Test ID of the reason field. */
  public static final String TF_REASON_ID = "security-key-admin-tf-reason";
  /** Test ID of the reset button. */
  public static final String BTN_RESET_ID = "security-key-admin-btn-reset";
  /** Test ID of the button that issues an enrolment link. */
  public static final String BTN_ISSUE_LINK_ID = "security-key-admin-btn-issue-link";
  /** Test ID of the question before a removal or a reset. */
  public static final String CONFIRM_ID = "security-key-admin-confirm";
  /** Test ID of the button that confirms a removal or a reset. */
  public static final String BTN_CONFIRM_ID = "security-key-admin-btn-confirm";
  /** Test ID of the button that cancels it. */
  public static final String BTN_CANCEL_ID = "security-key-admin-btn-cancel";
  /** Test ID of the enrolment link shown once. */
  public static final String LINK_ID = "security-key-admin-link";
  /** Test ID of the button that removes the link from the page. */
  public static final String BTN_HIDE_LINK_ID = "security-key-admin-btn-hide-link";
  /** Test ID of the button that confirms the administrator's session with a key. */
  public static final String BTN_CONFIRM_WITH_KEY_ID = "security-key-admin-btn-confirm-with-key";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "security-key-admin-message";

  /** Translation key of the title; fallback "Security keys of accounts". */
  public static final String KEY_TITLE = "jcustos.webauthn.admin.title";
  /** Translation key of the account field; fallback "Account (subject id)". */
  public static final String KEY_ACCOUNT = "jcustos.webauthn.admin.account";
  /** Translation key of the show button; fallback "Show". */
  public static final String KEY_SHOW = "jcustos.webauthn.admin.show";
  /**
   * Translation key of an account row, parameters {0} the account, {1} the number of keys, {2}
   * the standing; fallback "{0} - {1} key(s) - {2}".
   */
  public static final String KEY_ACCOUNT_ROW = "jcustos.webauthn.admin.account-row";
  /** Translation key of the shown account, parameter {0}; fallback "Account: {0}". */
  public static final String KEY_SHOWN_ACCOUNT = "jcustos.webauthn.admin.shown-account";
  /** Translation key without keys; fallback "The account has no security key.". */
  public static final String KEY_EMPTY = "jcustos.webauthn.admin.empty";
  /** Translation key of a satisfied account; fallback "The account meets its requirement.". */
  public static final String KEY_SATISFIED = "jcustos.webauthn.admin.status.satisfied";
  /** Translation key of an account without requirement; fallback "No security key is required.". */
  public static final String KEY_NOT_REQUIRED = "jcustos.webauthn.admin.status.not-required";
  /**
   * Translation key of a pending enrolment, parameters {0} keys still needed, {1} deadline;
   * fallback "{0} more security key(s) required by {1}.".
   */
  public static final String KEY_PENDING = "jcustos.webauthn.admin.status.pending";
  /** Translation key of an overdue account; fallback "The enrolment period has ended; the role is withheld.". */
  public static final String KEY_OVERDUE = "jcustos.webauthn.admin.status.overdue";
  /** Translation key of an undecidable rule; fallback "The requirement of the account cannot be decided.". */
  public static final String KEY_UNDECIDED = "jcustos.webauthn.admin.status.undecided";
  /** Translation key of an open link, parameter {0} its expiry; fallback "An enrolment link is open until {0}.". */
  public static final String KEY_LINK_OPEN = "jcustos.webauthn.admin.link-open";
  /** Translation key of the remove button; fallback "Remove". */
  public static final String KEY_REMOVE = "jcustos.webauthn.admin.remove";
  /** Translation key of the reason field; fallback "Reason (required)". */
  public static final String KEY_REASON = "jcustos.webauthn.admin.reason";
  /** Translation key of the reset button; fallback "Reset all security keys". */
  public static final String KEY_RESET = "jcustos.webauthn.admin.reset";
  /** Translation key of the issue button; fallback "Issue enrolment link". */
  public static final String KEY_ISSUE_LINK = "jcustos.webauthn.admin.issue-link";
  /**
   * Translation key of the removal question, parameters {0} the key, {1} the account; fallback
   * "Remove the security key “{0}” of {1}?".
   */
  public static final String KEY_REMOVE_QUESTION = "jcustos.webauthn.admin.remove.question";
  /**
   * Translation key of the reset question, parameter {0} the account; fallback "Reset all
   * security keys of {0}? Every key and recovery code is withdrawn, every session ends, and an
   * enrolment link is issued.".
   */
  public static final String KEY_RESET_QUESTION = "jcustos.webauthn.admin.reset.question";
  /** Translation key of the confirm button; fallback "Confirm". */
  public static final String KEY_CONFIRM = "jcustos.webauthn.admin.confirm";
  /** Translation key of the cancel button; fallback "Cancel". */
  public static final String KEY_CANCEL = "jcustos.webauthn.admin.cancel";
  /** Translation key after a removal; fallback "The security key was removed.". */
  public static final String KEY_REMOVED = "jcustos.webauthn.admin.removed";
  /** Translation key after a reset, parameter {0} the removed keys; fallback "{0} security key(s) were reset.". */
  public static final String KEY_RESET_DONE = "jcustos.webauthn.admin.reset.done";
  /**
   * Translation key of the link, parameters {0} the link, {1} its expiry; fallback "Enrolment
   * link, valid once until {1} - pass it on outside this system: {0}".
   */
  public static final String KEY_LINK = "jcustos.webauthn.admin.link";
  /** Translation key of the hide button; fallback "Hide link". */
  public static final String KEY_HIDE_LINK = "jcustos.webauthn.admin.hide-link";
  /** Translation key of a missing reason; fallback "Enter a reason (up to 500 characters, one line).". */
  public static final String KEY_REASON_REQUIRED = "jcustos.webauthn.admin.reason-required";
  /** Translation key of an unknown account field; fallback "Enter the account's subject id.". */
  public static final String KEY_ACCOUNT_REQUIRED = "jcustos.webauthn.admin.account-required";
  /**
   * Translation key of the four-eyes refusal; fallback "You cannot change your own security keys
   * here. Another administrator does it.".
   */
  public static final String KEY_SELF_REFUSED = "jcustos.webauthn.admin.self-refused";
  /** Translation key of a missing fresh proof; fallback "Confirm with your security key first.". */
  public static final String KEY_FRESH_PROOF = "jcustos.webauthn.admin.fresh-proof-required";
  /** Translation key of the confirm-with-key button; fallback "Confirm with security key". */
  public static final String KEY_CONFIRM_WITH_KEY = "jcustos.webauthn.admin.confirm-with-key";
  /**
   * Translation key of the refused last key; fallback "This is the last security key the
   * account's role requires. Reset all keys instead; the holder receives an enrolment link.".
   */
  public static final String KEY_REFUSED_LAST = "jcustos.webauthn.admin.refused-last";
  /**
   * Translation key of the refused last key of a passwordless account; fallback "This is the last
   * security key of a passwordless account. Reset all keys instead.".
   */
  public static final String KEY_REFUSED_PASSWORDLESS = "jcustos.webauthn.admin.refused-passwordless";
  /**
   * Translation key of an account the application does not know; fallback "This account is not
   * known. Check the subject id.".
   */
  public static final String KEY_UNKNOWN_ACCOUNT = "jcustos.webauthn.admin.unknown-account";
  /** Translation key of a refused permission; fallback "You may not administer security keys.". */
  public static final String KEY_NOT_PERMITTED = "jcustos.webauthn.admin.not-permitted";
  /** Translation key without a signed-in administrator; fallback "Sign in to administer security keys.". */
  public static final String KEY_NOT_SIGNED_IN = "jcustos.webauthn.admin.not-signed-in";
  /** Translation key of a failure; fallback "The security keys cannot be administered at the moment.". */
  public static final String KEY_UNAVAILABLE = "jcustos.webauthn.admin.unavailable";

  private static final String FALLBACK_TITLE = "Security keys of accounts";
  private static final String FALLBACK_ACCOUNT = "Account (subject id)";
  private static final String FALLBACK_SHOW = "Show";
  private static final String FALLBACK_ACCOUNT_ROW = "{0} - {1} key(s) - {2}";
  private static final String FALLBACK_SHOWN_ACCOUNT = "Account: {0}";
  private static final String FALLBACK_EMPTY = "The account has no security key.";
  private static final String FALLBACK_SATISFIED = "The account meets its requirement.";
  private static final String FALLBACK_NOT_REQUIRED = "No security key is required.";
  private static final String FALLBACK_PENDING = "{0} more security key(s) required by {1}.";
  private static final String FALLBACK_OVERDUE =
      "The enrolment period has ended; the role is withheld.";
  private static final String FALLBACK_UNDECIDED =
      "The requirement of the account cannot be decided.";
  private static final String FALLBACK_LINK_OPEN = "An enrolment link is open until {0}.";
  private static final String FALLBACK_REMOVE = "Remove";
  private static final String FALLBACK_REASON = "Reason (required)";
  private static final String FALLBACK_RESET = "Reset all security keys";
  private static final String FALLBACK_ISSUE_LINK = "Issue enrolment link";
  private static final String FALLBACK_REMOVE_QUESTION = "Remove the security key “{0}” of {1}?";
  private static final String FALLBACK_RESET_QUESTION = "Reset all security keys of {0}? Every "
      + "key and recovery code is withdrawn, every session ends, and an enrolment link is issued.";
  private static final String FALLBACK_CONFIRM = "Confirm";
  private static final String FALLBACK_CANCEL = "Cancel";
  private static final String FALLBACK_REMOVED = "The security key was removed.";
  private static final String FALLBACK_RESET_DONE = "{0} security key(s) were reset.";
  private static final String FALLBACK_LINK = "Enrolment link, valid once until {1} - pass it on "
      + "outside this system: {0}";
  private static final String FALLBACK_HIDE_LINK = "Hide link";
  private static final String FALLBACK_REASON_REQUIRED =
      "Enter a reason (up to 500 characters, one line).";
  private static final String FALLBACK_ACCOUNT_REQUIRED = "Enter the account's subject id.";
  private static final String FALLBACK_SELF_REFUSED = "You cannot change your own security keys "
      + "here. Another administrator does it.";
  private static final String FALLBACK_FRESH_PROOF = "Confirm with your security key first.";
  private static final String FALLBACK_CONFIRM_WITH_KEY = "Confirm with security key";
  private static final String FALLBACK_REFUSED_LAST = "This is the last security key the "
      + "account's role requires. Reset all keys instead; the holder receives an enrolment link.";
  private static final String FALLBACK_REFUSED_PASSWORDLESS = "This is the last security key of "
      + "a passwordless account. Reset all keys instead.";
  private static final String FALLBACK_UNKNOWN_ACCOUNT =
      "This account is not known. Check the subject id.";
  private static final String FALLBACK_NOT_PERMITTED = "You may not administer security keys.";
  private static final String FALLBACK_NOT_SIGNED_IN = "Sign in to administer security keys.";
  private static final String FALLBACK_UNAVAILABLE =
      "The security keys cannot be administered at the moment.";

  /** The kind of a change that waits for a confirmation or a fresh proof. */
  private enum Kind { REMOVE, RESET, ISSUE }

  /**
   * A change that waits for a confirmation or a fresh proof, bound to the account (and the key)
   * it was asked for.
   */
  private record PendingChange(Kind kind, TenantId tenant, SubjectId subject, CredentialId key) {

    /** Whether the change still concerns {@code overview}, the account on the page. */
    boolean concerns(AccountKeyOverview overview) {
      return overview != null && tenant.equals(overview.tenant())
          && subject.equals(overview.subject());
    }
  }

  private final transient SecurityKeyAdministration administration;
  private final transient SecurityKeyCeremonies ceremonies;
  private final Requirement requirement;
  private final WebAuthnBridge bridge = new WebAuthnBridge();
  private final H2 title = new H2();
  private final TextField accountField = new TextField();
  private final Button btnShow = new Button();
  private final Div accounts = new Div();
  private final Span accountLine = new Span();
  private final Span status = new Span();
  private final Div list = new Div();
  private final Span empty = new Span();
  private final TextField reasonField = new TextField();
  private final Button btnReset = new Button();
  private final Button btnIssueLink = new Button();
  private final Span confirm = new Span();
  private final Button btnConfirm = new Button();
  private final Button btnCancel = new Button();
  private final Span link = new Span();
  private final Button btnHideLink = new Button();
  private final Button btnConfirmWithKey = new Button();
  private final Span message = new Span();

  private transient AccountKeyOverview shown;
  /** The change that waits; {@code null} when none does. */
  private transient PendingChange pending;
  private Text shownMessage;
  /** The shown link; transient, so that no serialised copy of the view carries it. */
  private transient Text shownLink;

  /**
   * A view whose changes need the permission {@value SecurityKeyAdministration#PERMISSION} of the
   * current subject.
   *
   * @param administration the administration; non-null
   * @param ceremonies     the ceremonies for the administrator's step-up; non-null
   */
  public SecurityKeyAdministrationView(SecurityKeyAdministration administration,
                                       SecurityKeyCeremonies ceremonies) {
    this(administration, ceremonies,
        Requirement.permission(new PermissionName(SecurityKeyAdministration.PERMISSION)));
  }

  /**
   * A view whose changes re-check {@code requirement} against the current subject.
   *
   * @param administration the administration; non-null
   * @param ceremonies     the ceremonies for the administrator's step-up; non-null
   * @param requirement    roles and permissions a subject needs to change keys; non-null;
   *                       {@link Requirement#none()} leaves the check to the route
   */
  public SecurityKeyAdministrationView(SecurityKeyAdministration administration,
                                       SecurityKeyCeremonies ceremonies,
                                       Requirement requirement) {
    this.administration = Objects.requireNonNull(administration,
        "administration must not be null");
    this.ceremonies = Objects.requireNonNull(ceremonies, "ceremonies must not be null");
    this.requirement = Objects.requireNonNull(requirement, "requirement must not be null");
    title.setId(TITLE_ID);
    accountField.setId(TF_ACCOUNT_ID);
    btnShow.setId(BTN_SHOW_ID);
    btnShow.addClickListener(event -> showAccount(accountField.getValue()));
    accounts.setId(ACCOUNTS_ID);
    accountLine.setId(ACCOUNT_ID);
    status.setId(STATUS_ID);
    list.setId(LIST_ID);
    empty.setId(EMPTY_ID);
    reasonField.setId(TF_REASON_ID);
    reasonField.setMaxLength(SecurityKeyAdminAction.MAX_REASON_LENGTH);
    btnReset.setId(BTN_RESET_ID);
    btnReset.addThemeVariants(ButtonVariant.LUMO_ERROR);
    btnReset.addClickListener(event -> startReset());
    btnIssueLink.setId(BTN_ISSUE_LINK_ID);
    btnIssueLink.addClickListener(event -> issueLink());
    confirm.setId(CONFIRM_ID);
    btnConfirm.setId(BTN_CONFIRM_ID);
    btnConfirm.addThemeVariants(ButtonVariant.LUMO_ERROR, ButtonVariant.LUMO_PRIMARY);
    btnConfirm.addClickListener(event -> confirmed());
    btnCancel.setId(BTN_CANCEL_ID);
    btnCancel.addClickListener(event -> closeConfirmation());
    link.setId(LINK_ID);
    btnHideLink.setId(BTN_HIDE_LINK_ID);
    btnHideLink.addClickListener(event -> hideLink());
    btnConfirmWithKey.setId(BTN_CONFIRM_WITH_KEY_ID);
    btnConfirmWithKey.addClickListener(event -> confirmWithKey());
    message.setId(MESSAGE_ID);

    HorizontalLayout lookup = new HorizontalLayout(accountField, btnShow);
    lookup.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    HorizontalLayout actions = new HorizontalLayout(reasonField, btnReset, btnIssueLink);
    actions.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    HorizontalLayout confirmation = new HorizontalLayout(confirm, btnConfirm, btnCancel);
    confirmation.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    HorizontalLayout linkLine = new HorizontalLayout(link, btnHideLink);
    linkLine.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    VerticalLayout layout = getContent();
    layout.addClassName("security-key-administration-view");
    layout.add(title, lookup, accounts, accountLine, status, list, empty, actions, confirmation,
        linkLine, message, btnConfirmWithKey, bridge);
    closeConfirmation();
    hideLink();
    clearMessage();
    render();
    applyTexts();
  }

  // ---------------------------------------------------------------------------------------
  // hooks

  /**
   * The accounts the page lists with their key count and standing, for example the
   * administrators of the application. At most {@link #MAX_LISTED_ACCOUNTS} are shown.
   *
   * @return the accounts; the default is none
   */
  protected List<SubjectId> listedAccounts() {
    return List.of();
  }

  /**
   * The URL the holder opens to redeem an enrolment link - usually the route of the
   * application's {@link EnrolmentLinkView} with the token in the fragment
   * ({@code #token=}), built with {@link EnrolmentLinkView#linkUrl(String, String)}. A token in
   * the query ({@code ?token=}, the form until 00.86.00) reaches the access logs of every proxy
   * and container on the way and the init request of Vaadin (SC090); the page still accepts it,
   * but deprecated.
   *
   * @param token the plain link token; never logged
   * @return the URL, or empty to show the bare token (the default)
   */
  protected Optional<String> enrolmentUrlOf(String token) {
    return Optional.empty();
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
   * Shows an account, as the show button does.
   *
   * @param subjectId the account's subject id; blank shows nothing
   */
  public void showAccount(String subjectId) {
    clearMessage();
    closeConfirmation();
    // a change asked for the previous account never runs against this one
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
    read(admin.get(), SubjectId.of(subjectId.strip()));
  }

  /** Reads the shown account again. */
  public void refresh() {
    renderAccounts();
    if (shown != null) {
      VaadinAuthenticationAssurance.boundSubject().ifPresent(admin -> read(admin,
          shown.subject()));
    }
  }

  /**
   * The account as last read.
   *
   * @return it, or empty when none is shown
   */
  public Optional<AccountKeyOverview> shownAccount() {
    return Optional.ofNullable(shown);
  }

  private void read(BoundSubject admin, SubjectId subject) {
    if (!permitted()) {
      shown = null;
      pending = null;
      render();
      show(new Text(KEY_NOT_PERMITTED, FALLBACK_NOT_PERMITTED));
      return;
    }
    Result<AccountKeyOverview, KeyAdministrationError> read;
    try {
      read = administration.overview(admin.tenant(), subject);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The security keys of an account could not be read: {}",
          serviceFailure.getClass().getName());
      read = Result.failure(new KeyAdministrationError.Unavailable());
    }
    if (read instanceof Result.Failure<AccountKeyOverview, KeyAdministrationError> failure) {
      shown = null;
      render();
      react(failure.error());
      return;
    }
    shown = read.getOrThrow();
    render();
  }

  // ---------------------------------------------------------------------------------------
  // changes

  /**
   * Asks for the confirmation of a removal, as a row's remove button does.
   *
   * @param key the key; non-null
   */
  public void startRemove(SecurityKeySummary key) {
    Objects.requireNonNull(key, "key must not be null");
    clearMessage();
    if (shown == null) {
      return;
    }
    pending = new PendingChange(Kind.REMOVE, shown.tenant(), shown.subject(),
        key.credentialId());
    openConfirmation(new Text(KEY_REMOVE_QUESTION, FALLBACK_REMOVE_QUESTION, key.label(),
        shown.subject().value()));
  }

  private void startReset() {
    clearMessage();
    if (shown == null) {
      show(new Text(KEY_ACCOUNT_REQUIRED, FALLBACK_ACCOUNT_REQUIRED));
      return;
    }
    pending = new PendingChange(Kind.RESET, shown.tenant(), shown.subject(), null);
    openConfirmation(new Text(KEY_RESET_QUESTION, FALLBACK_RESET_QUESTION,
        shown.subject().value()));
  }

  private void issueLink() {
    clearMessage();
    closeConfirmation();
    if (shown == null) {
      show(new Text(KEY_ACCOUNT_REQUIRED, FALLBACK_ACCOUNT_REQUIRED));
      return;
    }
    pending = new PendingChange(Kind.ISSUE, shown.tenant(), shown.subject(), null);
    carryOut();
  }

  private void confirmed() {
    closeConfirmation();
    carryOut();
  }

  /**
   * Carries out the pending change: the account it was asked for, guard, administrator, reason,
   * then the administration.
   */
  private void carryOut() {
    PendingChange change = pending;
    if (change == null) {
      return;
    }
    if (!change.concerns(shown)) {
      // CWE-367: the page shows another account than the one the change was confirmed for
      pending = null;
      logger().warn("A pending administrative change no longer matches the shown account; "
          + "dropped");
      return;
    }
    if (!permitted()) {
      pending = null;
      show(new Text(KEY_NOT_PERMITTED, FALLBACK_NOT_PERMITTED));
      return;
    }
    Optional<SecurityKeyAdminAction> adminAction = adminAction();
    if (adminAction.isEmpty()) {
      return;
    }
    try {
      switch (change.kind()) {
        case REMOVE -> afterRemove(administration.removeKey(change.tenant(), change.subject(),
            change.key(), adminAction.get()));
        case RESET -> afterReset(administration.resetKeys(change.tenant(), change.subject(),
            adminAction.get()));
        case ISSUE -> afterIssue(administration.issueEnrolmentLink(change.tenant(),
            change.subject(), adminAction.get()));
        default -> {
          // every kind is handled above
        }
      }
    } catch (RuntimeException serviceFailure) {
      logger().warn("The administrative change failed: {}", serviceFailure.getClass().getName());
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
    }
  }

  private void afterRemove(Result<KeyRemoved, KeyAdministrationError> removed) {
    if (removed instanceof Result.Failure<KeyRemoved, KeyAdministrationError> refused) {
      react(refused.error());
      return;
    }
    pending = null;
    refresh();
    show(new Text(KEY_REMOVED, FALLBACK_REMOVED));
  }

  private void afterReset(Result<KeysReset, KeyAdministrationError> reset) {
    if (reset instanceof Result.Failure<KeysReset, KeyAdministrationError> refused) {
      react(refused.error());
      return;
    }
    pending = null;
    KeysReset done = reset.getOrThrow();
    refresh();
    show(new Text(KEY_RESET_DONE, FALLBACK_RESET_DONE, done.removedKeys()));
    showLink(done.link());
  }

  private void afterIssue(Result<EnrolmentLink, KeyAdministrationError> issued) {
    if (issued instanceof Result.Failure<EnrolmentLink, KeyAdministrationError> refused) {
      react(refused.error());
      return;
    }
    pending = null;
    refresh();
    showLink(issued.getOrThrow());
  }

  private void react(KeyAdministrationError error) {
    switch (error) {
      case KeyAdministrationError.SelfActionRefused ignored -> {
        pending = null;
        show(new Text(KEY_SELF_REFUSED, FALLBACK_SELF_REFUSED));
      }
      case KeyAdministrationError.FreshProofRequired ignored -> {
        show(new Text(KEY_FRESH_PROOF, FALLBACK_FRESH_PROOF));
        btnConfirmWithKey.setVisible(true);
      }
      case KeyAdministrationError.LastRequiredKey ignored -> {
        pending = null;
        show(new Text(KEY_REFUSED_LAST, FALLBACK_REFUSED_LAST));
      }
      case KeyAdministrationError.LastPasswordlessKey ignored -> {
        pending = null;
        show(new Text(KEY_REFUSED_PASSWORDLESS, FALLBACK_REFUSED_PASSWORDLESS));
      }
      case KeyAdministrationError.UnknownAccount ignored -> {
        pending = null;
        show(new Text(KEY_UNKNOWN_ACCOUNT, FALLBACK_UNKNOWN_ACCOUNT));
      }
      case KeyAdministrationError.KeyNotFound ignored -> {
        pending = null;
        refresh();
        show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      }
      case KeyAdministrationError.Unavailable ignored -> {
        pending = null;
        show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      }
    }
  }

  /** The administrator, the reason and the session; empty with a message when one is missing. */
  private Optional<SecurityKeyAdminAction> adminAction() {
    Optional<BoundSubject> admin = VaadinAuthenticationAssurance.boundSubject();
    VaadinSession session = VaadinSession.getCurrent();
    Optional<SessionId> sessionId = session == null
        ? Optional.empty()
        : VaadinAuthenticationAssurance.sessionIdOf(session);
    if (admin.isEmpty() || sessionId.isEmpty()) {
      pending = null;
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return Optional.empty();
    }
    try {
      return Optional.of(new SecurityKeyAdminAction(admin.get().tenant(), admin.get().subject(),
          reasonField.getValue() == null ? "" : reasonField.getValue(), sessionId.get()));
    } catch (IllegalArgumentException invalidReason) {
      show(new Text(KEY_REASON_REQUIRED, FALLBACK_REASON_REQUIRED));
      reasonField.focus();
      return Optional.empty();
    }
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
        logger().warn("security-key-administration: AccessDenied audit failed: {}",
            auditFailure.getClass().getName());
      }
    }
    return allowed;
  }

  // ---------------------------------------------------------------------------------------
  // fresh proof of the administrator

  /** Confirms the administrator's session with one of the own keys, as the confirm button does. */
  public void confirmWithKey() {
    Optional<BoundSubject> admin = VaadinAuthenticationAssurance.boundSubject();
    VaadinSession session = VaadinSession.getCurrent();
    Optional<SessionId> sessionId = session == null
        ? Optional.empty()
        : VaadinAuthenticationAssurance.sessionIdOf(session);
    if (admin.isEmpty() || sessionId.isEmpty()) {
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    Result<CeremonyBinding, String> binding = ceremonies.binding(STEP_UP_SCOPE);
    if (binding instanceof Result.Failure<CeremonyBinding, String> failure) {
      logger().warn("The step-up cannot run without a session: {}", failure.error());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    CeremonyBinding bindingOfCeremony = binding.getOrThrow();
    UserVerification userVerification = administration.freshProofRequirement().userVerification()
        ? UserVerification.REQUIRED
        : UserVerification.PREFERRED;
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = ceremonies.service().startAuthentication(new AuthenticationRequest.StepUp(
          admin.get().tenant(), admin.get().subject(), bindingOfCeremony, userVerification));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The step-up could not be started: {}", serviceFailure.getClass().getName());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refused) {
      show(refused.error() instanceof CeremonyError.CredentialUnknown
          ? SecurityKeyMessages.NOT_REGISTERED
          : SecurityKeyMessages.of(refused.error()));
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    btnConfirmWithKey.setEnabled(false);
    bridge.get(options.publicKeyOptionsJson(),
        outcome -> stepUpAnswered(admin.get(), sessionId.get(), options, bindingOfCeremony,
            outcome));
  }

  private void stepUpAnswered(BoundSubject admin, SessionId sessionId, CeremonyOptions options,
                              CeremonyBinding binding, WebAuthnClientOutcome outcome) {
    btnConfirmWithKey.setEnabled(true);
    if (!(outcome instanceof WebAuthnClientOutcome.Credential credential)) {
      show(SecurityKeyMessages.of(outcome));
      return;
    }
    Result<VerifiedAssertion, CeremonyError> verified;
    try {
      verified = ceremonies.service().finishAuthentication(options.id(), credential.json(),
          binding);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The step-up could not be checked: {}", serviceFailure.getClass().getName());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (verified instanceof Result.Failure<VerifiedAssertion, CeremonyError> refused) {
      show(SecurityKeyMessages.of(refused.error()));
      return;
    }
    VerifiedAssertion assertion = verified.getOrThrow();
    if (!assertion.tenant().equals(admin.tenant())
        || !assertion.subject().equals(admin.subject())) {
      // CWE-287: a key of another account never confirms the administrator's session
      logger().warn("A security key of another account answered the administrator's step-up; "
          + "refused");
      show(SecurityKeyMessages.REJECTED);
      return;
    }
    Result<StepUpCheck, KeyAdministrationError> recorded;
    try {
      recorded = administration.confirmFreshProof(sessionId, admin.tenant(), admin.subject(),
          assertion.toProof());
    } catch (RuntimeException serviceFailure) {
      logger().warn("The fresh proof could not be recorded: {}",
          serviceFailure.getClass().getName());
      recorded = Result.failure(new KeyAdministrationError.Unavailable());
    }
    if (recorded instanceof Result.Failure<StepUpCheck, KeyAdministrationError> failure) {
      react(failure.error());
      return;
    }
    if (!(recorded.getOrThrow() instanceof StepUpCheck.Satisfied)) {
      show(new Text(KEY_FRESH_PROOF, FALLBACK_FRESH_PROOF));
      return;
    }
    btnConfirmWithKey.setVisible(false);
    clearMessage();
    carryOut();
  }

  // ---------------------------------------------------------------------------------------
  // rendering

  private void render() {
    list.removeAll();
    boolean present = shown != null;
    accountLine.setVisible(present);
    status.setVisible(present);
    empty.setVisible(present && shown.keys().keys().isEmpty());
    btnReset.setEnabled(present);
    btnIssueLink.setEnabled(present);
    reasonField.setEnabled(present);
    if (!present) {
      return;
    }
    accountLine.setText(tr(KEY_SHOWN_ACCOUNT, FALLBACK_SHOWN_ACCOUNT, shown.subject().value()));
    status.setText(statusText());
    empty.setText(tr(KEY_EMPTY, FALLBACK_EMPTY));
    for (SecurityKeySummary key : shown.keys().keys()) {
      list.add(row(key));
    }
  }

  private void renderAccounts() {
    accounts.removeAll();
    List<SubjectId> named;
    try {
      named = listedAccounts();
    } catch (RuntimeException hookFailure) {
      logger().warn("listedAccounts failed: {}", hookFailure.getClass().getName());
      named = List.of();
    }
    if (named == null || named.isEmpty()) {
      accounts.setVisible(false);
      return;
    }
    Optional<BoundSubject> admin = VaadinAuthenticationAssurance.boundSubject();
    if (admin.isEmpty() || !permitted()) {
      accounts.setVisible(false);
      return;
    }
    accounts.setVisible(true);
    int position = 0;
    for (SubjectId subject : named.stream().limit(MAX_LISTED_ACCOUNTS).toList()) {
      Optional<AccountKeys> keys = keysOf(admin.get(), subject);
      Button open = new Button(tr(KEY_ACCOUNT_ROW, FALLBACK_ACCOUNT_ROW, subject.value(),
          keys.map(found -> String.valueOf(found.keys().size())).orElse("?"),
          keys.map(this::standingOf).orElse("?")), event -> showAccount(subject.value()));
      open.setId(BTN_ACCOUNT_ID_PREFIX + position++);
      open.addThemeVariants(ButtonVariant.LUMO_TERTIARY);
      accounts.add(new Div(open));
    }
  }

  /** The keys and standing of a listed account; empty when they cannot be read. */
  private Optional<AccountKeys> keysOf(BoundSubject admin, SubjectId subject) {
    try {
      return administration.overview(admin.tenant(), subject)
          .fold(overview -> Optional.of(overview.keys()), refused -> Optional.empty());
    } catch (RuntimeException serviceFailure) {
      return Optional.empty();
    }
  }

  private HorizontalLayout row(SecurityKeySummary key) {
    String ref = key.keyRef();
    Span label = new Span(key.label());
    label.getStyle().set("font-weight", "bold");
    // the panel's vocabulary for a key's details: same keys, fallbacks and separator
    StringBuilder details = new StringBuilder(key.deviceBound()
        ? tr(SecurityKeyManagementPanel.KEY_KIND_DEVICE_BOUND,
            SecurityKeyManagementPanel.FALLBACK_KIND_DEVICE_BOUND)
        : tr(SecurityKeyManagementPanel.KEY_KIND_SYNCED,
            SecurityKeyManagementPanel.FALLBACK_KIND_SYNCED));
    details.append(SecurityKeyManagementPanel.DETAILS_SEPARATOR)
        .append(tr(SecurityKeyManagementPanel.KEY_CREATED,
            SecurityKeyManagementPanel.FALLBACK_CREATED, format(key.createdAt())));
    if (key.status() == KeyStatus.SUSPENDED_COUNTER_REGRESSION) {
      details.append(SecurityKeyManagementPanel.DETAILS_SEPARATOR)
          .append(tr(SecurityKeyManagementPanel.KEY_STATUS_SUSPENDED,
              SecurityKeyManagementPanel.FALLBACK_STATUS_SUSPENDED));
    } else if (key.status() == KeyStatus.REVOKED) {
      details.append(SecurityKeyManagementPanel.DETAILS_SEPARATOR)
          .append(tr(SecurityKeyManagementPanel.KEY_STATUS_REVOKED,
              SecurityKeyManagementPanel.FALLBACK_STATUS_REVOKED));
    }
    Button remove = new Button(tr(KEY_REMOVE, FALLBACK_REMOVE), event -> startRemove(key));
    remove.setId(BTN_REMOVE_ID_PREFIX + ref);
    remove.addThemeVariants(ButtonVariant.LUMO_TERTIARY, ButtonVariant.LUMO_ERROR);
    VerticalLayout text = new VerticalLayout(label, new Span(details.toString()));
    text.setPadding(false);
    text.setSpacing(false);
    HorizontalLayout row = new HorizontalLayout(text, remove);
    row.setId(ROW_ID_PREFIX + ref);
    row.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    return row;
  }

  private String statusText() {
    StringBuilder line = new StringBuilder(standingOf(shown.keys()));
    shown.enrolmentLinkExpiresAt().ifPresent(expiry -> line.append(' ')
        .append(tr(KEY_LINK_OPEN, FALLBACK_LINK_OPEN, format(expiry))));
    return line.toString();
  }

  /** The standing of an account in words; the undecided text when the rule cannot say. */
  private String standingOf(AccountKeys keys) {
    return keys.status()
        .map(standing -> standing(standing, keys))
        .orElseGet(() -> tr(KEY_UNDECIDED, FALLBACK_UNDECIDED));
  }

  private String standing(AccountKeyStatus standing, AccountKeys keys) {
    return switch (standing) {
      case AccountKeyStatus.NotRequired ignored -> tr(KEY_NOT_REQUIRED, FALLBACK_NOT_REQUIRED);
      case AccountKeyStatus.Satisfied ignored -> tr(KEY_SATISFIED, FALLBACK_SATISFIED);
      case AccountKeyStatus.EnrolmentPending pendingEnrolment -> tr(KEY_PENDING,
          FALLBACK_PENDING, Math.max(1, keys.keysStillNeeded()),
          format(pendingEnrolment.deadline()));
      case AccountKeyStatus.UnderProvisioned shortOfKeys -> tr(KEY_PENDING, FALLBACK_PENDING,
          Math.max(1, shortOfKeys.minimum() - shortOfKeys.active()),
          format(shortOfKeys.deadline()));
      case AccountKeyStatus.EnrolmentOverdue ignored -> tr(KEY_OVERDUE, FALLBACK_OVERDUE);
    };
  }

  private void showLink(EnrolmentLink issued) {
    String token;
    try {
      token = new String(issued.token().asChars());
    } finally {
      issued.destroy();
    }
    String shownValue;
    try {
      shownValue = enrolmentUrlOf(token).filter(url -> !url.isBlank()).orElse(token);
    } catch (RuntimeException hookFailure) {
      logger().warn("enrolmentUrlOf failed: {}", hookFailure.getClass().getName());
      shownValue = token;
    }
    shownLink = new Text(KEY_LINK, FALLBACK_LINK, shownValue, new DateParameter(issued.expiresAt()));
    link.setText(shownLink.render(this));
    link.setVisible(true);
    btnHideLink.setVisible(true);
  }

  /** Removes the enrolment link from the page, as the hide button does. */
  public void hideLink() {
    shownLink = null;
    link.setText("");
    link.setVisible(false);
    btnHideLink.setVisible(false);
  }

  private void openConfirmation(Text question) {
    confirm.setText(question.render(this));
    confirm.setVisible(true);
    btnConfirm.setVisible(true);
    btnCancel.setVisible(true);
  }

  private void closeConfirmation() {
    confirm.setVisible(false);
    btnConfirm.setVisible(false);
    btnCancel.setVisible(false);
  }

  private void show(SecurityKeyMessages messages) {
    show(new Text(messages.key(), messages.fallback()));
  }

  private void show(Text text) {
    shownMessage = text;
    message.setText(text.render(this));
    message.setVisible(true);
  }

  private void clearMessage() {
    shownMessage = null;
    message.setText("");
    message.setVisible(false);
    btnConfirmWithKey.setVisible(false);
  }

  private String format(Instant instant) {
    Locale locale = getLocale() == null ? Locale.ENGLISH : getLocale();
    return DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withLocale(locale)
        .withZone(displayZone())
        .format(instant);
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
    btnIssueLink.setText(tr(KEY_ISSUE_LINK, FALLBACK_ISSUE_LINK));
    btnConfirm.setText(tr(KEY_CONFIRM, FALLBACK_CONFIRM));
    btnCancel.setText(tr(KEY_CANCEL, FALLBACK_CANCEL));
    btnHideLink.setText(tr(KEY_HIDE_LINK, FALLBACK_HIDE_LINK));
    btnConfirmWithKey.setText(tr(KEY_CONFIRM_WITH_KEY, FALLBACK_CONFIRM_WITH_KEY));
    if (shownMessage != null) {
      message.setText(shownMessage.render(this));
    }
    if (shownLink != null) {
      link.setText(shownLink.render(this));
    }
    render();
  }

  @Override
  protected void onAttach(AttachEvent attachEvent) {
    super.onAttach(attachEvent);
    // the hook runs after the subclass is constructed, never from the constructor
    renderAccounts();
  }

  @Override
  protected void onDetach(DetachEvent detachEvent) {
    // the link leaves the page and the session state with the view
    hideLink();
    pending = null;
    super.onDetach(detachEvent);
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
    if (isAttached()) {
      renderAccounts();
    }
  }

  /** A date parameter, formatted in the current locale when the text is rendered. */
  private record DateParameter(Instant at) implements Serializable {
  }

  /** A translatable text with its parameters, kept so that a locale change can render it again. */
  private record Text(String key, String fallback, Object... params) implements Serializable {

    String render(SecurityKeyAdministrationView view) {
      Object[] rendered = new Object[params.length];
      for (int i = 0; i < params.length; i++) {
        rendered[i] = params[i] instanceof DateParameter date ? view.format(date.at()) : params[i];
      }
      return VaadinTranslations.tr(view, key, fallback, rendered);
    }
  }

  /** Destroys a plain secret that is no longer needed; a destroyed one is left alone. */
  static void destroyQuietly(SecretValue secret) {
    if (secret != null && !secret.isDestroyed()) {
      secret.destroy();
    }
  }
}
