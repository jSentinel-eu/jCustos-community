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
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.StepUpCheck;
import eu.jsentinel.jcustos.authentication.assurance.StepUpRequirement;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance.BoundSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.RegistrationRequest;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeys;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyChangeError;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyRemoved;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeySummary;
import eu.jsentinel.jcustos.credential.webauthn.policy.AccountKeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.policy.EffectiveSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.session.SessionId;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * The security keys on the account page (00.86.00, S4c; Architecture-WebAuthn 4.5, 5.1, 5.6,
 * 7.1): the holder's keys with label, kind (device-bound or synchronised passkey), model,
 * registration, last use and status; adding a key with the guidance to register the second one
 * at once; renaming; removing - and the refusal of the last key a requirement depends on.
 *
 * <p>The panel works for the subject bound to the current session
 * ({@link VaadinAuthenticationAssurance#boundSubject()}) and never takes an account from
 * elsewhere. Lists, renames and removals go to the {@link SecurityKeyAccountService}; a new key
 * is registered with the ceremony service of {@link SecurityKeyCeremonies} through the
 * {@link WebAuthnBridge}.</p>
 *
 * <ul>
 *   <li><strong>Add.</strong> The registration needs a fresh proof in the session (the ceremony
 *       service's {@code FreshProofCheck}). The holder may name the key before the browser asks
 *       for it; the label is stored after the registration. When the account's rule demands
 *       more keys than it holds - two keys for a hardware requirement - the panel says so right
 *       after the registration and asks for the next key, a different one (Architecture 5.1);
 *       the browser itself refuses a key that is already registered
 *       ({@code excludeCredentials}).</li>
 *   <li><strong>Remove.</strong> A confirmation, then
 *       {@link SecurityKeyAccountService#remove} with the session's id. The last key of a
 *       requirement is refused ({@link #KEY_REFUSED_LAST}); the key stays. A removal that leaves
 *       the account short of its rule shows the end of the replacement period.</li>
 *   <li><strong>Fresh proof.</strong> When the session holds no fresh proof, the panel offers
 *       to confirm with one of the account's keys (a step-up ceremony), records the verified
 *       proof through {@link SecurityKeyAccountService#confirmFreshProof} and repeats a pending
 *       removal. A registration is not repeated automatically - the browser needs the user's
 *       click for it. {@link #onFreshProofRequired(StepUpRequirement)} is the place for an
 *       application's own step-up dialog (for example with TOTP).</li>
 * </ul>
 *
 * <p>Nothing secret is shown: the element ids of a row carry the hashed key reference
 * ({@link SecurityKeySummary#keyRef()}), never the credential id.</p>
 *
 * <p><strong>Translations.</strong> Every text comes from the application's
 * {@code I18NProvider} through {@link VaadinTranslations}, with an English fallback, under the
 * keys {@code jcustos.webauthn.keys.*} named by the {@code KEY_…} constants and the keys of
 * {@link SecurityKeyMessages}. Dates are shown in {@link #displayZone()}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class SecurityKeyManagementPanel extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Scope of the registration binding within the session. */
  static final String REGISTRATION_SCOPE = "security-keys";
  /** Scope of the step-up binding within the session. */
  static final String STEP_UP_SCOPE = "security-keys-step-up";

  /** Test ID of the title. */
  public static final String TITLE_ID = "security-keys-title";
  /** Test ID of the line on the account's requirement. */
  public static final String STATUS_ID = "security-keys-status";
  /** Test ID of the guidance to register the next key. */
  public static final String GUIDANCE_ID = "security-keys-guidance";
  /** Test ID of the list of keys. */
  public static final String LIST_ID = "security-keys-list";
  /** Test ID of the line shown without keys. */
  public static final String EMPTY_ID = "security-keys-empty";
  /** CSS class of a row. */
  public static final String ROW_CLASS = "security-key-row";
  /** Prefix of the test ID of a row; the key reference follows. */
  public static final String ROW_ID_PREFIX = "security-key-row-";
  /** Prefix of the test ID of a row's label; the key reference follows. */
  public static final String LABEL_ID_PREFIX = "security-key-label-";
  /** Prefix of the test ID of a row's details; the key reference follows. */
  public static final String DETAILS_ID_PREFIX = "security-key-details-";
  /** Prefix of the test ID of a row's rename button; the key reference follows. */
  public static final String BTN_RENAME_ID_PREFIX = "security-key-btn-rename-";
  /** Prefix of the test ID of a row's remove button; the key reference follows. */
  public static final String BTN_REMOVE_ID_PREFIX = "security-key-btn-remove-";
  /** Test ID of the label field of a new key. */
  public static final String TF_NEW_LABEL_ID = "security-keys-tf-new-label";
  /** Test ID of the add button. */
  public static final String BTN_ADD_ID = "security-keys-btn-add";
  /** Test ID of the label field when renaming. */
  public static final String TF_RENAME_ID = "security-keys-tf-rename";
  /** Test ID of the button that saves a new label. */
  public static final String BTN_SAVE_LABEL_ID = "security-keys-btn-save-label";
  /** Test ID of the question before a removal. */
  public static final String CONFIRM_REMOVE_ID = "security-keys-confirm-remove";
  /** Test ID of the button that confirms a removal. */
  public static final String BTN_CONFIRM_REMOVE_ID = "security-keys-btn-confirm-remove";
  /** Test ID of the button that cancels a rename or a removal. */
  public static final String BTN_CANCEL_ID = "security-keys-btn-cancel";
  /** Test ID of the button that confirms the session with a key. */
  public static final String BTN_CONFIRM_WITH_KEY_ID = "security-keys-btn-confirm-with-key";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "security-keys-message";

  /** Translation key of the title; fallback "Security keys". */
  public static final String KEY_TITLE = "jcustos.webauthn.keys.title";
  /** Translation key without keys; fallback "No security key is registered yet.". */
  public static final String KEY_EMPTY = "jcustos.webauthn.keys.empty";
  /** Translation key of the add button; fallback "Add security key". */
  public static final String KEY_ADD = "jcustos.webauthn.keys.add";
  /** Translation key of the label field of a new key; fallback "Name of the new key (optional)". */
  public static final String KEY_NEW_LABEL = "jcustos.webauthn.keys.new-label";
  /** Translation key of the rename button; fallback "Rename". */
  public static final String KEY_RENAME = "jcustos.webauthn.keys.rename";
  /** Translation key of the label field when renaming; fallback "Name". */
  public static final String KEY_LABEL = "jcustos.webauthn.keys.label";
  /** Translation key of the save button; fallback "Save". */
  public static final String KEY_SAVE = "jcustos.webauthn.keys.save";
  /** Translation key of the remove button; fallback "Remove". */
  public static final String KEY_REMOVE = "jcustos.webauthn.keys.remove";
  /** Translation key of the removal question, parameter {0} the label; fallback "Remove the security key “{0}”?". */
  public static final String KEY_REMOVE_QUESTION = "jcustos.webauthn.keys.remove.question";
  /** Translation key of the cancel button; fallback "Cancel". */
  public static final String KEY_CANCEL = "jcustos.webauthn.keys.cancel";
  /**
   * Translation key of the refusal of the last required key; fallback "This is the last
   * security key your role requires. It cannot be removed here; an administrator can reset your
   * keys.".
   */
  public static final String KEY_REFUSED_LAST = "jcustos.webauthn.keys.remove.refused-last";
  /**
   * Translation key of the refusal of the last key of a passwordless account; fallback "This is
   * the last security key of your account, and signing in with a password is switched off. It
   * cannot be removed.".
   */
  public static final String KEY_REFUSED_PASSWORDLESS =
      "jcustos.webauthn.keys.remove.refused-passwordless";
  /** Translation key after a removal; fallback "The security key was removed.". */
  public static final String KEY_REMOVED = "jcustos.webauthn.keys.removed";
  /**
   * Translation key of the replacement period, parameter {0} the deadline; fallback "Register a
   * replacement key by {0}. Until then the rights of your role are withheld.".
   */
  public static final String KEY_REPLACEMENT = "jcustos.webauthn.keys.replacement-period";
  /** Translation key after a registration; fallback "The security key was registered.". */
  public static final String KEY_ADDED = "jcustos.webauthn.keys.added";
  /**
   * Translation key of the two-key guidance, parameter {0} the keys still missing; fallback
   * "Register another security key now - a different one. Your role requires {0} more.".
   */
  public static final String KEY_SECOND_REQUIRED = "jcustos.webauthn.keys.second-required";
  /**
   * Translation key of a pending enrolment, parameters {0} the keys required and {1} the
   * deadline; fallback "Your role requires {0} security key(s). Register them by {1}.".
   */
  public static final String KEY_ENROLMENT_PENDING = "jcustos.webauthn.keys.enrolment-pending";
  /**
   * Translation key of an account short of keys, parameters {0} active, {1} required, {2} the
   * deadline; fallback "{0} of {1} required security keys are registered. Register the missing
   * keys by {2}.".
   */
  public static final String KEY_UNDER_PROVISIONED = "jcustos.webauthn.keys.under-provisioned";
  /**
   * Translation key of an overdue account; fallback "The period to register the required
   * security keys has ended. An administrator can restore your access.".
   */
  public static final String KEY_OVERDUE = "jcustos.webauthn.keys.overdue";
  /**
   * Translation key of an account past its period that holds some keys, but fewer than the
   * minimum (SC004, Architecture 5.6), parameters {0} active, {1} required; fallback "{0} of {1}
   * required security keys are registered, and the period to register them has ended. Confirm
   * with one of your keys, then register the missing ones.".
   *
   * @since 00.87.00
   */
  public static final String KEY_OVERDUE_WITH_KEYS = "jcustos.webauthn.keys.overdue-with-keys";
  /** Translation key of a device-bound key; fallback "Device-bound security key". */
  public static final String KEY_KIND_DEVICE_BOUND = "jcustos.webauthn.keys.kind.device-bound";
  /** Translation key of a synchronised passkey; fallback "Synced passkey". */
  public static final String KEY_KIND_SYNCED = "jcustos.webauthn.keys.kind.synced";
  /** Translation key of the registration date, parameter {0}; fallback "Registered {0}". */
  public static final String KEY_CREATED = "jcustos.webauthn.keys.column.created";
  /** Translation key of the last use, parameter {0}; fallback "Last used {0}". */
  public static final String KEY_LAST_USED = "jcustos.webauthn.keys.column.last-used";
  /** Translation key of a key never used; fallback "Not used yet". */
  public static final String KEY_NEVER_USED = "jcustos.webauthn.keys.column.never-used";
  /** Translation key of a suspended key; fallback "Suspended". */
  public static final String KEY_STATUS_SUSPENDED = "jcustos.webauthn.keys.status.suspended";
  /** Translation key of a revoked key; fallback "Revoked". */
  public static final String KEY_STATUS_REVOKED = "jcustos.webauthn.keys.status.revoked";
  /**
   * Translation key of a key that does not count for the requirement; fallback "Does not meet
   * the requirement of your role".
   */
  public static final String KEY_NOT_COUNTED = "jcustos.webauthn.keys.not-counted";
  /**
   * Translation key when a fresh proof is missing; fallback "Confirm with one of your security
   * keys first.".
   */
  public static final String KEY_FRESH_PROOF = "jcustos.webauthn.keys.fresh-proof-required";
  /**
   * Translation key when a fresh proof is missing and no key can give it; fallback "Sign in
   * again to change your security keys.".
   */
  public static final String KEY_SIGN_IN_AGAIN = "jcustos.webauthn.keys.sign-in-again";
  /** Translation key of the confirm-with-key button; fallback "Confirm with security key". */
  public static final String KEY_CONFIRM_WITH_KEY = "jcustos.webauthn.keys.confirm-with-key";
  /**
   * Translation key after a confirmation before a registration; fallback "Confirmed. Add the
   * security key now.".
   */
  public static final String KEY_CONFIRMED = "jcustos.webauthn.keys.confirmed";
  /**
   * Translation key of an invalid label; fallback "Use 1 to 64 characters without line
   * breaks.".
   */
  public static final String KEY_INVALID_LABEL = "jcustos.webauthn.keys.invalid-label";
  /**
   * Translation key when the account may not register keys; fallback "Security keys are not
   * available for this account.".
   */
  public static final String KEY_NOT_OFFERED = "jcustos.webauthn.keys.not-offered";
  /**
   * Translation key of a failure; fallback "Security keys cannot be managed at the moment.
   * Please try again later.".
   */
  public static final String KEY_UNAVAILABLE = "jcustos.webauthn.keys.unavailable";
  /** Translation key without a signed-in account; fallback "Sign in to manage your security keys.". */
  public static final String KEY_NOT_SIGNED_IN = "jcustos.webauthn.keys.not-signed-in";

  private static final String FALLBACK_TITLE = "Security keys";
  private static final String FALLBACK_EMPTY = "No security key is registered yet.";
  private static final String FALLBACK_ADD = "Add security key";
  private static final String FALLBACK_NEW_LABEL = "Name of the new key (optional)";
  private static final String FALLBACK_RENAME = "Rename";
  private static final String FALLBACK_LABEL = "Name";
  private static final String FALLBACK_SAVE = "Save";
  private static final String FALLBACK_REMOVE = "Remove";
  private static final String FALLBACK_REMOVE_QUESTION = "Remove the security key “{0}”?";
  private static final String FALLBACK_CANCEL = "Cancel";
  private static final String FALLBACK_REFUSED_LAST = "This is the last security key your role "
      + "requires. It cannot be removed here; an administrator can reset your keys.";
  private static final String FALLBACK_REFUSED_PASSWORDLESS = "This is the last security key of "
      + "your account, and signing in with a password is switched off. It cannot be removed.";
  private static final String FALLBACK_REMOVED = "The security key was removed.";
  private static final String FALLBACK_REPLACEMENT = "Register a replacement key by {0}. Until "
      + "then the rights of your role are withheld.";
  private static final String FALLBACK_ADDED = "The security key was registered.";
  private static final String FALLBACK_SECOND_REQUIRED = "Register another security key now - a "
      + "different one. Your role requires {0} more.";
  private static final String FALLBACK_ENROLMENT_PENDING = "Your role requires {0} security "
      + "key(s). Register them by {1}.";
  private static final String FALLBACK_UNDER_PROVISIONED = "{0} of {1} required security keys "
      + "are registered. Register the missing keys by {2}.";
  private static final String FALLBACK_OVERDUE = "The period to register the required security "
      + "keys has ended. An administrator can restore your access.";
  private static final String FALLBACK_OVERDUE_WITH_KEYS = "{0} of {1} required security keys "
      + "are registered, and the period to register them has ended. Confirm with one of your "
      + "keys, then register the missing ones.";
  /**
   * Separator between the parts of a key's details line; shared with
   * {@link SecurityKeyAdministrationView}, which renders the same line, as are the fallbacks of
   * the kind, creation and status parts below.
   */
  static final String DETAILS_SEPARATOR = " · ";
  static final String FALLBACK_KIND_DEVICE_BOUND = "Device-bound security key";
  static final String FALLBACK_KIND_SYNCED = "Synced passkey";
  static final String FALLBACK_CREATED = "Registered {0}";
  private static final String FALLBACK_LAST_USED = "Last used {0}";
  private static final String FALLBACK_NEVER_USED = "Not used yet";
  static final String FALLBACK_STATUS_SUSPENDED = "Suspended";
  static final String FALLBACK_STATUS_REVOKED = "Revoked";
  private static final String FALLBACK_NOT_COUNTED = "Does not meet the requirement of your role";
  private static final String FALLBACK_FRESH_PROOF = "Confirm with one of your security keys "
      + "first.";
  private static final String FALLBACK_SIGN_IN_AGAIN = "Sign in again to change your security "
      + "keys.";
  private static final String FALLBACK_CONFIRM_WITH_KEY = "Confirm with security key";
  private static final String FALLBACK_CONFIRMED = "Confirmed. Add the security key now.";
  private static final String FALLBACK_INVALID_LABEL = "Use 1 to 64 characters without line "
      + "breaks.";
  private static final String FALLBACK_NOT_OFFERED = "Security keys are not available for this "
      + "account.";
  private static final String FALLBACK_UNAVAILABLE = "Security keys cannot be managed at the "
      + "moment. Please try again later.";
  private static final String FALLBACK_NOT_SIGNED_IN = "Sign in to manage your security keys.";

  /** What waits for a fresh proof. */
  private enum Pending { NONE, ADD, REMOVE }

  private final transient SecurityKeyAccountService accounts;
  private final transient SecurityKeyCeremonies ceremonies;
  private final WebAuthnBridge bridge = new WebAuthnBridge();
  private final H3 title = new H3();
  private final Span status = new Span();
  private final Span guidance = new Span();
  private final Div list = new Div();
  private final Span empty = new Span();
  private final TextField newLabel = new TextField();
  private final Button btnAdd = new Button();
  private final TextField renameField = new TextField();
  private final Button btnSaveLabel = new Button();
  private final Span confirmRemove = new Span();
  private final Button btnConfirmRemove = new Button();
  private final Button btnCancel = new Button();
  private final Button btnConfirmWithKey = new Button();
  private final Span message = new Span();

  private transient AccountKeys current;
  private transient CredentialId selected;
  private String selectedLabel;
  private Pending pending = Pending.NONE;
  private transient StepUpRequirement pendingRequirement;
  private Text shownMessage;
  private Text shownGuidance;

  /**
   * A panel over the account service and the ceremonies; it reads the keys when it is attached.
   *
   * @param accounts   the self-service of the keys; non-null
   * @param ceremonies the ceremony service, tenant and origin for a registration; non-null
   */
  public SecurityKeyManagementPanel(SecurityKeyAccountService accounts,
                                    SecurityKeyCeremonies ceremonies) {
    this.accounts = Objects.requireNonNull(accounts, "accounts must not be null");
    this.ceremonies = Objects.requireNonNull(ceremonies, "ceremonies must not be null");
    title.setId(TITLE_ID);
    status.setId(STATUS_ID);
    status.setVisible(false);
    guidance.setId(GUIDANCE_ID);
    guidance.setVisible(false);
    list.setId(LIST_ID);
    list.addClassName("security-keys-list");
    empty.setId(EMPTY_ID);
    newLabel.setId(TF_NEW_LABEL_ID);
    newLabel.setMaxLength(WebAuthnCredentialRecord.MAX_LABEL_LENGTH);
    btnAdd.setId(BTN_ADD_ID);
    btnAdd.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnAdd.addClickListener(event -> addKey());
    renameField.setId(TF_RENAME_ID);
    renameField.setMaxLength(WebAuthnCredentialRecord.MAX_LABEL_LENGTH);
    btnSaveLabel.setId(BTN_SAVE_LABEL_ID);
    btnSaveLabel.addClickListener(event -> saveLabel());
    confirmRemove.setId(CONFIRM_REMOVE_ID);
    btnConfirmRemove.setId(BTN_CONFIRM_REMOVE_ID);
    btnConfirmRemove.addThemeVariants(ButtonVariant.LUMO_ERROR);
    btnConfirmRemove.addClickListener(event -> removeSelected());
    btnCancel.setId(BTN_CANCEL_ID);
    btnCancel.addClickListener(event -> closeEditing());
    btnConfirmWithKey.setId(BTN_CONFIRM_WITH_KEY_ID);
    btnConfirmWithKey.addClickListener(event -> confirmWithKey());
    btnConfirmWithKey.setVisible(false);
    message.setId(MESSAGE_ID);
    message.setVisible(false);
    closeEditing();

    HorizontalLayout add = new HorizontalLayout(newLabel, btnAdd);
    add.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    HorizontalLayout editing = new HorizontalLayout(renameField, btnSaveLabel, confirmRemove,
        btnConfirmRemove, btnCancel);
    editing.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    VerticalLayout layout = getContent();
    layout.addClassName("security-key-management-panel");
    layout.setPadding(false);
    layout.add(title, status, list, empty, editing, add, guidance, message, btnConfirmWithKey,
        bridge);
    applyTexts();
  }

  // ---------------------------------------------------------------------------------------
  // reading

  /** Reads the keys again. */
  public void refresh() {
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    if (bound.isEmpty()) {
      current = null;
      setEnabledAll(false);
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      render();
      return;
    }
    Result<AccountKeys, KeyChangeError> read;
    try {
      read = accounts.myKeys(bound.get().tenant(), bound.get().subject());
    } catch (RuntimeException serviceFailure) {
      logger().warn("The security keys could not be read: {}",
          serviceFailure.getClass().getName());
      read = Result.failure(new KeyChangeError.Unavailable());
    }
    if (read instanceof Result.Failure<AccountKeys, KeyChangeError> failure) {
      logger().warn("The security keys could not be read: {}", failure.error().code());
      current = null;
      setEnabledAll(false);
      show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      render();
      return;
    }
    current = read.getOrThrow();
    setEnabledAll(true);
    render();
  }

  /**
   * The keys and the account's standing, as last read.
   *
   * @return them, or empty when nothing could be read
   */
  public Optional<AccountKeys> accountKeys() {
    return Optional.ofNullable(current);
  }

  // ---------------------------------------------------------------------------------------
  // add

  /** Starts the registration of a new key, as the add button does. */
  public void addKey() {
    clearMessage();
    clearGuidance();
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    if (bound.isEmpty()) {
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    Result<Optional<String>, KeyChangeError> requested = requestedLabel();
    if (requested.isFailure()) {
      show(new Text(KEY_INVALID_LABEL, FALLBACK_INVALID_LABEL));
      return;
    }
    Optional<String> label = requested.getOrThrow();
    Result<CeremonyBinding, String> binding = ceremonies.binding(REGISTRATION_SCOPE);
    if (binding instanceof Result.Failure<CeremonyBinding, String> failure) {
      logger().warn("A security key cannot be registered without a session: {}", failure.error());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    CeremonyBinding bindingOfCeremony = binding.getOrThrow();
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = ceremonies.service().startRegistration(RegistrationRequest.forAccount(
          bound.get().tenant(), bound.get().subject(), displayNameOf(bound.get()),
          bindingOfCeremony));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The registration could not be started: {}",
          serviceFailure.getClass().getName());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refused) {
      logger().info("The registration was not started: {}", refused.error().code());
      registrationRefused(refused.error());
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    btnAdd.setEnabled(false);
    bridge.create(options.publicKeyOptionsJson(),
        outcome -> registered(bound.get(), options, bindingOfCeremony, label, outcome));
  }

  private void registered(BoundSubject bound, CeremonyOptions options, CeremonyBinding binding,
                          Optional<String> label, WebAuthnClientOutcome outcome) {
    btnAdd.setEnabled(current != null && current.mayAddKeys());
    if (!(outcome instanceof WebAuthnClientOutcome.Credential credential)) {
      logger().info("The browser answered the registration without a key: {}", outcome);
      show(SecurityKeyMessages.of(outcome));
      return;
    }
    Result<WebAuthnCredentialRecord, CeremonyError> finished;
    try {
      finished = ceremonies.service().finishRegistration(options.id(), credential.json(),
          binding);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The registration could not be finished: {}",
          serviceFailure.getClass().getName());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (finished instanceof Result.Failure<WebAuthnCredentialRecord, CeremonyError> refused) {
      logger().info("The registration was refused: {}", refused.error().code());
      registrationRefused(refused.error());
      return;
    }
    WebAuthnCredentialRecord key = finished.getOrThrow();
    Text outcomeText = new Text(KEY_ADDED, FALLBACK_ADDED);
    if (label.isPresent()) {
      Result<SecurityKeySummary, KeyChangeError> renamed = renameSafely(bound, key.credentialId(),
          label.get());
      if (renamed.isFailure()) {
        outcomeText = new Text(KEY_INVALID_LABEL, FALLBACK_INVALID_LABEL);
      }
    }
    newLabel.clear();
    refresh();
    show(outcomeText);
    int missing = current == null ? 0 : current.keysStillNeeded();
    if (missing > 0) {
      // Architecture 5.1: the second key at once, in the same fresh session
      shownGuidance = new Text(KEY_SECOND_REQUIRED, FALLBACK_SECOND_REQUIRED, missing);
      applyGuidance();
      newLabel.focus();
    }
  }

  private void registrationRefused(CeremonyError error) {
    switch (error) {
      case CeremonyError.FreshProofRequired required -> freshProofRequired(Pending.ADD,
          StepUpRequirement.secondFactor(required.maxAge()));
      case CeremonyError.KeyClassRejected ignored -> show(new Text(KEY_NOT_OFFERED,
          FALLBACK_NOT_OFFERED));
      case CeremonyError.DuplicateCredential ignored -> show(SecurityKeyMessages.ALREADY_REGISTERED);
      // SC004: past the period only a key of the account (or an administrator's link) opens it
      case CeremonyError.EnrolmentPeriodEnded ignored -> {
        if (current != null && current.overdueWithKeys()) {
          freshProofRequired(Pending.ADD,
              StepUpRequirement.secondFactor(StepUpRequirement.DEFAULT_MAX_AGE));
        } else {
          show(new Text(KEY_OVERDUE, FALLBACK_OVERDUE));
        }
      }
      default -> show(SecurityKeyMessages.of(error));
    }
  }

  /**
   * The label the holder typed for a new key.
   *
   * @return empty when the field is blank, the normalised label when it is valid,
   *     {@link KeyChangeError.InvalidLabel} when it is not
   */
  private Result<Optional<String>, KeyChangeError> requestedLabel() {
    String typed = newLabel.getValue();
    if (typed == null || typed.isBlank()) {
      return Result.success(Optional.empty());
    }
    try {
      return Result.success(Optional.of(WebAuthnCredentialRecord.normalizeLabel(typed)));
    } catch (IllegalArgumentException invalid) {
      return Result.failure(new KeyChangeError.InvalidLabel());
    }
  }

  // ---------------------------------------------------------------------------------------
  // rename

  /**
   * Opens the rename field for a key of the list, as its rename button does.
   *
   * @param key the key; non-null
   */
  public void startRename(SecurityKeySummary key) {
    Objects.requireNonNull(key, "key must not be null");
    closeEditing();
    clearMessage();
    selected = key.credentialId();
    selectedLabel = key.label();
    renameField.setValue(key.label());
    renameField.setVisible(true);
    btnSaveLabel.setVisible(true);
    btnCancel.setVisible(true);
  }

  private void saveLabel() {
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    if (bound.isEmpty() || selected == null) {
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    Result<SecurityKeySummary, KeyChangeError> renamed =
        renameSafely(bound.get(), selected, renameField.getValue());
    if (renamed instanceof Result.Failure<SecurityKeySummary, KeyChangeError> refused) {
      react(refused.error());
      return;
    }
    closeEditing();
    refresh();
  }

  private Result<SecurityKeySummary, KeyChangeError> renameSafely(BoundSubject bound,
                                                                  CredentialId key,
                                                                  String label) {
    try {
      return accounts.rename(bound.tenant(), bound.subject(), key,
          label == null ? "" : label);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The security key could not be renamed: {}",
          serviceFailure.getClass().getName());
      return Result.failure(new KeyChangeError.Unavailable());
    }
  }

  // ---------------------------------------------------------------------------------------
  // remove

  /**
   * Asks for the confirmation of a removal, as a row's remove button does.
   *
   * @param key the key; non-null
   */
  public void startRemove(SecurityKeySummary key) {
    Objects.requireNonNull(key, "key must not be null");
    closeEditing();
    clearMessage();
    selected = key.credentialId();
    selectedLabel = key.label();
    confirmRemove.setText(VaadinTranslations.tr(this, KEY_REMOVE_QUESTION,
        FALLBACK_REMOVE_QUESTION, selectedLabel));
    confirmRemove.setVisible(true);
    btnConfirmRemove.setVisible(true);
    btnCancel.setVisible(true);
  }

  private void removeSelected() {
    clearMessage();
    clearGuidance();
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    VaadinSession session = VaadinSession.getCurrent();
    Optional<SessionId> sessionId = session == null
        ? Optional.empty()
        : VaadinAuthenticationAssurance.sessionIdOf(session);
    if (bound.isEmpty() || sessionId.isEmpty() || selected == null) {
      show(new Text(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN));
      return;
    }
    Result<KeyRemoved, KeyChangeError> removed;
    try {
      removed = accounts.remove(bound.get().tenant(), bound.get().subject(), selected,
          sessionId.get());
    } catch (RuntimeException serviceFailure) {
      logger().warn("The security key could not be removed: {}",
          serviceFailure.getClass().getName());
      removed = Result.failure(new KeyChangeError.Unavailable());
    }
    if (removed instanceof Result.Failure<KeyRemoved, KeyChangeError> refused) {
      react(refused.error());
      return;
    }
    KeyRemoved done = removed.getOrThrow();
    closeEditing();
    pending = Pending.NONE;
    refresh();
    show(new Text(KEY_REMOVED, FALLBACK_REMOVED));
    if (done.replacementDeadline().isPresent()) {
      shownGuidance = new Text(KEY_REPLACEMENT, FALLBACK_REPLACEMENT,
          new DateParameter(done.replacementDeadline().get()));
      applyGuidance();
    }
  }

  private void react(KeyChangeError error) {
    switch (error) {
      case KeyChangeError.LastRequiredKey ignored -> {
        closeEditing();
        show(new Text(KEY_REFUSED_LAST, FALLBACK_REFUSED_LAST));
      }
      case KeyChangeError.LastPasswordlessKey ignored -> {
        closeEditing();
        show(new Text(KEY_REFUSED_PASSWORDLESS, FALLBACK_REFUSED_PASSWORDLESS));
      }
      case KeyChangeError.FreshProofRequired required ->
          freshProofRequired(Pending.REMOVE, required.requirement());
      case KeyChangeError.InvalidLabel ignored ->
          show(new Text(KEY_INVALID_LABEL, FALLBACK_INVALID_LABEL));
      case KeyChangeError.KeyNotFound ignored -> {
        closeEditing();
        refresh();
        show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
      }
      case KeyChangeError.Unavailable ignored ->
          show(new Text(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE));
    }
  }

  // ---------------------------------------------------------------------------------------
  // fresh proof

  private void freshProofRequired(Pending action, StepUpRequirement requirement) {
    pending = action;
    pendingRequirement = requirement;
    boolean keyAvailable = current != null
        && current.keys().stream().anyMatch(SecurityKeySummary::usable);
    btnConfirmWithKey.setVisible(keyAvailable);
    show(keyAvailable
        ? new Text(KEY_FRESH_PROOF, FALLBACK_FRESH_PROOF)
        : new Text(KEY_SIGN_IN_AGAIN, FALLBACK_SIGN_IN_AGAIN));
    try {
      onFreshProofRequired(requirement);
    } catch (RuntimeException hookFailure) {
      logger().warn("onFreshProofRequired failed: {}", hookFailure.getClass().getName());
    }
  }

  /**
   * Called when a change needs a fresh proof first - the place for an application's own step-up
   * dialog. The panel has shown its message and, when the account holds a usable key, its
   * confirm-with-key button already; the default does nothing else. After the application
   * recorded a proof, {@link #retryPending()} repeats a pending removal.
   *
   * @param requirement the proof to meet; non-null
   */
  protected void onFreshProofRequired(StepUpRequirement requirement) {
    // default: the message and the confirm-with-key button are enough
  }

  /**
   * Repeats the removal that waited for a fresh proof; a registration is left to the holder's
   * next click, because the browser asks for a user gesture.
   */
  public void retryPending() {
    Pending action = pending;
    pending = Pending.NONE;
    btnConfirmWithKey.setVisible(false);
    if (action == Pending.REMOVE && selected != null) {
      removeSelected();
    } else if (action == Pending.ADD) {
      show(new Text(KEY_CONFIRMED, FALLBACK_CONFIRMED));
    }
  }

  /** Confirms the session with one of the account's keys, as the confirm button does. */
  public void confirmWithKey() {
    Optional<BoundSubject> bound = VaadinAuthenticationAssurance.boundSubject();
    VaadinSession session = VaadinSession.getCurrent();
    Optional<SessionId> sessionId = session == null
        ? Optional.empty()
        : VaadinAuthenticationAssurance.sessionIdOf(session);
    if (bound.isEmpty() || sessionId.isEmpty()) {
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
    StepUpRequirement requirement = pendingRequirement == null
        ? accounts.removalProof()
        : pendingRequirement;
    UserVerification userVerification = requirement.userVerification()
        ? UserVerification.REQUIRED
        : UserVerification.PREFERRED;
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = ceremonies.service().startAuthentication(new AuthenticationRequest.StepUp(
          bound.get().tenant(), bound.get().subject(), bindingOfCeremony, userVerification));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The step-up could not be started: {}", serviceFailure.getClass().getName());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refused) {
      logger().info("The step-up was not started: {}", refused.error().code());
      show(refused.error() instanceof CeremonyError.CredentialUnknown
          ? SecurityKeyMessages.NOT_REGISTERED
          : SecurityKeyMessages.of(refused.error()));
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    btnConfirmWithKey.setEnabled(false);
    bridge.get(options.publicKeyOptionsJson(),
        outcome -> confirmed(bound.get(), sessionId.get(), options, bindingOfCeremony, outcome));
  }

  private void confirmed(BoundSubject bound, SessionId sessionId, CeremonyOptions options,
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
    if (!assertion.tenant().equals(bound.tenant())
        || !assertion.subject().equals(bound.subject())) {
      // CWE-287: a key of another account never confirms this session
      logger().warn("A security key of another account answered the step-up; refused");
      show(SecurityKeyMessages.REJECTED);
      return;
    }
    Result<StepUpCheck, KeyChangeError> recorded;
    try {
      recorded = accounts.confirmFreshProof(sessionId, bound.tenant(), bound.subject(),
          assertion.toProof());
    } catch (RuntimeException serviceFailure) {
      logger().warn("The fresh proof could not be recorded: {}",
          serviceFailure.getClass().getName());
      recorded = Result.failure(new KeyChangeError.Unavailable());
    }
    if (recorded instanceof Result.Failure<StepUpCheck, KeyChangeError> failure) {
      react(failure.error());
      return;
    }
    if (!(recorded.getOrThrow() instanceof StepUpCheck.Satisfied)) {
      show(new Text(KEY_FRESH_PROOF, FALLBACK_FRESH_PROOF));
      return;
    }
    retryPending();
  }

  /**
   * The name the authenticator shows for the account when a key is registered.
   *
   * @param bound the signed-in account; non-null
   * @return the display name; the default is the subject id
   */
  protected String displayNameOf(BoundSubject bound) {
    return bound.subject().value();
  }

  /**
   * The name of an authenticator model, for example from the FIDO metadata the application
   * keeps.
   *
   * @param aaguid the model; non-null
   * @return the name, or empty to show none (the default)
   */
  protected Optional<String> modelNameOf(UUID aaguid) {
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
  // rendering

  private void render() {
    list.removeAll();
    if (current == null) {
      empty.setVisible(false);
      status.setVisible(false);
      btnAdd.setEnabled(false);
      return;
    }
    for (SecurityKeySummary key : current.keys()) {
      list.add(row(key));
    }
    empty.setVisible(current.keys().isEmpty());
    empty.setText(VaadinTranslations.tr(this, KEY_EMPTY, FALLBACK_EMPTY));
    btnAdd.setEnabled(current.mayAddKeys());
    newLabel.setEnabled(current.mayAddKeys());
    Optional<String> standing = current.status().flatMap(this::statusText);
    status.setVisible(standing.isPresent());
    status.setText(standing.orElse(""));
  }

  private HorizontalLayout row(SecurityKeySummary key) {
    String ref = key.keyRef();
    Span label = new Span(key.label());
    label.setId(LABEL_ID_PREFIX + ref);
    label.getStyle().set("font-weight", "bold");
    Span details = new Span(detailsOf(key));
    details.setId(DETAILS_ID_PREFIX + ref);
    Button rename = new Button(VaadinTranslations.tr(this, KEY_RENAME, FALLBACK_RENAME),
        event -> startRename(key));
    rename.setId(BTN_RENAME_ID_PREFIX + ref);
    rename.addThemeVariants(ButtonVariant.LUMO_TERTIARY);
    Button remove = new Button(VaadinTranslations.tr(this, KEY_REMOVE, FALLBACK_REMOVE),
        event -> startRemove(key));
    remove.setId(BTN_REMOVE_ID_PREFIX + ref);
    remove.addThemeVariants(ButtonVariant.LUMO_TERTIARY, ButtonVariant.LUMO_ERROR);
    VerticalLayout text = new VerticalLayout(label, details);
    text.setPadding(false);
    text.setSpacing(false);
    HorizontalLayout row = new HorizontalLayout(text, rename, remove);
    row.setId(ROW_ID_PREFIX + ref);
    row.addClassName(ROW_CLASS);
    row.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    return row;
  }

  private String detailsOf(SecurityKeySummary key) {
    StringBuilder line = new StringBuilder(key.deviceBound()
        ? VaadinTranslations.tr(this, KEY_KIND_DEVICE_BOUND, FALLBACK_KIND_DEVICE_BOUND)
        : VaadinTranslations.tr(this, KEY_KIND_SYNCED, FALLBACK_KIND_SYNCED));
    key.aaguid().flatMap(this::safeModelName).ifPresent(model -> line.append(DETAILS_SEPARATOR)
        .append(model));
    line.append(DETAILS_SEPARATOR).append(VaadinTranslations.tr(this, KEY_CREATED, FALLBACK_CREATED,
        format(key.createdAt())));
    line.append(DETAILS_SEPARATOR).append(key.lastUsedAt()
        .map(at -> VaadinTranslations.tr(this, KEY_LAST_USED, FALLBACK_LAST_USED, format(at)))
        .orElseGet(() -> VaadinTranslations.tr(this, KEY_NEVER_USED, FALLBACK_NEVER_USED)));
    if (key.status() == KeyStatus.SUSPENDED_COUNTER_REGRESSION) {
      line.append(DETAILS_SEPARATOR).append(VaadinTranslations.tr(this, KEY_STATUS_SUSPENDED,
          FALLBACK_STATUS_SUSPENDED));
    } else if (key.status() == KeyStatus.REVOKED) {
      line.append(DETAILS_SEPARATOR).append(VaadinTranslations.tr(this, KEY_STATUS_REVOKED,
          FALLBACK_STATUS_REVOKED));
    } else if (!key.countsForRule() && current != null
        && current.rule().map(EffectiveSecurityKeyRule::isRequired).orElse(false)) {
      line.append(DETAILS_SEPARATOR).append(VaadinTranslations.tr(this, KEY_NOT_COUNTED,
          FALLBACK_NOT_COUNTED));
    }
    return line.toString();
  }

  private Optional<String> safeModelName(UUID aaguid) {
    try {
      Optional<String> name = modelNameOf(aaguid);
      return name == null ? Optional.empty() : name.filter(value -> !value.isBlank());
    } catch (RuntimeException lookupFailure) {
      logger().warn("modelNameOf failed: {}", lookupFailure.getClass().getName());
      return Optional.empty();
    }
  }

  private Optional<String> statusText(AccountKeyStatus standing) {
    return switch (standing) {
      case AccountKeyStatus.NotRequired ignored -> Optional.empty();
      case AccountKeyStatus.Satisfied ignored -> Optional.empty();
      case AccountKeyStatus.EnrolmentPending pendingEnrolment -> Optional.of(VaadinTranslations.tr(
          this, KEY_ENROLMENT_PENDING, FALLBACK_ENROLMENT_PENDING,
          Math.max(1, current.keysStillNeeded()), format(pendingEnrolment.deadline())));
      case AccountKeyStatus.UnderProvisioned shortOfKeys -> Optional.of(VaadinTranslations.tr(
          this, KEY_UNDER_PROVISIONED, FALLBACK_UNDER_PROVISIONED, shortOfKeys.active(),
          shortOfKeys.minimum(), format(shortOfKeys.deadline())));
      case AccountKeyStatus.EnrolmentOverdue overdue -> Optional.of(overdue.nothingEnrolled()
          ? VaadinTranslations.tr(this, KEY_OVERDUE, FALLBACK_OVERDUE)
          : VaadinTranslations.tr(this, KEY_OVERDUE_WITH_KEYS, FALLBACK_OVERDUE_WITH_KEYS,
              overdue.active(), overdue.minimum()));
    };
  }

  private String format(Instant instant) {
    Locale locale = getLocale() == null ? Locale.ENGLISH : getLocale();
    return DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withLocale(locale)
        .withZone(displayZone())
        .format(instant);
  }

  private void closeEditing() {
    renameField.setVisible(false);
    btnSaveLabel.setVisible(false);
    confirmRemove.setVisible(false);
    btnConfirmRemove.setVisible(false);
    btnCancel.setVisible(false);
  }

  private void setEnabledAll(boolean enabled) {
    btnAdd.setEnabled(enabled);
    newLabel.setEnabled(enabled);
    if (!enabled) {
      closeEditing();
      btnConfirmWithKey.setVisible(false);
    }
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

  private void applyGuidance() {
    guidance.setText(shownGuidance == null ? "" : shownGuidance.render(this));
    guidance.setVisible(shownGuidance != null);
  }

  private void clearGuidance() {
    shownGuidance = null;
    applyGuidance();
  }

  private void applyTexts() {
    title.setText(VaadinTranslations.tr(this, KEY_TITLE, FALLBACK_TITLE));
    newLabel.setLabel(VaadinTranslations.tr(this, KEY_NEW_LABEL, FALLBACK_NEW_LABEL));
    btnAdd.setText(VaadinTranslations.tr(this, KEY_ADD, FALLBACK_ADD));
    renameField.setLabel(VaadinTranslations.tr(this, KEY_LABEL, FALLBACK_LABEL));
    btnSaveLabel.setText(VaadinTranslations.tr(this, KEY_SAVE, FALLBACK_SAVE));
    btnConfirmRemove.setText(VaadinTranslations.tr(this, KEY_REMOVE, FALLBACK_REMOVE));
    btnCancel.setText(VaadinTranslations.tr(this, KEY_CANCEL, FALLBACK_CANCEL));
    btnConfirmWithKey.setText(VaadinTranslations.tr(this, KEY_CONFIRM_WITH_KEY,
        FALLBACK_CONFIRM_WITH_KEY));
    if (selectedLabel != null) {
      confirmRemove.setText(VaadinTranslations.tr(this, KEY_REMOVE_QUESTION,
          FALLBACK_REMOVE_QUESTION, selectedLabel));
    }
    if (shownMessage != null) {
      message.setText(shownMessage.render(this));
    }
    applyGuidance();
    render();
  }

  @Override
  protected void onAttach(AttachEvent attachEvent) {
    super.onAttach(attachEvent);
    refresh();
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }

  /** A date parameter, formatted in the current locale when the text is rendered. */
  private record DateParameter(Instant at) implements Serializable {
  }

  /** A translatable text with its parameters, kept so that a locale change can render it again. */
  private record Text(String key, String fallback, Object... params)
      implements Serializable {

    String render(SecurityKeyManagementPanel panel) {
      Object[] rendered = new Object[params.length];
      for (int i = 0; i < params.length; i++) {
        rendered[i] = params[i] instanceof DateParameter date ? panel.format(date.at()) : params[i];
      }
      return VaadinTranslations.tr(panel, key, fallback, rendered);
    }
  }
}
