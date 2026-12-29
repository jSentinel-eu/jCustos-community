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
import com.vaadin.flow.component.AttachEvent;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.DetachEvent;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H3;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import com.vaadin.flow.server.VaadinSession;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.recovery.IssuedRecoveryCodes;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeError;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.session.SessionId;

import java.io.Serial;
import java.util.Objects;
import java.util.Optional;

/**
 * The recovery codes on the account page (S8 of 00.86.00; Architecture 3.2, 4.4, 7.1): how many
 * unused codes the signed-in account holds, and a button that creates a new generation. The new
 * codes are shown <strong>once</strong>: the panel renders them, destroys the
 * {@link SecretValue} copies the service handed out right after rendering, and removes the codes
 * from the page with "Done", on detach and on the next generation. After that only the number of
 * remaining codes is known. Creating new codes retires every older code.
 *
 * <p><strong>Limitation (CWE-226).</strong> Until "Done", detach or the next generation, each
 * code is held as a {@code String} in the text of its {@link Span} - in the server-side state
 * tree of the {@code VaadinSession}, where it cannot be wiped, only dropped for the garbage
 * collector. With session persistence or replication the codes are serialised with the session
 * as well. Applications that persist or replicate sessions should let the holder confirm with
 * "Done" promptly, or show the codes in a component of their own that does not keep them in the
 * session.</p>
 *
 * <p>The panel works for the subject bound to the current session
 * ({@link VaadinAuthenticationAssurance#boundSubject()}) and asks the
 * {@link RecoveryCodeService} with the session's id, so that the service can check the fresh
 * proof it requires. Shared by the security-key page and the TOTP page: the codes replace either
 * second factor.</p>
 *
 * <ul>
 *   <li>{@link RecoveryCodeError.FreshProofRequired} - the panel says so and calls
 *       {@link #onFreshProofRequired(RecoveryCodeError.FreshProofRequired)}, where an
 *       application opens its step-up dialog.</li>
 *   <li>{@link RecoveryCodeError.NotAllowedForAccount} - an account with a hardware requirement
 *       (decision WebAuthn-5): the button is hidden, the panel explains that the account recovers
 *       through an administrator.</li>
 *   <li>{@link RecoveryCodeError.Unavailable} - a generic message; nothing changed.</li>
 * </ul>
 *
 * <p><strong>Translations.</strong> Every text comes from the application's
 * {@code I18NProvider} through {@link VaadinTranslations}, with an English fallback, under the
 * keys {@code jcustos.webauthn.recovery.*} named by the {@code KEY_…} constants.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class RecoveryCodesPanel extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Test ID of the title. */
  public static final String TITLE_ID = "recovery-codes-title";
  /** Test ID of the remaining count. */
  public static final String REMAINING_ID = "recovery-codes-remaining";
  /** Test ID of the generate button. */
  public static final String BTN_GENERATE_ID = "recovery-codes-btn-generate";
  /** Test ID of the container of the codes shown once. */
  public static final String CODES_ID = "recovery-codes-list";
  /** Test ID of the note that the codes are shown once. */
  public static final String SHOWN_ONCE_ID = "recovery-codes-shown-once";
  /** Test ID of the button that removes the codes from the page. */
  public static final String BTN_DONE_ID = "recovery-codes-btn-done";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "recovery-codes-message";
  /** CSS class of one code. */
  public static final String CODE_CLASS = "recovery-code";

  /** Translation key of the title; fallback "Recovery codes". */
  public static final String KEY_TITLE = "jcustos.webauthn.recovery.title";
  /** Translation key of the remaining count, parameter {0}; fallback "Unused recovery codes: {0}". */
  public static final String KEY_REMAINING = "jcustos.webauthn.recovery.remaining";
  /** Translation key of the generate button; fallback "Create new recovery codes". */
  public static final String KEY_GENERATE = "jcustos.webauthn.recovery.generate";
  /**
   * Translation key of the note shown with new codes; fallback "Write these codes down now.
   * They are shown only once. Creating new codes makes all older codes invalid.".
   */
  public static final String KEY_SHOWN_ONCE = "jcustos.webauthn.recovery.shown-once";
  /** Translation key of the done button; fallback "Done". */
  public static final String KEY_DONE = "jcustos.webauthn.recovery.done";
  /**
   * Translation key for an account whose rule allows no codes; fallback "Recovery codes are not
   * available for this account. An administrator restores access if your keys are lost.".
   */
  public static final String KEY_NOT_ALLOWED = "jcustos.webauthn.recovery.not-allowed";
  /**
   * Translation key when a fresh proof is missing; fallback "Confirm your sign-in with a second
   * factor first, then create the codes.".
   */
  public static final String KEY_FRESH_PROOF_REQUIRED =
      "jcustos.webauthn.recovery.fresh-proof-required";
  /**
   * Translation key of a failure; fallback "Recovery codes cannot be managed at the moment.
   * Please try again later.".
   */
  public static final String KEY_UNAVAILABLE = "jcustos.webauthn.recovery.unavailable";
  /**
   * Translation key when the throttle refused a new generation because the account created new
   * codes too often (SC109); fallback "Too many attempts. Please try again later.". The same key
   * as {@link RecoveryCodeSecondFactor#KEY_THROTTLED}.
   *
   * @since 00.87.00
   */
  public static final String KEY_THROTTLED = "jcustos.webauthn.recovery.throttled";
  /** Translation key without a signed-in account; fallback "Sign in to manage your recovery codes.". */
  public static final String KEY_NOT_SIGNED_IN = "jcustos.webauthn.recovery.not-signed-in";

  private static final String FALLBACK_TITLE = "Recovery codes";
  private static final String FALLBACK_REMAINING = "Unused recovery codes: {0}";
  private static final String FALLBACK_GENERATE = "Create new recovery codes";
  private static final String FALLBACK_SHOWN_ONCE = "Write these codes down now. They are shown "
      + "only once. Creating new codes makes all older codes invalid.";
  private static final String FALLBACK_DONE = "Done";
  private static final String FALLBACK_NOT_ALLOWED = "Recovery codes are not available for this "
      + "account. An administrator restores access if your keys are lost.";
  private static final String FALLBACK_FRESH_PROOF_REQUIRED = "Confirm your sign-in with a "
      + "second factor first, then create the codes.";
  private static final String FALLBACK_UNAVAILABLE = "Recovery codes cannot be managed at the "
      + "moment. Please try again later.";
  private static final String FALLBACK_THROTTLED = "Too many attempts. Please try again later.";
  private static final String FALLBACK_NOT_SIGNED_IN = "Sign in to manage your recovery codes.";

  private final transient RecoveryCodeService service;
  private final H3 title = new H3();
  private final Span remaining = new Span();
  private final Button btnGenerate = new Button();
  private final Paragraph shownOnce = new Paragraph();
  private final Div codes = new Div();
  private final Button btnDone = new Button();
  private final Span message = new Span();

  /** The message currently shown: its key and fallback; {@code null} when none. */
  private String messageKey;
  private String messageFallback;
  private int remainingCount = -1;

  /**
   * A panel over the service; it reads the remaining count when it is attached.
   *
   * @param service the recovery-code service; non-null
   */
  public RecoveryCodesPanel(RecoveryCodeService service) {
    this.service = Objects.requireNonNull(service, "service must not be null");
    title.setId(TITLE_ID);
    remaining.setId(REMAINING_ID);
    btnGenerate.setId(BTN_GENERATE_ID);
    btnGenerate.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnGenerate.addClickListener(event -> generate());
    shownOnce.setId(SHOWN_ONCE_ID);
    codes.setId(CODES_ID);
    codes.addClassName("recovery-codes");
    codes.getStyle().set("font-family", "monospace");
    btnDone.setId(BTN_DONE_ID);
    btnDone.addClickListener(event -> hideCodes());
    message.setId(MESSAGE_ID);
    hideCodes();
    message.setVisible(false);

    VerticalLayout layout = getContent();
    layout.addClassName("recovery-codes-panel");
    layout.setPadding(false);
    layout.add(title, remaining, btnGenerate, shownOnce, codes, btnDone, message);
    applyTexts();
  }

  /** Reads the remaining count again. */
  public void refresh() {
    Optional<VaadinAuthenticationAssurance.BoundSubject> bound =
        VaadinAuthenticationAssurance.boundSubject();
    if (bound.isEmpty()) {
      remainingCount = -1;
      btnGenerate.setEnabled(false);
      show(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN);
      applyTexts();
      return;
    }
    btnGenerate.setEnabled(true);
    try {
      remainingCount = service.remaining(bound.get().tenant(), bound.get().subject());
    } catch (RuntimeException storeFailure) {
      logger().warn("The remaining recovery codes could not be read: {}",
          storeFailure.getClass().getName());
      remainingCount = -1;
      show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
    }
    applyTexts();
  }

  /**
   * The number shown, as last read.
   *
   * @return the remaining codes, or empty when they could not be read
   */
  public Optional<Integer> remainingCount() {
    return remainingCount < 0 ? Optional.empty() : Optional.of(remainingCount);
  }

  /** Creates a new generation, as the button does. */
  public void generate() {
    hideCodes();
    clearMessage();
    Optional<VaadinAuthenticationAssurance.BoundSubject> bound =
        VaadinAuthenticationAssurance.boundSubject();
    VaadinSession session = VaadinSession.getCurrent();
    Optional<SessionId> sessionId = session == null
        ? Optional.empty()
        : VaadinAuthenticationAssurance.sessionIdOf(session);
    if (bound.isEmpty() || sessionId.isEmpty()) {
      show(KEY_NOT_SIGNED_IN, FALLBACK_NOT_SIGNED_IN);
      return;
    }
    Result<IssuedRecoveryCodes, RecoveryCodeError> issued;
    try {
      issued = service.regenerate(bound.get().tenant(), bound.get().subject(), sessionId.get());
    } catch (RuntimeException serviceFailure) {
      logger().warn("New recovery codes could not be created: {}",
          serviceFailure.getClass().getName());
      show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
      return;
    }
    if (issued instanceof Result.Failure<IssuedRecoveryCodes, RecoveryCodeError> refused) {
      react(refused.error());
      return;
    }
    IssuedRecoveryCodes generation = issued.getOrThrow();
    try {
      for (SecretValue code : generation.codes()) {
        Span line = new Span(new String(code.asChars()));
        line.addClassName(CODE_CLASS);
        line.getStyle().set("display", "block");
        codes.add(line);
      }
    } finally {
      // shown once: the SecretValue copies end here (CWE-226); the Span texts stay in the
      // session's state tree until hideCodes() - see the limitation in the type description
      generation.destroy();
    }
    codes.setVisible(true);
    shownOnce.setVisible(true);
    btnDone.setVisible(true);
    refresh();
  }

  /**
   * Called when a new generation needs a fresh proof first - the place for an application's
   * step-up dialog. The panel has shown its message already; the default does nothing else.
   *
   * @param required the refusal with the requirement to meet; non-null
   */
  protected void onFreshProofRequired(RecoveryCodeError.FreshProofRequired required) {
    // default: the message is enough
  }

  private void react(RecoveryCodeError error) {
    switch (error) {
      case RecoveryCodeError.NotAllowedForAccount notAllowed -> {
        btnGenerate.setVisible(false);
        show(KEY_NOT_ALLOWED, FALLBACK_NOT_ALLOWED);
      }
      case RecoveryCodeError.FreshProofRequired required -> {
        show(KEY_FRESH_PROOF_REQUIRED, FALLBACK_FRESH_PROOF_REQUIRED);
        try {
          onFreshProofRequired(required);
        } catch (RuntimeException hookFailure) {
          logger().warn("onFreshProofRequired failed: {}", hookFailure.getClass().getName());
        }
      }
      case RecoveryCodeError.Throttled throttled -> show(KEY_THROTTLED, FALLBACK_THROTTLED);
      default -> show(KEY_UNAVAILABLE, FALLBACK_UNAVAILABLE);
    }
  }

  /** Removes the codes shown once from the page. */
  private void hideCodes() {
    codes.removeAll();
    codes.setVisible(false);
    shownOnce.setVisible(false);
    btnDone.setVisible(false);
  }

  private void show(String key, String fallback) {
    messageKey = key;
    messageFallback = fallback;
    message.setText(VaadinTranslations.tr(this, key, fallback));
    message.setVisible(true);
  }

  private void clearMessage() {
    messageKey = null;
    messageFallback = null;
    message.setText("");
    message.setVisible(false);
  }

  private void applyTexts() {
    title.setText(VaadinTranslations.tr(this, KEY_TITLE, FALLBACK_TITLE));
    remaining.setVisible(remainingCount >= 0);
    remaining.setText(remainingCount < 0 ? ""
        : VaadinTranslations.tr(this, KEY_REMAINING, FALLBACK_REMAINING, remainingCount));
    btnGenerate.setText(VaadinTranslations.tr(this, KEY_GENERATE, FALLBACK_GENERATE));
    shownOnce.setText(VaadinTranslations.tr(this, KEY_SHOWN_ONCE, FALLBACK_SHOWN_ONCE));
    btnDone.setText(VaadinTranslations.tr(this, KEY_DONE, FALLBACK_DONE));
    if (messageKey != null) {
      message.setText(VaadinTranslations.tr(this, messageKey, messageFallback));
    }
  }

  @Override
  protected void onAttach(AttachEvent attachEvent) {
    super.onAttach(attachEvent);
    refresh();
  }

  @Override
  protected void onDetach(DetachEvent detachEvent) {
    hideCodes();
    super.onDetach(detachEvent);
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
