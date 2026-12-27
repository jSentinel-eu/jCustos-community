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
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.SecondFactorLogin;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;

import java.io.Serial;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * The passwordless sign-in with a passkey or security key for a {@code LoginView}
 * (00.86.00, S4b; Architecture 5.3, 7.1): a button "Sign in with a passkey" the login view
 * adds with {@code setCustomElements(...)}.
 *
 * <pre>{@code
 * public MyLoginView() {
 *   setCustomElements(new SecurityKeyLoginSupport(CEREMONIES,
 *       (tenant, subject) -> users.find(subject.value()), this::navigateToApp));
 * }
 * }</pre>
 *
 * <ol>
 *   <li>The button starts an {@link AuthenticationRequest.Passwordless} ceremony: no user name,
 *       no key list, user verification required. The challenge is bound to the HTTP session
 *       id and the UI.</li>
 *   <li>The {@link WebAuthnBridge} runs {@code navigator.credentials.get()}; the authenticator
 *       chooses a discoverable key and verifies the user (PIN, biometrics).</li>
 *   <li>{@code finishAuthentication} of the ceremony service finds the account by the key,
 *       checks the user handle, refuses an account whose rule does not allow a passwordless
 *       sign-in, runs the security-key path (lockout, account gate), verifies signature, UV and
 *       counter.</li>
 *   <li>Verified: the application's {@link SubjectLookup} turns the account into its subject
 *       object, which is bound in the subject store. The bound subject must be the account the
 *       key proved (tenant and subject id), otherwise the sign-in is undone (CWE-287). Then
 *       {@link LoginSessionRotation#afterLogin(LoginSessionRotation.RotationHook)} runs the
 *       post-login sequence - session id rotation, {@code SessionPolicy}, rotation audit,
 *       security-version snapshot - exactly as for a password login. A session id that does
 *       not rotate ends the session (CWE-384). The proof of the key is recorded with
 *       {@link VaadinAuthenticationAssurance}, and the {@code navigateToApp} action runs.</li>
 * </ol>
 *
 * <p>Every refusal shows one generic message (Architecture 6.7), never whether a key or an
 * account exists. A verified sign-in that cannot be completed is audited as
 * {@code LoginFailed} and the assurance of the session forgotten
 * ({@link VaadinAuthenticationAssurance#forgetCurrent()}). When the application knows no
 * subject, nothing was bound and the identity is cleared only. Once a subject has been handed
 * to the subject store - the binding failed, or the bound subject is another account -, the
 * whole session is ended ({@link VaadinSessionRevocation#endCurrentSession(String)} with
 * {@link LoginView#REASON_LOGIN_NOT_CONFIRMED}), as {@code LoginView} undoes a login: this
 * component cannot know what else the binding put into the session. A pending second factor
 * of the session is dropped when a passwordless sign-in begins.</p>
 *
 * <p>Conditional mediation (passkeys offered in the user-name field's autofill) is not part of
 * this release.</p>
 *
 * <p><strong>Translations.</strong> {@link #KEY_PASSKEY} and the keys of
 * {@link SecurityKeyMessages}, through {@link VaadinTranslations}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class SecurityKeyLoginSupport extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Test ID of the button. */
  public static final String BTN_PASSKEY_ID = "security-key-login-btn-passkey";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "security-key-login-message";

  /** Translation key of the button; fallback "Sign in with a passkey". */
  public static final String KEY_PASSKEY = "jcustos.webauthn.login.passkey";
  private static final String FALLBACK_PASSKEY = "Sign in with a passkey";

  /** Scope of the binding of a passwordless ceremony. */
  static final String BINDING_SCOPE = "passwordless";

  /** Refusal code: the application knows no subject for the account the key proved. */
  public static final String SUBJECT_UNKNOWN = "webauthn/subject-unknown";
  /** Refusal code: the subject could not be bound, or the bound one is another account. */
  public static final String BINDING_FAILED = "webauthn/binding-failed";
  /** Refusal code: the session id did not rotate; the session has been ended. */
  public static final String ROTATION_FAILED = "webauthn/rotation-failed";
  /**
   * Refusal code: the security-version snapshot could not be captured while drift detection is
   * configured; the session has been ended (SL212, CWE-636).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SNAPSHOT_CAPTURE_FAILED = "webauthn/snapshot-capture-failed";

  /**
   * Finds the application's subject object of an account the key proved - what
   * {@code checkCredentials()} binds after a password.
   *
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  @FunctionalInterface
  public interface SubjectLookup {
    /**
     * The subject of an account.
     *
     * @param tenant  the tenant; non-null
     * @param subject the account; non-null
     * @return the subject object, of the type the registered {@code AuthenticationService}
     *         binds; empty when the application knows no such account
     */
    Optional<?> subjectOf(TenantId tenant, SubjectId subject);
  }

  private final transient SecurityKeyCeremonies ceremonies;
  private final transient SubjectLookup subjects;
  private final transient Runnable navigateToApp;
  private transient LoginSessionRotation.RotationHook rotationHook;
  private final WebAuthnBridge bridge = new WebAuthnBridge();
  private final Button btnPasskey = new Button();
  private final Span message = new Span();
  private SecurityKeyMessages shown;
  private String lastRefusal;

  /**
   * The passwordless sign-in.
   *
   * @param ceremonies    the ceremony service, tenant and origin; non-null
   * @param subjects      finds the subject object of the account the key proved; non-null
   * @param navigateToApp runs after a completed sign-in - typically the login view's
   *                      {@code navigateToApp}; non-null
   */
  public SecurityKeyLoginSupport(SecurityKeyCeremonies ceremonies, SubjectLookup subjects,
                                 Runnable navigateToApp) {
    this.ceremonies = Objects.requireNonNull(ceremonies, "ceremonies must not be null");
    this.subjects = Objects.requireNonNull(subjects, "subjects must not be null");
    this.navigateToApp = Objects.requireNonNull(navigateToApp, "navigateToApp must not be null");
    btnPasskey.setId(BTN_PASSKEY_ID);
    btnPasskey.addThemeVariants(ButtonVariant.LUMO_CONTRAST);
    btnPasskey.setWidthFull();
    btnPasskey.setDisableOnClick(true);
    btnPasskey.addClickListener(event -> start());
    message.setId(MESSAGE_ID);
    message.setVisible(false);
    VerticalLayout layout = getContent();
    layout.addClassName("security-key-login-support");
    layout.setPadding(false);
    layout.add(btnPasskey, message, bridge);
    applyTexts();
  }

  /**
   * Receives the old and the new session id after the rotation of a completed sign-in, as
   * {@code LoginView.onSessionRotated} does for a password login - for example to re-key a
   * session record.
   *
   * @param hook the hook; {@code null} for none
   * @return this component
   */
  public SecurityKeyLoginSupport onSessionRotated(LoginSessionRotation.RotationHook hook) {
    this.rotationHook = hook;
    return this;
  }

  /**
   * The code of the last refusal, for an application that wants to react beyond the message.
   *
   * @return the code - a {@code webauthn/...} code of the ceremony service or of this class -
   *         or empty when the last attempt was not refused
   */
  public Optional<String> lastRefusal() {
    return Optional.ofNullable(lastRefusal);
  }

  /** Starts the passwordless sign-in, as the button does. */
  public void start() {
    message.setVisible(false);
    lastRefusal = null;
    Result<CeremonyBinding, String> bound = ceremonies.binding(BINDING_SCOPE);
    if (bound instanceof Result.Failure<CeremonyBinding, String> failure) {
      refused(failure.error(), SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    CeremonyBinding binding = bound.getOrThrow();
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = ceremonies.service().startAuthentication(
          new AuthenticationRequest.Passwordless(ceremonies.tenant(), binding));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The passwordless sign-in could not be started: {}",
          serviceFailure.getClass().getName());
      refused(CeremonyError.ASSERTION_REJECTED, SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refusal) {
      refused(refusal.error().code(), SecurityKeyMessages.of(refusal.error()));
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    bridge.get(options.publicKeyOptionsJson(), outcome -> answered(options, binding, outcome));
  }

  private void answered(CeremonyOptions options, CeremonyBinding binding,
                        WebAuthnClientOutcome outcome) {
    if (!(outcome instanceof WebAuthnClientOutcome.Credential credential)) {
      logger().info("The browser answered the passwordless sign-in without a key: {}", outcome);
      refused("webauthn/client-" + outcome.getClass().getSimpleName().toLowerCase(Locale.ROOT),
          SecurityKeyMessages.of(outcome));
      return;
    }
    Result<VerifiedAssertion, CeremonyError> verified;
    try {
      verified = ceremonies.service().finishAuthentication(options.id(), credential.json(),
          binding);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The passkey could not be checked: {}", serviceFailure.getClass().getName());
      refused(CeremonyError.ASSERTION_REJECTED, SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (verified instanceof Result.Failure<VerifiedAssertion, CeremonyError> refusal) {
      refused(refusal.error().code(), SecurityKeyMessages.of(refusal.error()));
      return;
    }
    signIn(verified.getOrThrow());
  }

  /** Binds the account the key proved and runs the post-login sequence. */
  private void signIn(VerifiedAssertion assertion) {
    // a pending password login of this session is replaced by this sign-in
    SecondFactorLogin.abandon();
    Optional<?> subject;
    try {
      subject = Objects.requireNonNullElse(
          subjects.subjectOf(assertion.tenant(), assertion.subject()), Optional.empty());
    } catch (RuntimeException lookupFailure) {
      logger().warn("The subject of a passkey sign-in could not be looked up: {}",
          lookupFailure.getClass().getName());
      subject = Optional.empty();
    }
    if (subject.isEmpty()) {
      undo(assertion, SUBJECT_UNKNOWN, false);
      return;
    }
    if (!bind(subject.get()) || !boundTo(assertion)) {
      undo(assertion, BINDING_FAILED, true);
      return;
    }
    // SC020 (CWE-367): the snapshot is the version read when the key proved the account
    LoginSessionRotation.Outcome rotation = LoginSessionRotation.afterLogin(rotationHook,
        LoginSessionRotation.securityVersionOfBoundSubject().orElse(null));
    if (rotation.snapshotCaptureFailed()) {
      // SL212 (CWE-636): afterLogin has ended the session - a session whose security version
      // cannot be compared would keep revoked rights
      refused(SNAPSHOT_CAPTURE_FAILED, SecurityKeyMessages.REJECTED);
      return;
    }
    if (rotation.previousSessionId() != null && !rotation.rotated()) {
      // XR09-2 (CWE-384): as for a password login - fail closed
      logger().warn("Passkey sign-in refused: the session id could not be rotated");
      VaadinAuthenticationAssurance.forgetCurrent();
      VaadinSessionRevocation.endCurrentSession(LoginSessionRotation.REASON_ROTATION_FAILED);
      refused(ROTATION_FAILED, SecurityKeyMessages.REJECTED);
      return;
    }
    String failure = VaadinAuthenticationAssurance.recordProof(assertion.toProof())
        .fold(ignored -> null, code -> code);
    if (failure != null && !VaadinAuthenticationAssurance.NO_STORE.equals(failure)) {
      // the session holds no proof of the key: step-up and role withholding read that as
      // "not proved" (fail closed), so the sign-in stands
      logger().warn("The proof of a passkey sign-in could not be recorded: {}", failure);
    }
    logger().info("Passkey sign-in was accepted");
    navigateToApp.run();
  }

  private boolean bind(Object subject) {
    try {
      Optional<Class<?>> type = CurrentSubject.subjectType();
      Optional<SubjectStore> store = SubjectStores.findSubjectStore();
      if (type.isEmpty() || store.isEmpty() || !type.get().isInstance(subject)) {
        return false;
      }
      @SuppressWarnings("unchecked")
      Class<Object> subjectType = (Class<Object>) type.get();
      store.get().setCurrentSubject(subject, subjectType);
      return CurrentSubject.current().isPresent();
    } catch (RuntimeException bindingFailure) {
      logger().warn("The subject of a passkey sign-in could not be bound: {}",
          bindingFailure.getClass().getName());
      return false;
    }
  }

  /** CWE-287: the subject now bound must be the account the key proved. */
  private static boolean boundTo(VerifiedAssertion assertion) {
    return VaadinAuthenticationAssurance.boundSubject()
        .filter(bound -> bound.tenant().equals(assertion.tenant())
            && bound.subject().equals(assertion.subject()))
        .isPresent();
  }

  /**
   * Takes back a verified sign-in that could not be completed: audited as {@code LoginFailed},
   * assurance of the session forgotten (Architecture 6.10, S5a hand-over). After a binding the
   * session is ended, as {@code LoginView.undoLogin} does; before one, or without a session to
   * end, the identity is cleared.
   *
   * @param bound whether a subject was handed to the subject store
   */
  private void undo(VerifiedAssertion assertion, String code, boolean bound) {
    try {
      JCustosServiceResolver.securityAuditService().publish(new LoginFailed(Instant.now(),
          assertion.subject().value(), VaadinClientAddress.current().orElse(null),
          "Passkey sign-in refused: " + code));
    } catch (RuntimeException auditFailure) {
      logger().warn("The refused passkey sign-in could not be audited: {}",
          auditFailure.getClass().getName());
    }
    try {
      VaadinAuthenticationAssurance.forgetCurrent();
      if (bound && VaadinSessionRevocation.endCurrentSession(
          LoginView.REASON_LOGIN_NOT_CONFIRMED)) {
        refused(code, SecurityKeyMessages.REJECTED);
        return;
      }
      CurrentSubject.clear();
      JCustosServiceResolver.findTokenCredentialStore().ifPresent(TokenCredentialStore::clear);
    } catch (RuntimeException clearFailure) {
      logger().warn("A refused passkey sign-in could not be undone completely: {}",
          clearFailure.getClass().getName());
    }
    refused(code, SecurityKeyMessages.REJECTED);
  }

  private void refused(String code, SecurityKeyMessages messages) {
    logger().info("Passkey sign-in refused: {}", code);
    lastRefusal = code;
    shown = messages;
    message.setText(VaadinTranslations.tr(this, messages.key(), messages.fallback()));
    message.setVisible(true);
    btnPasskey.setEnabled(true);
  }

  private void applyTexts() {
    btnPasskey.setText(VaadinTranslations.tr(this, KEY_PASSKEY, FALLBACK_PASSKEY));
    if (shown != null) {
      message.setText(VaadinTranslations.tr(this, shown.key(), shown.fallback()));
    }
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
