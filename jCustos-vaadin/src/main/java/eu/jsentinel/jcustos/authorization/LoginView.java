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
package eu.jsentinel.jcustos.authorization;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.SafeAuditPublisher;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.CurrentSubject;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.CredentialCheckGate;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.checkbox.Checkbox;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.Autocomplete;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;

import java.io.Serial;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Optional;
import java.util.function.Consumer;


/**
 * Abstract base class for login views.
 * <p>
 * Provides a pre-built login form with username, password, an optional remember-me
 * checkbox, and sign-in / clear buttons. Subclasses implement the three
 * abstract methods to wire credential checking, navigation after login,
 * and error handling.
 * <p>
 * The form can be extended with custom UI elements via
 * {@link #setCustomElements(Component)}.
 * <p>
 * <strong>Translations.</strong> Since 00.84.20 every text of the form is looked up in the
 * application's Vaadin {@code I18NProvider} - for example
 * {@code vaadin-i18n/translations_de.properties} - under the keys {@link #KEY_TITLE},
 * {@link #KEY_USERNAME_LABEL}, {@link #KEY_USERNAME_PLACEHOLDER}, {@link #KEY_PASSWORD_LABEL},
 * {@link #KEY_PASSWORD_PLACEHOLDER}, {@link #KEY_REMEMBER_ME}, {@link #KEY_SIGN_IN} and
 * {@link #KEY_CLEAR}. None takes parameters. A key without a translation shows the English
 * text of 00.84.10, so an application without translations sees no change. The texts follow
 * the locale of the UI: they are set when the view is built, again when it is attached and
 * whenever {@code UI.setLocale} changes the locale. Up to 00.84.10 the texts were fixed English
 * and could be changed only by a subclass. See {@link VaadinTranslations}.
 * <p>
 * <strong>Login throttling (JS-SEC-124, CWE-307).</strong> Since 00.84.00 the view
 * consults the registered {@link LoginAttemptPolicy} itself, with the complete protocol
 * of JS-SEC-123: {@link LoginAttemptPolicy#beforeAttempt beforeAttempt} before
 * {@link #checkCredentials()}, and exactly one report afterwards -
 * {@link LoginAttemptPolicy#confirmSuccess confirmSuccess},
 * {@link LoginAttemptPolicy#recordFailure recordFailure} or, when the check produced no
 * verdict, {@link LoginAttemptPolicy#abandonAttempt abandonAttempt}. The attempt is keyed
 * on {@link #username()} and on the client address of the registered
 * {@code ClientAddressResolver} ({@link VaadinClientAddress#current()}), never on
 * {@code getRemoteAddr()}. An application with this view and a plain
 * {@code AuthenticationService} is therefore throttled by the resolver's default policy
 * without writing a line for it. Until 00.84.00 the view called
 * {@code checkCredentials()} directly, and throttling existed only where the
 * {@code AuthenticationService} implemented it.
 * <p>
 * <strong>Concurrent credential checks (JS-SEC-063, CWE-770).</strong> Between
 * {@code beforeAttempt} and {@link #checkCredentials()} the view enters the policy's
 * {@link LoginAttemptPolicy#credentialCheckGate() credential-check gate} and leaves it as soon
 * as the check has returned. When the gate defers the attempt - every permit busy for the whole
 * wait - the credentials are not checked, the attempt is given back with
 * {@link LoginAttemptPolicy#abandonAttempt abandonAttempt} and
 * {@link #reactOnCredentialCheckDeferred(Duration)} is called. The gate is unbounded unless
 * the policy's {@code LoginAttemptLimits} set {@code maxConcurrentCredentialChecks}, and it
 * belongs to the throttle protocol: a view that opts out through
 * {@link #throttleLoginAttempts()} does not enter it either.
 * <p>
 * <strong>Do not consult the policy a second time.</strong> An
 * {@code AuthenticationService} (or a {@code checkCredentials()} override) that calls
 * the policy itself would reserve and count every attempt twice. Remove those calls, or
 * - when the service is shared with a login path that has no such view - keep them and
 * switch the view's part off by overriding {@link #throttleLoginAttempts()}.
 * <p>
 * After a successful {@link #checkCredentials()} the view runs
 * {@link LoginSessionRotation#afterLogin(LoginSessionRotation.RotationHook)}: the HTTP
 * session id is <em>always</em> rotated (session-fixation mitigation, secure by default —
 * JS-SEC-003 / CWE-384), the configured {@link SessionPolicy} observes the login with the id
 * that lives on (JS-SEC-060), every other UI of the session is closed and removed and the
 * push connections are disconnected (SB65 - a WebSocket opened under a planted pre-login id
 * stays bound to the session object), the rotation is audited,
 * {@link #onSessionRotated(String, String)} is called and the security-version snapshot is
 * recorded. Other tabs of the same session therefore reload after a login. Failures of the
 * policy, the hook, the audit or a missing SPI are logged and do not block the login. A
 * session id that cannot be rotated does (exit review XR09-2, CWE-384): when the session has
 * an HTTP session id and that id did not change, or a UI that existed before the login could
 * not be removed, the login is undone - subject, snapshot and token credential
 * cleared, {@code SessionInvalidated} audited with the reason
 * {@link LoginSessionRotation#REASON_ROTATION_FAILED}, the session closed and the HTTP session
 * invalidated - and {@link #reactOnFailedLogin()} is called. Until then the view warned and
 * continued on the pre-login id. A security-version snapshot that cannot be captured while a
 * {@code JCustosVersionStore} and a {@code SubjectIdResolver} are registered undoes the login
 * the same way, with the reason {@link LoginSessionRotation#REASON_SNAPSHOT_CAPTURE_FAILED}
 * (SL212, since 00.87.00). A login sent over a WebSocket-only push channel
 * ({@code Transport.WEBSOCKET}) cannot rotate the id and is therefore refused; use
 * {@code Transport.WEBSOCKET_XHR}, the Vaadin default.
 * <p>
 * <strong>Second factor (00.86.00, S4a).</strong> Between the confirmed credential check and the
 * rotation the view asks {@link #afterCredentialsVerified()} how the login goes on. The default
 * answers {@link LoginContinuation.Complete}, and the login completes exactly as before. A view
 * that answers {@link LoginContinuation.SecondFactorRequired} - typically from
 * {@link LoginContinuation#forAccount(eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator,
 * eu.jsentinel.jcustos.credential.webauthn.requirement.SecondFactorInventorySource,
 * eu.jsentinel.jcustos.authorization.api.tenant.TenantId, eu.jsentinel.jcustos.logout.SubjectId,
 * java.util.Set, Class)} - keeps the subject out of the session: {@link SecondFactorLogin} takes
 * the subject the check bound (and a token credential) into a {@link PendingSecondFactor}, and
 * the view navigates to the second-factor view ({@link #navigateToSecondFactor}). No session id
 * is rotated, no {@code SessionPolicy} is told and {@link #navigateToApp()} is not called; all
 * of that happens once the second factor completes the login. An answer
 * {@link LoginContinuation.Refused}, a hook that throws or answers {@code null}, a pending
 * login that cannot be set up, and a second-factor view that cannot be shown undo the login
 * like a lockout found after the check: {@code LoginFailed} is audited, the session is ended and
 * {@link #reactOnFailedLogin()} is called. An {@link Error} on that path undoes the login the
 * same way before it propagates. After a completed login the view records
 * the {@code PASSWORD} proof with {@link VaadinAuthenticationAssurance} - without a configured
 * assurance store that does nothing.
 * <p>
 * <strong>A failing credential check (exit review XR09-6, CWE-755).</strong> Only
 * {@link CredentialVerificationUnavailableException} means "no verdict": the attempt is given
 * back and the user is asked to try again. Any other exception of {@link #checkCredentials()}
 * counts as a failed attempt and is answered exactly like wrong credentials, so a check that
 * can be made to throw cannot be used for unlimited guesses.
 * <p>
 * <strong>An over-long user name (SL015, 00.87.00, CWE-770).</strong> The field's maximum
 * length of {@link SubjectKeyCanonicalizer#MAX_RAW_LENGTH} characters is enforced by the browser
 * only. A longer value - sent by a manipulated request - is refused on the server like wrong
 * credentials: the failure is recorded with the policy, {@link #reactOnFailedLogin()} is called,
 * and {@link #checkCredentials()} does not run. The audit events of the view and of the shipped
 * policies record such a name bounded, see {@link SubjectKeyCanonicalizer#boundedForAudit(String)}.
 * <p>
 * <strong>Remember me (ER44, 00.87.00, CWE-684).</strong> The remember-me checkbox is hidden
 * unless {@link #offerRememberMe()} answers {@code true}; up to 00.86.00 it was always shown,
 * although nothing read it, so the form promised a function the application did not have. A
 * view that offers it implements {@link #onRememberMe(SubjectId)}, which the view calls once
 * the login has fully completed - after the session id has rotated and the password proof was
 * recorded, right before {@link #navigateToApp()} - and only when the user ticked the box
 * ({@link #rememberMe()}). A login that waits for its second factor carries the wish into the
 * {@link SecondFactorLogin} state; {@link SecondFactorView#onRememberMe(SubjectId)} is called
 * once the second factor has completed it, never before. A failed, refused or undone login never
 * reaches the hook.
 */
public abstract class LoginView
    extends Composite<HorizontalLayout>
    implements HasLogger {

  /** Test ID for the login button. */
  public static final String BTN_LOGIN_ID      = "loginview-btn-login";
  /** Test ID for the cancel/clear button. */
  public static final String BTN_CANCEL_ID     = "loginview-btn-cancel";
  /** Test ID for the username field. */
  public static final String TF_USERNAME_ID    = "loginview-tf-username";
  /** Test ID for the password field. */
  public static final String PF_PASSWORD_ID    = "loginview-pf-password";
  /** Test ID for the remember-me checkbox. */
  public static final String CB_REMEMBER_ME_ID = "loginview-cb-remember-me";

  /**
   * Audit reason of the {@code SessionInvalidated} event when a login is undone because the
   * {@link LoginAttemptPolicy} did not confirm it: the key was locked while the credentials
   * were being checked (JS-SEC-123), or the policy failed to answer.
   *
   * @since 00.84.00
   */
  public static final String REASON_LOGIN_NOT_CONFIRMED = "LoginNotConfirmed";

  /**
   * Code of a login refused because the security version of the account changed while its
   * credentials were being checked - a password reset, a lockout or a revoked role in between
   * (SC020, CWE-367). Only a view that names the account before the check
   * ({@link #versionKeyOf(String)}) can see this; audited as {@code LoginFailed} with the reason
   * {@code Login refused after the credential check: login/credential-changed}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String CREDENTIAL_CHANGED = "login/credential-changed";

  /**
   * Code of a login refused because the account {@link #versionKeyOf(String)} named before the
   * check is not the account the check bound (SC020). Fail closed: the version read before the
   * check belongs to someone else.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String VERSION_KEY_MISMATCH = "login/version-key-mismatch";

  /**
   * Code of a login refused because the security version that {@link #versionKeyOf(String)}
   * asked for could not be read, before or after the check (SC020).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String VERSION_UNAVAILABLE = LoginSessionRotation.VERSION_UNREADABLE;

  /**
   * Start of the {@code LoginFailed} reason of a login that its continuation refused after the
   * credential check; the refusal code follows it.
   */
  static final String REASON_REFUSED_AFTER_CHECK_PREFIX =
      "Login refused after the credential check: ";

  /**
   * Translation key of the form title; fallback "Sign In".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_TITLE = "jcustos.login.title";

  /**
   * Translation key of the label of the username field; fallback "Username".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_USERNAME_LABEL = "jcustos.login.username.label";

  /**
   * Translation key of the placeholder of the username field; fallback
   * "Enter your username".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_USERNAME_PLACEHOLDER = "jcustos.login.username.placeholder";

  /**
   * Translation key of the label of the password field; fallback "Password".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_PASSWORD_LABEL = "jcustos.login.password.label";

  /**
   * Translation key of the placeholder of the password field; fallback
   * "Enter your password".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_PASSWORD_PLACEHOLDER = "jcustos.login.password.placeholder";

  /**
   * Translation key of the label of the remember-me checkbox; fallback
   * "Remember me".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_REMEMBER_ME = "jcustos.login.remember-me";

  /**
   * Translation key of the caption of the sign-in button; fallback "Sign In".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_SIGN_IN = "jcustos.login.sign-in";

  /**
   * Translation key of the caption of the clear button; fallback "Clear".
   *
   * @since 00.84.20
   */
  @ExperimentalJCustosApi
  public static final String KEY_CLEAR = "jcustos.login.clear";

  /**
   * Publishes the {@code LoginFailed} of a login undone after the credential check (SC088, since
   * 00.87.00): a failing audit sink is reported as {@code audit/sink-failure}, never propagated.
   */
  private static final SafeAuditPublisher AUDIT = new SafeAuditPublisher(LoginView.class);

  /** Test seam (SC088): the publisher of an undone login's {@code LoginFailed}. */
  static SafeAuditPublisher auditPublisher() {
    return AUDIT;
  }

  private static final String FALLBACK_TITLE = "Sign In";
  private static final String FALLBACK_USERNAME_LABEL = "Username";
  private static final String FALLBACK_USERNAME_PLACEHOLDER = "Enter your username";
  private static final String FALLBACK_PASSWORD_LABEL = "Password";
  private static final String FALLBACK_PASSWORD_PLACEHOLDER = "Enter your password";
  private static final String FALLBACK_REMEMBER_ME = "Remember me";
  private static final String FALLBACK_SIGN_IN = "Sign In";
  private static final String FALLBACK_CLEAR = "Clear";

  /** Form title heading. */
  private final H2 title = new H2();

  /** Username input field. */
  private final TextField username = new TextField() {{
    setId(TF_USERNAME_ID);
    setWidthFull();
    setAutocomplete(Autocomplete.USERNAME);
    // SB06 (CWE-770): a client-side hint only - the throttle bounds its keys on the server, and
    // the view refuses a longer value before the credential check (SL015)
    setMaxLength(SubjectKeyCanonicalizer.MAX_RAW_LENGTH);
  }};

  /** Password input field. */
  private final PasswordField password = new PasswordField() {{
    setId(PF_PASSWORD_ID);
    setRequired(true);
    setWidthFull();
  }};

  /** Container for custom elements added via {@link #setCustomElements(Component)}. */
  private final Div customElements = new Div();

  /** Remember-me checkbox; hidden unless {@link #offerRememberMe()} answers {@code true}. */
  private final Checkbox rememberMe = new Checkbox() {{
    setId(CB_REMEMBER_ME_ID);
    setIndeterminate(false);
    // ER44 (CWE-684): never promise a function the application has not wired
    setVisible(false);
  }};

  /** Sign-in button that triggers credential validation. */
  private final Button btnLogin = new Button() {{
    setId(BTN_LOGIN_ID);
    addThemeVariants(ButtonVariant.LUMO_PRIMARY, ButtonVariant.LUMO_LARGE);
    addClickListener(e -> validate());
    setWidthFull();
  }};

  /** Clear button that resets the form fields. */
  private final Button btnCancel = new Button() {{
    setId(BTN_CANCEL_ID);
    addThemeVariants(ButtonVariant.LUMO_TERTIARY);
    addClickListener(e -> clearFields());
    setWidthFull();
  }};

  /** Row containing the login and cancel buttons. */
  private final HorizontalLayout buttonRow = new HorizontalLayout(btnLogin, btnCancel) {{
    setWidthFull();
    setDefaultVerticalComponentAlignment(FlexComponent.Alignment.CENTER);
    expand(btnLogin);
  }};

  /** Card layout containing all form elements; translates them again when the locale changes. */
  private final VerticalLayout card = new LoginCard();

  /**
   * Assembles the login form layout.
   */
  public LoginView() {
    logger().info("setting now the login ui content..");
    final HorizontalLayout wrapper = getContent();
    wrapper.addClassName("login-view");
    wrapper.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.CENTER);
    wrapper.setJustifyContentMode(FlexComponent.JustifyContentMode.CENTER);
    wrapper.add(card);
    wrapper.setSizeFull();
    applyTexts();
    // asked on attach, not here: an override may read fields its constructor has not set yet
    addAttachListener(event -> rememberMe.setVisible(rememberMeOffered()));
  }

  /**
   * Sets every text of the form from the application's translations, with the English
   * fallback where there is none (F29 follow-up). Runs at construction and whenever the card
   * learns of a locale - on attach and on {@code UI.setLocale}.
   */
  private void applyTexts() {
    title.setText(VaadinTranslations.tr(this, KEY_TITLE, FALLBACK_TITLE));
    username.setLabel(VaadinTranslations.tr(this, KEY_USERNAME_LABEL, FALLBACK_USERNAME_LABEL));
    username.setPlaceholder(
        VaadinTranslations.tr(this, KEY_USERNAME_PLACEHOLDER, FALLBACK_USERNAME_PLACEHOLDER));
    password.setLabel(VaadinTranslations.tr(this, KEY_PASSWORD_LABEL, FALLBACK_PASSWORD_LABEL));
    password.setPlaceholder(
        VaadinTranslations.tr(this, KEY_PASSWORD_PLACEHOLDER, FALLBACK_PASSWORD_PLACEHOLDER));
    rememberMe.setLabel(VaadinTranslations.tr(this, KEY_REMEMBER_ME, FALLBACK_REMEMBER_ME));
    btnLogin.setText(VaadinTranslations.tr(this, KEY_SIGN_IN, FALLBACK_SIGN_IN));
    btnCancel.setText(VaadinTranslations.tr(this, KEY_CLEAR, FALLBACK_CLEAR));
  }

  /**
   * The card of the form. It observes the locale on behalf of the view, so the view's own type
   * does not gain {@link LocaleChangeObserver} - a subclass that implements it keeps its
   * {@code localeChange} to itself.
   */
  private final class LoginCard extends VerticalLayout implements LocaleChangeObserver {

    @Serial
    private static final long serialVersionUID = 1L;

    private LoginCard() {
      super(title, username, password, customElements, rememberMe, buttonRow);
      addClassName("login-card");
      setAlignItems(Alignment.STRETCH);
      setWidth("22em");
      setPadding(true);
      setSpacing(false);
      getThemeList().add("spacing-s");
    }

    @Override
    public void localeChange(LocaleChangeEvent event) {
      applyTexts();
    }
  }

  private void clearFields() {
    username.clear();
    password.clear();
  }

  /**
   * Returns the current value of the username field.
   * <p>
   * The value is unvalidated client input: the client sets it through the field's value-change
   * request, line breaks and control characters included, and the field's maximum length is a
   * client-side hint only. Do not write it to a log as it is (SL089, CWE-117, CWE-532) - pass it
   * through {@code LogFieldScrubber.scrub(...)} first, or log the event without the name; the
   * library's audit events already record it filtered.
   *
   * @return the entered username
   */
  public String username() {
    return username.getValue();
  }

  /**
   * Returns the current value of the password field.
   *
   * @return the entered password
   */
  public String password() {
    return password.getValue();
  }

  /**
   * Whether the user asked to be remembered: {@code true} only when the view offers the
   * checkbox ({@link #offerRememberMe()}) and the user ticked it. A value the client sent for
   * the hidden checkbox does not count.
   *
   * @return {@code true} when the remember-me checkbox is offered and ticked
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean rememberMe() {
    return rememberMeOffered() && Boolean.TRUE.equals(rememberMe.getValue());
  }

  /** {@link #offerRememberMe()}, failing closed: an override that throws offers nothing. */
  private boolean rememberMeOffered() {
    try {
      return offerRememberMe();
    } catch (RuntimeException offerFailure) {
      logger().warn("offerRememberMe failed with {}; the remember-me checkbox is not offered",
          offerFailure.getClass().getName());
      return false;
    }
  }

  private void validate() {
    try {
      attemptLogin();
    } finally {
      // whatever happened, the password does not stay in the field
      clearFields();
    }
  }

  private void attemptLogin() {
    // ER44: the wish as it stood when the user signed in
    final boolean rememberMeRequested = rememberMe();
    // JS-SEC-124 (CWE-307): the view owns the throttle protocol; null = opted out.
    final LoginAttemptPolicy policy = throttleLoginAttempts()
        ? JCustosServiceResolver.loginAttemptPolicy()
        : null;
    final LoginAttemptContext attempt = policy == null
        ? null
        : LoginAttemptContext.now(username(), VaadinClientAddress.current().orElse(null), null);
    // obtained before the reservation: a policy that cannot hand out its gate reserves nothing
    final CredentialCheckGate gate = policy == null ? null : policy.credentialCheckGate();

    if (policy != null
        && policy.beforeAttempt(attempt) instanceof LoginAttemptDecision.LockedOut lockout) {
      // Denied before the check: nothing was reserved, so there is nothing to report back.
      logger().warn("Login was throttled .. {}", LocalDateTime.now());
      reactOnLockedOut(lockout);
      return;
    }

    if (username().length() > SubjectKeyCanonicalizer.MAX_RAW_LENGTH) {
      // SL015 (CWE-770): the field's maximum length is a hint to the browser only; a
      // manipulated request sends any length. No account has such a name, so it is refused
      // like wrong credentials - counted and audited with the bounded name - without running
      // the credential check.
      if (policy != null) {
        policy.recordFailure(attempt);
      }
      logger().warn("Login was not accepted: the user name exceeds {} characters .. {}",
          SubjectKeyCanonicalizer.MAX_RAW_LENGTH, LocalDateTime.now());
      reactOnFailedLogin();
      return;
    }

    // JS-SEC-063 (CWE-770): at most maxConcurrentCredentialChecks checks run at once
    CredentialCheckGate.Admission.Entered permit = null;
    if (gate != null) {
      switch (gate.enter()) {
        case CredentialCheckGate.Admission.Deferred deferred -> {
          // no verdict: the reservation is given back, nothing is counted, no LoginFailed
          abandon(policy, attempt);
          logger().warn("Login was deferred, all credential checks are busy .. {}",
              LocalDateTime.now());
          reactOnCredentialCheckDeferred(deferred.retryAfter());
          return;
        }
        case CredentialCheckGate.Admission.Entered entered -> permit = entered;
      }
    }

    // SC020 / SB40 (CWE-367): the version before the check, when the view can name the account
    final VersionBeforeCheck beforeCheck = versionBeforeCheck();
    boolean isValid;
    try {
      isValid = checkCredentialsWithin(permit);
    } catch (CredentialVerificationUnavailableException unavailable) {
      // JS-SEC-126 (CWE-703): "could not verify" is not "wrong". The reservation is given
      // back, no failure is counted, and the user is told to try again.
      abandon(policy, attempt);
      logger().warn("Login could not be checked right now .. {}", LocalDateTime.now());
      reactOnVerificationUnavailable();
      return;
    } catch (RuntimeException checkFailure) {
      // XR09-6 (CWE-755): only the exception above means "no verdict". Anything else counts
      // as a failed attempt - otherwise input that makes the check throw would buy unlimited
      // guesses - and the user sees what wrong credentials show. The class only: the message
      // may carry what was entered.
      logger().warn("Login check failed with {}; counted as a failed attempt",
          checkFailure.getClass().getName());
      // a check that threw half-way may have bound the subject already
      try {
        clearBoundIdentity();
      } catch (RuntimeException clearFailure) {
        logger().warn("The identity of a failed login check could not be cleared: {}",
            clearFailure.getClass().getName());
      }
      isValid = false;
    }

    if (!isValid) {
      if (policy != null) {
        policy.recordFailure(attempt);
      }
      logger().warn("Login was not accepted .. {}", LocalDateTime.now());
      reactOnFailedLogin();
      return;
    }
    // SC020 (CWE-367, CWE-613): the security version as it stands right after the check - the
    // snapshot of the session, whatever changes until the login completes
    final Result<Optional<LoginSessionRotation.VersionReading>, String> afterCheck =
        LoginSessionRotation.readVersionOfBoundSubject();

    if (policy != null) {
      // JS-SEC-123 (CWE-367, CWE-307): the key can have been locked while the credentials
      // were being checked. A correct password neither lifts that lockout nor passes it -
      // and checkCredentials() has already bound the subject, so the login is undone. A
      // policy that cannot answer is treated the same way: fail closed.
      LoginAttemptDecision confirmed;
      try {
        confirmed = policy.confirmSuccess(attempt);
      } catch (RuntimeException policyFailure) {
        undoLogin(attempt.username(), attempt.clientAddress(),
            "Login attempt policy failed while confirming the login");
        throw policyFailure;
      }
      if (confirmed instanceof LoginAttemptDecision.LockedOut lockout) {
        logger().warn("Login was refused, the key was locked during the check .. {}",
            LocalDateTime.now());
        undoLogin(attempt.username(), attempt.clientAddress(),
            "Locked out while the attempt was in flight");
        try {
          reactOnLockedOut(lockout);
        } catch (RuntimeException reactionFailure) {
          // The session of this UI has just been ended; a reaction that cannot render in it
          // must not turn the refusal into an error page. SL210 (XR09-3, CWE-532): the class
          // only - the message may carry the user name the reaction worked on.
          logger().warn("reactOnLockedOut failed after the login was undone: {}",
              reactionFailure.getClass().getName());
        }
        return;
      }
    }

    String versionRefusal = beforeCheck.refusalAgainst(afterCheck);
    if (versionRefusal != null) {
      refuse(versionRefusal);
      return;
    }
    Optional<LoginSessionRotation.VersionReading> verified = beforeCheck.reading()
        .or(() -> afterCheck.fold(reading -> reading, failure -> Optional.empty()));

    // S4a (00.86.00): the neutral hook between the verified credentials and the binding
    Instant passwordVerifiedAt = Instant.now();
    switch (continuation()) {
      case LoginContinuation.SecondFactorRequired required -> {
        if (afterCheck.isFailure() && beforeCheck.reading().isEmpty()) {
          // SC020: a login that waits for its second factor holds the version; fail closed
          refuse(SecondFactorLogin.VERSION_UNAVAILABLE);
          return;
        }
        deferToSecondFactor(required, rememberMeRequested, verified);
        return;
      }
      case LoginContinuation.Refused refused -> {
        refuse(refused.code());
        return;
      }
      case LoginContinuation.Complete ignored -> {
        // the behaviour of every release before 00.86.00
      }
    }

    logger().info("Login was accepted .. {}", LocalDateTime.now());
    // JS-SEC-003 / JS-SEC-060 / JS-SEC-146 (CWE-384): the post-login sequence - session id
    // rotation, SessionPolicy.onLogin, rotation audit, onSessionRotated hook, security
    // version snapshot - lives in LoginSessionRotation, shared with the OAuth2 callback.
    // SC020: the snapshot is the version read when the credentials were verified; without a
    // reading (no drift detection, or a store that failed after the check) it is read now
    LoginSessionRotation.Outcome rotation = LoginSessionRotation.afterLogin(this::onSessionRotated,
        verified.map(LoginSessionRotation.VersionReading::version).orElse(null));
    if (rotation.snapshotCaptureFailed()) {
      // SL212 (CWE-636, CWE-613): afterLogin has ended the session - a login whose security
      // version cannot be compared would keep revoked rights until it ends
      logger().warn("Login refused: the security-version snapshot could not be captured.");
      try {
        reactOnFailedLogin();
      } catch (RuntimeException reactionFailure) {
        logger().warn("reactOnFailedLogin failed after the login was undone: {}",
            reactionFailure.getClass().getName());
      }
      return;
    }
    if (rotation.previousSessionId() != null && !rotation.rotated()) {
      // XR09-2 (CWE-384): fail closed, as the OAuth2 callback does - a subject bound to a
      // session id an attacker may have planted is worse than a failed login. A Vaadin
      // session without an HTTP session id has no id that could have been planted.
      logger().warn("Login refused: the session id could not be rotated after the login, so the "
          + "login would have stayed on its pre-login session id.");
      VaadinSessionRevocation.endCurrentSession(LoginSessionRotation.REASON_ROTATION_FAILED);
      try {
        reactOnFailedLogin();
      } catch (RuntimeException reactionFailure) {
        // the session of this UI has just been ended; a reaction that cannot render in it
        // must not turn the refusal into an error page
        logger().warn("reactOnFailedLogin failed after the login was undone: {}",
            reactionFailure.getClass().getName());
      }
      return;
    }
    recordPasswordProof(passwordVerifiedAt);
    if (rememberMeRequested) {
      // ER44: only now is the login complete - rotated, confirmed, proof recorded
      VaadinAuthenticationAssurance.boundSubject().ifPresentOrElse(
          bound -> runRememberMeHook(bound.subject(), this::onRememberMe),
          () -> logger().warn("The login asked to be remembered, but its subject id cannot be "
              + "established; onRememberMe is not called"));
    }
    navigateToApp();
  }

  /**
   * Runs a remember-me hook after a completed login (ER44). A failing hook is logged with its
   * class only - the message may carry token material - and never undoes the login.
   *
   * @param subjectId the subject of the completed login; non-null
   * @param hook      {@link #onRememberMe(SubjectId)} or
   *                  {@link SecondFactorView#onRememberMe(SubjectId)}; non-null
   */
  static void runRememberMeHook(SubjectId subjectId, Consumer<SubjectId> hook) {
    try {
      hook.accept(subjectId);
    } catch (RuntimeException hookFailure) {
      HasLogger.staticLogger().warn("onRememberMe failed with {}; the login stands without being "
          + "remembered", hookFailure.getClass().getName());
    }
  }

  /**
   * Asks {@link #afterCredentialsVerified()}; fails closed on an exception or a {@code null}
   * answer. An {@link Error} of the hook undoes the login before it propagates, so the subject
   * the check bound never stays on the pre-login session id.
   */
  private LoginContinuation continuation() {
    try {
      LoginContinuation answer = afterCredentialsVerified();
      if (answer != null) {
        return answer;
      }
      logger().warn("afterCredentialsVerified answered null; the login is refused");
    } catch (RuntimeException hookFailure) {
      // the class only - the message may carry what the hook looked up
      logger().warn("afterCredentialsVerified failed with {}; the login is refused",
          hookFailure.getClass().getName());
    } catch (Error hookError) {
      undoBeforeRethrow(LoginContinuation.CONTINUATION_FAILED, hookError);
      throw hookError;
    }
    return LoginContinuation.refused(LoginContinuation.CONTINUATION_FAILED);
  }

  /**
   * Fail closed on an {@link Error} after the credential check: the login is undone (audited,
   * session ended) before the error propagates. A failure of the undo itself is attached to
   * {@code error} as suppressed and never replaces it.
   */
  private void undoBeforeRethrow(String code, Error error) {
    try {
      SecondFactorLogin.abandon();
      undoLogin(username(), VaadinClientAddress.current().orElse(null),
          REASON_REFUSED_AFTER_CHECK_PREFIX + code);
    } catch (Throwable undoFailure) {
      error.addSuppressed(undoFailure);
    }
  }

  /**
   * S4a (CWE-287, CWE-384): moves the login into a {@link PendingSecondFactor} - the subject the
   * check bound leaves the session again - and navigates to the second-factor view. A pending
   * login that cannot be set up undoes the login.
   */
  private void deferToSecondFactor(LoginContinuation.SecondFactorRequired required,
                                   boolean rememberMeRequested,
                                   Optional<LoginSessionRotation.VersionReading> verified) {
    Result<PendingSecondFactor, String> pending;
    try {
      // SC020: the pending login holds the version of the credential check, not a later one
      pending = SecondFactorLogin.begin(username(), required.factors(), secondFactorTimeout(),
          rememberMeRequested, verified);
    } catch (RuntimeException beginFailure) {
      logger().warn("The login could not wait for its second factor: {}",
          beginFailure.getClass().getName());
      pending = Result.failure(LoginContinuation.CONTINUATION_FAILED);
    } catch (Error beginError) {
      undoBeforeRethrow(LoginContinuation.CONTINUATION_FAILED, beginError);
      throw beginError;
    }
    if (pending.isFailure()) {
      refuse(pending.fold(ignored -> LoginContinuation.CONTINUATION_FAILED, code -> code));
      return;
    }
    logger().info("Login waits for its second factor .. {}", LocalDateTime.now());
    try {
      navigateToSecondFactor(required);
    } catch (RuntimeException navigationFailure) {
      // the pending login must not outlive a view that cannot be shown: dropped, audited as
      // LoginFailed and the session ended, as for a refused login
      SecondFactorLogin.abandon();
      logger().warn("The second-factor view could not be shown: {}",
          navigationFailure.getClass().getName());
      refuse(LoginContinuation.SECOND_FACTOR_VIEW_FAILED);
    } catch (Error navigationError) {
      undoBeforeRethrow(LoginContinuation.SECOND_FACTOR_VIEW_FAILED, navigationError);
      throw navigationError;
    }
  }

  /** Undoes a login whose continuation refused it, and tells the user it failed. */
  private void refuse(String code) {
    logger().warn("Login was refused after the credential check: {}", code);
    undoLogin(username(), VaadinClientAddress.current().orElse(null),
        REASON_REFUSED_AFTER_CHECK_PREFIX + code);
    try {
      reactOnFailedLogin();
    } catch (RuntimeException reactionFailure) {
      // the session of this UI has just been ended; a reaction that cannot render in it
      // must not turn the refusal into an error page
      logger().warn("reactOnFailedLogin failed after the login was undone: {}",
          reactionFailure.getClass().getName());
    }
  }

  /**
   * Records the verified password with {@link VaadinAuthenticationAssurance}; without a store,
   * or without a bound subject, nothing is recorded.
   */
  private void recordPasswordProof(Instant verifiedAt) {
    try {
      String failure = VaadinAuthenticationAssurance
          .recordProof(AuthenticationProof.password(verifiedAt))
          .fold(ignored -> null, code -> code);
      if (failure != null && !VaadinAuthenticationAssurance.NO_STORE.equals(failure)
          && !VaadinAuthenticationAssurance.NO_SUBJECT.equals(failure)) {
        logger().warn("The password proof of the login could not be recorded: {}", failure);
      }
    } catch (RuntimeException recordFailure) {
      logger().warn("The password proof of the login could not be recorded: {}",
          recordFailure.getClass().getName());
    }
  }

  /**
   * SC020 / SB40: what {@link #versionKeyOf(String)} named before the check, and the version it
   * read.
   *
   * @param reading the reading; empty when the view names no account or nothing is configured
   * @param failed  {@code true} when the hook or the store failed
   */
  private record VersionBeforeCheck(Optional<LoginSessionRotation.VersionReading> reading,
                                    boolean failed) {

    /** The refusal code when the reading after the check contradicts this one; else null. */
    String refusalAgainst(Result<Optional<LoginSessionRotation.VersionReading>, String> after) {
      if (failed) {
        return VERSION_UNAVAILABLE;
      }
      if (reading.isEmpty()) {
        return null;
      }
      Optional<LoginSessionRotation.VersionReading> now =
          after.fold(value -> value, failure -> Optional.empty());
      if (now.isEmpty()) {
        return VERSION_UNAVAILABLE;
      }
      if (!now.get().key().equals(reading.get().key())) {
        return VERSION_KEY_MISMATCH;
      }
      return now.get().version().equals(reading.get().version()) ? null : CREDENTIAL_CHANGED;
    }
  }

  /** SC020 / SB40: asks {@link #versionKeyOf(String)} and reads the version it names. */
  private VersionBeforeCheck versionBeforeCheck() {
    Optional<JCustosVersionKey> key;
    try {
      key = versionKeyOf(username());
      if (key == null) {
        key = Optional.empty();
      }
    } catch (RuntimeException hookFailure) {
      logger().warn("versionKeyOf failed with {}; the login is refused after the check",
          hookFailure.getClass().getName());
      return new VersionBeforeCheck(Optional.empty(), true);
    }
    if (key.isEmpty()) {
      return new VersionBeforeCheck(Optional.empty(), false);
    }
    try {
      Optional<JCustosVersionStore> store =
          JCustosServiceResolver.findJCustosVersionStore();
      if (store.isEmpty()) {
        return new VersionBeforeCheck(Optional.empty(), false);
      }
      return new VersionBeforeCheck(Optional.of(new LoginSessionRotation.VersionReading(
          key.get(), store.get().current(key.get()))), false);
    } catch (RuntimeException readFailure) {
      logger().warn("The security version before the credential check could not be read: {}",
          readFailure.getClass().getName());
      return new VersionBeforeCheck(Optional.empty(), true);
    }
  }

  /** Runs the check and gives the permit back as soon as it has returned. */
  private boolean checkCredentialsWithin(CredentialCheckGate.Admission.Entered permit) {
    try {
      return checkCredentials();
    } finally {
      if (permit != null) {
        permit.close();
      }
    }
  }

  private static void abandon(LoginAttemptPolicy policy, LoginAttemptContext attempt) {
    if (policy == null) {
      return;
    }
    try {
      policy.abandonAttempt(attempt);
    } catch (RuntimeException policyFailure) {
      // The reservation lapses on its own; the exception of the check must not be replaced.
      // SL210 (XR09-3, CWE-532): the class only - the policy is keyed by what was entered, and
      // its message may repeat it.
      HasLogger.staticLogger().warn("LoginAttemptPolicy.abandonAttempt failed: {}",
          policyFailure.getClass().getName());
    }
  }

  /**
   * Takes back what {@link #checkCredentials()} established for a login the policy refused
   * afterwards, or that {@link #afterCredentialsVerified()} refused. The view cannot know what a subclass or its {@code AuthenticationService}
   * put into the session, so with a Vaadin session it ends that session - subject,
   * security-version snapshot and token credential cleared, {@code SessionInvalidated}
   * audited, HTTP session invalidated. The assurance of the session is removed first
   * ({@link VaadinAuthenticationAssurance#forgetCurrent()}, since 00.86.00). Without a
   * Vaadin session (a view driven outside a request) the
   * subject and the token credential are removed from their stores. A {@code LoginFailed}
   * event with {@code auditReason} records the refusal first - an
   * {@code AuthenticationService} that audits {@code LoginSucceeded} itself has already
   * written that event when the policy answers.
   */
  private void undoLogin(String username, String clientAddress, String auditReason) {
    // SL015 (CWE-770, CWE-779): the name as the policy's own events record it - bounded.
    // SC088 (CWE-778, CWE-390): never keep a refused login alive because the audit sink failed,
    // but report the lost event; the event and the sink are built and resolved inside the guard
    AUDIT.publish(null, () -> new LoginFailed(
        Instant.now(), SubjectKeyCanonicalizer.boundedForAudit(username), clientAddress,
        auditReason));
    try {
      // Architecture 6.10 (S5a hand-over, S4b): the assurance of the session goes with the
      // refused login - also one recorded by an earlier login of the same session, which the
      // ended session would otherwise leave in the store until its purge
      VaadinAuthenticationAssurance.forgetCurrent();
      if (VaadinSessionRevocation.endCurrentSession(REASON_LOGIN_NOT_CONFIRMED)) {
        return;
      }
      clearBoundIdentity();
    } catch (RuntimeException undoFailure) {
      // SL210 (XR09-3, CWE-532): the class only - the message may name the account
      logger().warn("A login refused by the LoginAttemptPolicy could not be undone "
          + "completely: {}", undoFailure.getClass().getName());
    }
  }

  /**
   * Removes the subject and the token credential bound to the current session or thread.
   * JS-SEC-097 (CWE-1041): the subject goes through {@link CurrentSubject#clear()}, which
   * never throws and logs a failed removal; the token credential is cleared even when the
   * subject could not be removed.
   */
  private static void clearBoundIdentity() {
    CurrentSubject.clear();
    SecondFactorLogin.clear();
    JCustosServiceResolver.findTokenCredentialStore().ifPresent(TokenCredentialStore::clear);
  }

  /**
   * How the login goes on after the credentials were verified (00.86.00, S4a; Architecture
   * 7.1). Called once per login, after {@link #checkCredentials()} returned {@code true} and the
   * {@link LoginAttemptPolicy} confirmed the attempt, and before the session id is rotated. The
   * subject the check bound is still bound, so the method can read it with
   * {@code CurrentSubject.current()} or {@link VaadinAuthenticationAssurance#boundSubject()}.
   * It must not navigate.
   * <ul>
   *   <li>{@link LoginContinuation.Complete} (the default): the login completes as before.</li>
   *   <li>{@link LoginContinuation.SecondFactorRequired}: the login waits for a second factor;
   *       no subject stays bound, see the class comment.</li>
   *   <li>{@link LoginContinuation.Refused}: the login is undone and
   *       {@link #reactOnFailedLogin()} is called.</li>
   * </ul>
   * An exception or a {@code null} answer refuses the login (fail closed).
   *
   * @return the continuation; never {@code null}
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  protected LoginContinuation afterCredentialsVerified() {
    return LoginContinuation.complete();
  }

  /**
   * Names the account a user name belongs to <em>before</em> its credentials are checked, so
   * that the security version can be read before the check (SC020 with SB40, CWE-367). Without
   * it the view reads the version right after {@link #checkCredentials()} returned - a password
   * reset, a lockout or a revoked role during the key derivation of the check itself then goes
   * unnoticed; one after the check is drift the session's first request finds.
   * <p>
   * With a key the view reads the version before the check and again after it. The login is
   * refused and undone with {@link #CREDENTIAL_CHANGED} when the version changed in between,
   * with {@link #VERSION_KEY_MISMATCH} when the check bound another account (the key must be the
   * one the registered {@code SubjectIdResolver} gives the bound subject), and with
   * {@link #VERSION_UNAVAILABLE} when the hook throws or the store cannot be read. A wrong user
   * name is answered by the check, never by this hook: return the key of the name as entered, or
   * empty when there is no such account - the version store must not be what tells them apart.
   * The default answers empty. Without a {@code JCustosVersionStore} the key is not used.
   *
   * @param username the user name as entered; non-null, may be empty
   * @return the key under which the account's security version is kept; empty when the view
   *         cannot tell
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  protected Optional<JCustosVersionKey> versionKeyOf(String username) {
    return Optional.empty();
  }

  /**
   * How long a login waits for its second factor. The default is
   * {@link SecondFactorLogin#DEFAULT_TIMEOUT} (two minutes, the lifetime of a WebAuthn
   * challenge); at most {@link SecondFactorLogin#MAX_TIMEOUT}. A value outside that range
   * refuses the login.
   *
   * @return the timeout; positive
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  protected Duration secondFactorTimeout() {
    return SecondFactorLogin.DEFAULT_TIMEOUT;
  }

  /**
   * Shows the second-factor view once the login waits for its second factor. The default
   * navigates the UI of this view to {@link LoginContinuation.SecondFactorRequired#view()}. If
   * it throws, the pending login is dropped and the login is undone like a refused one:
   * {@code LoginFailed} is audited with the code
   * {@link LoginContinuation#SECOND_FACTOR_VIEW_FAILED}, the session is ended and
   * {@link #reactOnFailedLogin()} is called.
   *
   * @param required what the hook answered; non-null
   * @since 00.86.00
   */
  @ExperimentalJCustosApi
  protected void navigateToSecondFactor(LoginContinuation.SecondFactorRequired required) {
    getUI().orElseGet(UI::getCurrent).navigate(required.view());
  }

  /**
   * Whether the form offers the remember-me checkbox (ER44, CWE-684). The default is
   * {@code false}: the checkbox stays hidden and {@link #rememberMe()} answers {@code false}, so
   * the form never promises a function the application has not wired. Override it to return
   * {@code true} only together with {@link #onRememberMe(SubjectId)} - and, when logins may wait
   * for a second factor, {@link SecondFactorView#onRememberMe(SubjectId)}. The view asks when it
   * is attached and again at every login; an override that throws offers nothing.
   *
   * @return {@code true} to show the remember-me checkbox
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  protected boolean offerRememberMe() {
    return false;
  }

  /**
   * Called once when a login the user asked to be remembered ({@link #rememberMe()}) has fully
   * completed without a second factor (ER44): after the {@link LoginAttemptPolicy} confirmed it,
   * the session id rotated and the password proof was recorded, right before
   * {@link #navigateToApp()}. A failed, refused or undone login never reaches it; a login that
   * waits for its second factor calls {@link SecondFactorView#onRememberMe(SubjectId)} instead,
   * once the second factor has completed it. The default does nothing.
   * <p>
   * An implementation issues the token with
   * {@code StoreBackedRememberMeService.issue(subjectId, ttl)} on a service built with
   * {@code withSignInGate(...)} (SB08), so a locked or disabled account cannot sign in with an
   * older token, and sets it as a cookie with {@code HttpOnly}, {@code Secure} and
   * {@code SameSite=Strict} (or {@code Lax}). The plain token is never logged. An exception is
   * logged with its class only and does not undo the login.
   *
   * @param subjectId the subject of the completed login, as the registered
   *                  {@code SubjectIdResolver} names it; non-null
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  protected void onRememberMe(SubjectId subjectId) {
    // default: remember-me is not wired
  }

  /**
   * Whether this view consults the {@link LoginAttemptPolicy} around
   * {@link #checkCredentials()} (JS-SEC-124, CWE-307). The default is {@code true}.
   * <p>
   * Override it to return {@code false} only when the {@code AuthenticationService} behind
   * {@link #checkCredentials()} runs the protocol itself - {@code beforeAttempt}, then
   * exactly one of {@code confirmSuccess}, {@code recordFailure} or {@code abandonAttempt}
   * - for instance because the same service also answers a REST login. With both layers
   * active every attempt is reserved and counted twice. Returning {@code false} without
   * such a service leaves the login unthrottled.
   *
   * @return {@code true} when the view runs the throttle protocol
   * @since 00.84.00
   */
  protected boolean throttleLoginAttempts() {
    return true;
  }

  /**
   * Called instead of {@link #reactOnFailedLogin()} when the {@link LoginAttemptPolicy}
   * refused the attempt: before the credential check, or - rarely - after it, when the key
   * was locked while the check ran (the login is then undone). The credentials were not
   * evaluated, or their result does not count. The default delegates to
   * {@link #reactOnFailedLogin()}, so an existing view answers as it did when its
   * {@code AuthenticationService} returned {@code false} for a throttled attempt; override
   * it to tell the user how long the lockout lasts.
   *
   * @param lockout the lockout in force; never {@code null}
   * @since 00.84.00
   */
  protected void reactOnLockedOut(LoginAttemptDecision.LockedOut lockout) {
    reactOnFailedLogin();
  }

  /**
   * Called when {@link #checkCredentials()} threw
   * {@link CredentialVerificationUnavailableException}: the credentials could not be
   * checked right now (JS-SEC-126, CWE-703). Nothing was counted against the user. The
   * default delegates to {@link #reactOnFailedLogin()}; override it to say "try again in a
   * moment" instead of "credentials not accepted".
   *
   * @since 00.84.00
   */
  protected void reactOnVerificationUnavailable() {
    reactOnFailedLogin();
  }

  /**
   * Called when the credential-check gate of the {@link LoginAttemptPolicy} deferred the
   * attempt (JS-SEC-063, CWE-770): every permit stayed busy for the whole wait, so
   * {@link #checkCredentials()} did not run. Nothing was counted against the user and no
   * {@code LoginFailed} was written. The default delegates to
   * {@link #reactOnVerificationUnavailable()}; override it to say "too many sign-ins right now,
   * try again in a few seconds".
   *
   * @param retryAfter when the user may try again; positive
   * @since 00.84.00
   */
  protected void reactOnCredentialCheckDeferred(Duration retryAfter) {
    reactOnVerificationUnavailable();
  }

  /**
   * Called once per successful login after the HTTP session id has rotated,
   * with the id the session had before and the id it carries now
   * (JS-SEC-060, CWE-384). Override it to create or re-key anything that is
   * keyed by the session id — a {@code SessionStore} record for the session
   * inventory, a {@code SubjectSessionRegistry} entry, an external
   * correlation — so revocation by id reaches the live session. Records
   * written inside {@link #checkCredentials()} carry the pre-rotation id and
   * must be moved here, for example with {@code SessionStore.rekey(old, new)}.
   * The two ids are the live session ids, i.e. session cookies: store the
   * reference {@code SessionRef.of(id)}, never the id itself (JS-SEC-117).
   * {@code VaadinSessionRevocation} finds the live session by that reference.
   * <p>
   * Runs after the {@link SessionPolicy} observed the login and after the
   * rotation was audited; it is not called when no rotation took place.
   * Exceptions are logged and never block the login flow. The default does
   * nothing.
   *
   * @param previousSessionId the id before rotation (may be {@code null} when
   *                          the transport exposed none)
   * @param currentSessionId  the surviving id
   * @since 00.84.00
   */
  protected void onSessionRotated(String previousSessionId, String currentSessionId) {
    // default: nothing to re-key
  }

  // Package-private for direct testing of the id-derivation (R14): the
  // security-relevant logic — never leak subject.toString() into the audit
  // channel — lives in LoginSessionRotation since 00.84.00 and stays reachable
  // here for the existing tests. JS-SEC-097: the rule is CurrentSubject.subjectIdOf -
  // the SubjectIdResolver, otherwise the identity handle; empty only without a subject.
  static String subjectIdOf(SessionContext<Object> context) {
    return LoginSessionRotation.subjectIdOf(context);
  }

  /**
   * Adds a custom UI component to the login form (below the password
   * field and above the remember-me checkbox, when it is offered).
   *
   * @param component the component to add
   */
  public void setCustomElements(Component component) {
    customElements.add(component);
  }

  /**
   * Removes all previously added custom elements from the login form.
   */
  public void clearCustomElements() {
    customElements.removeAll();
  }

  /**
   * Called when credential validation fails.
   * Implementations typically show a notification or close the session.
   */
  public abstract void reactOnFailedLogin();

  /**
   * Called after successful credential validation.
   * Implementations typically navigate to the main application view.
   */
  public abstract void navigateToApp();

  /**
   * Validates the credentials entered by the user.
   * Implementations should call
   * {@link eu.jsentinel.jcustos.authentication.AuthenticationService#checkCredentials(Object)}
   * and, on success, store the subject via the configured
   * {@link eu.jsentinel.jcustos.authorization.api.SubjectStore}.
   * <p>
   * The view has asked the {@link LoginAttemptPolicy} before this method runs and reports
   * the outcome afterwards (JS-SEC-124); the implementation must not consult the policy
   * again, see {@link #throttleLoginAttempts()}. An implementation that cannot check the
   * credentials at all throws {@link CredentialVerificationUnavailableException} instead
   * of returning {@code false} (JS-SEC-126).
   *
   * @return {@code true} if the credentials are valid
   */
  public abstract boolean checkCredentials();
}
