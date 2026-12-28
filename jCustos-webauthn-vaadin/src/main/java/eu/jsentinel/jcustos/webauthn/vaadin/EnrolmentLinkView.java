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
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedSession;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.account.AccountKeys;
import eu.jsentinel.jcustos.credential.webauthn.account.KeyChangeError;
import eu.jsentinel.jcustos.credential.webauthn.account.SecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkPreview;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentRedemptionError;
import eu.jsentinel.jcustos.credential.webauthn.enrolment.RedeemedEnrolment;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.net.vaadin.VaadinClientAddress;

import java.io.Serial;
import java.io.Serializable;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The page behind a one-time enrolment link (00.86.00, S6; Architecture-WebAuthn 5.8 step 4,
 * open point 10): the holder of the link - after an administrative reset or the emergency access
 * - registers new security keys and then signs in as usual.
 *
 * <pre>{@code
 * @Route("enrolment")
 * @PublicRoute
 * public class MyEnrolmentView extends EnrolmentLinkView {
 *   @Override protected EnrolmentLinkRedemption enrolmentLinkRedemption() { return REDEMPTION; }
 *   @Override protected SecurityKeyCeremonies securityKeyCeremonies() { return CEREMONIES; }
 *   @Override protected SecurityKeyAccountService securityKeyAccounts() { return ACCOUNTS; }
 *   @Override protected Class<? extends Component> loginNavigationTarget() { return MyLoginView.class; }
 * }
 * }</pre>
 *
 * <ol>
 *   <li><strong>Link.</strong> The link carries the token in the fragment,
 *       {@code https://login.example.org/enrolment#token=<token>} - build it with
 *       {@link #linkUrl(String, String)} - or the holder pastes the token into the field. A
 *       browser sends the fragment neither in the request line nor in a {@code Referer}, so the
 *       token reaches no access log of a proxy or container and not the init request of Vaadin.
 *       The page reads the fragment in the browser, removes it from the address and the history
 *       at once ({@code history.replaceState}) and sends the token to the server in the body of
 *       the next request (00.87.00, SC090, CWE-598, CWE-532). The link is inspected, not
 *       consumed: the page names the account and the expiry.</li>
 *   <li><strong>Query form (deprecated).</strong> A link with the token as the query parameter
 *       {@code ?token=}, the form until 00.86.00, is still accepted, so that links already sent
 *       keep working until they expire. That token has reached the access logs of every proxy
 *       and container on the way, and the init request of Vaadin, before the page could remove it
 *       from the address bar; the page logs one WARN line per JVM (without the token). The answer
 *       of the page carries {@code Referrer-Policy: no-referrer} and
 *       {@code Cache-Control: no-store} ({@link EnrolmentLinkResponseHeaders}). The query form
 *       will no longer be accepted in a later release.</li>
 *   <li><strong>Continue.</strong> When the account has a usable password, the holder enters it
 *       (open point 10); a passwordless account continues with the link alone. Continuing
 *       redeems the link once ({@link EnrolmentLinkRedemption#redeem}); the redemption revokes
 *       the account's sessions and tokens. Every refusal reads alike - the precise reason is in
 *       the audit trail.</li>
 *   <li><strong>Register.</strong> The holder registers keys through the {@link WebAuthnBridge}
 *       as registrations of kind {@code ENROLMENT}, which the ceremony service admits only for
 *       the redeemed link and until its expiry. When the account's rule demands two keys, the
 *       page asks for the second one at once.</li>
 *   <li><strong>Sign in.</strong> The page binds no session and grants nothing else: once the
 *       keys are registered it sends the holder to the sign-in page.</li>
 * </ol>
 *
 * <p>Every text comes from the application's {@code I18NProvider} through
 * {@link VaadinTranslations} under the keys {@code jcustos.webauthn.enrolment.*} named by the
 * {@code KEY_…} constants, with an English fallback.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public abstract class EnrolmentLinkView extends Composite<VerticalLayout>
    implements BeforeEnterObserver, LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /**
   * The query parameter that carried the link token until 00.86.00. A token in the query reaches
   * the access logs of proxy and container before the page can remove it (SC090); links are
   * issued in the fragment form of {@link #linkUrl(String, String)}, the query form is still
   * accepted for links already sent.
   *
   * @deprecated since 00.87.00, for removal: use {@link #FRAGMENT_PARAMETER} and
   *     {@link #linkUrl(String, String)}
   */
  @Deprecated(since = "00.87.00", forRemoval = true)
  public static final String QUERY_PARAMETER = "token";

  /**
   * The name of the token in the fragment of an enrolment link, {@code #token=<token>} (SC090).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String FRAGMENT_PARAMETER = "token";

  /**
   * The longest token the page accepts from the fragment, as the REST endpoint of the enrolment
   * link accepts it: {@value} characters.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_FRAGMENT_TOKEN_LENGTH = 512;

  /**
   * The script that reads the fragment in the browser, removes it from the address and the
   * history at once and answers it to the server (SC090).
   */
  static final String READ_FRAGMENT_SCRIPT = "const hash = window.location.hash || '';"
      + " if (hash) { history.replaceState(history.state, '',"
      + " window.location.pathname + window.location.search); }"
      + " return hash;";

  /** The prefix of the fragment, without the {@code #}, that carries the token. */
  private static final String FRAGMENT_PREFIX = FRAGMENT_PARAMETER + "=";

  /** SC090: the query form is reported once per JVM. */
  private static final AtomicBoolean QUERY_FORM_REPORTED = new AtomicBoolean();

  /** Scope of the registration binding within the session. */
  static final String REGISTRATION_SCOPE = "enrolment-link";

  /** Test ID of the title. */
  public static final String TITLE_ID = "enrolment-title";
  /** Test ID of the line that names the account and the expiry. */
  public static final String INTRO_ID = "enrolment-intro";
  /** Test ID of the field the link is pasted into. */
  public static final String TF_LINK_ID = "enrolment-tf-link";
  /** Test ID of the button that checks a pasted link. */
  public static final String BTN_CHECK_ID = "enrolment-btn-check";
  /** Test ID of the password field. */
  public static final String PF_PASSWORD_ID = "enrolment-pf-password";
  /** Test ID of the button that redeems the link. */
  public static final String BTN_CONTINUE_ID = "enrolment-btn-continue";
  /** Test ID of the label field of a new key. */
  public static final String TF_LABEL_ID = "enrolment-tf-label";
  /** Test ID of the button that registers a key. */
  public static final String BTN_REGISTER_ID = "enrolment-btn-register";
  /** Test ID of the guidance to register the next key. */
  public static final String GUIDANCE_ID = "enrolment-guidance";
  /** Test ID of the button to the sign-in page. */
  public static final String BTN_SIGN_IN_ID = "enrolment-btn-sign-in";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "enrolment-message";

  /** Translation key of the title; fallback "Set up security keys". */
  public static final String KEY_TITLE = "jcustos.webauthn.enrolment.title";
  /** Translation key of the link field; fallback "Enrolment link or code". */
  public static final String KEY_LINK = "jcustos.webauthn.enrolment.link";
  /** Translation key of the check button; fallback "Check". */
  public static final String KEY_CHECK = "jcustos.webauthn.enrolment.check";
  /**
   * Translation key of the intro, parameters {0} the account, {1} the expiry; fallback "Set up
   * the security keys of {0}. The link is valid once, until {1}.".
   */
  public static final String KEY_INTRO = "jcustos.webauthn.enrolment.intro";
  /** Translation key of the password field; fallback "Your password". */
  public static final String KEY_PASSWORD = "jcustos.webauthn.enrolment.password";
  /** Translation key of the continue button; fallback "Continue". */
  public static final String KEY_CONTINUE = "jcustos.webauthn.enrolment.continue";
  /** Translation key of the label field; fallback "Name of the new key (optional)". */
  public static final String KEY_LABEL = "jcustos.webauthn.enrolment.label";
  /** Translation key of the register button; fallback "Register security key". */
  public static final String KEY_REGISTER = "jcustos.webauthn.enrolment.register";
  /**
   * Translation key after the redemption, parameter {0} the keys required; fallback "Register
   * {0} security key(s) now.".
   */
  public static final String KEY_REGISTER_NOW = "jcustos.webauthn.enrolment.register-now";
  /**
   * Translation key of the guidance, parameter {0} the keys still missing; fallback "The key was
   * registered. Register another security key now - a different one. {0} more required.".
   */
  public static final String KEY_NEXT = "jcustos.webauthn.enrolment.next";
  /**
   * Translation key when the keys are set up; fallback "Your security keys are set up. Sign in
   * with one of them.".
   */
  public static final String KEY_DONE = "jcustos.webauthn.enrolment.done";
  /** Translation key of the sign-in button; fallback "Sign in". */
  public static final String KEY_SIGN_IN = "jcustos.webauthn.enrolment.sign-in";
  /**
   * Translation key of a refused link; fallback "This enrolment link is not valid. Ask your
   * administrator for a new one.".
   */
  public static final String KEY_INVALID = "jcustos.webauthn.enrolment.invalid";
  /**
   * Translation key of a refused redemption; fallback "The link or the password was not
   * accepted.".
   */
  public static final String KEY_REJECTED = "jcustos.webauthn.enrolment.rejected";
  /** Translation key of a missing password; fallback "Enter your password.". */
  public static final String KEY_PASSWORD_REQUIRED =
      "jcustos.webauthn.enrolment.password-required";
  /**
   * Translation key of an expired redemption; fallback "The enrolment link has expired. Ask your
   * administrator for a new one.".
   */
  public static final String KEY_EXPIRED = "jcustos.webauthn.enrolment.expired";

  private static final String FALLBACK_TITLE = "Set up security keys";
  private static final String FALLBACK_LINK = "Enrolment link or code";
  private static final String FALLBACK_CHECK = "Check";
  private static final String FALLBACK_INTRO = "Set up the security keys of {0}. The link is "
      + "valid once, until {1}.";
  private static final String FALLBACK_PASSWORD = "Your password";
  private static final String FALLBACK_CONTINUE = "Continue";
  private static final String FALLBACK_LABEL = "Name of the new key (optional)";
  private static final String FALLBACK_REGISTER = "Register security key";
  private static final String FALLBACK_REGISTER_NOW = "Register {0} security key(s) now.";
  private static final String FALLBACK_NEXT = "The key was registered. Register another security "
      + "key now - a different one. {0} more required.";
  private static final String FALLBACK_DONE = "Your security keys are set up. Sign in with one "
      + "of them.";
  private static final String FALLBACK_SIGN_IN = "Sign in";
  private static final String FALLBACK_INVALID = "This enrolment link is not valid. Ask your "
      + "administrator for a new one.";
  private static final String FALLBACK_REJECTED = "The link or the password was not accepted.";
  private static final String FALLBACK_PASSWORD_REQUIRED = "Enter your password.";
  private static final String FALLBACK_EXPIRED = "The enrolment link has expired. Ask your "
      + "administrator for a new one.";

  /** Where the holder is. */
  private enum Stage { ENTER, CONFIRM, REGISTER, DONE }

  private final WebAuthnBridge bridge = new WebAuthnBridge();
  private final H2 title = new H2();
  private final Span intro = new Span();
  private final TextField linkField = new TextField();
  private final Button btnCheck = new Button();
  private final PasswordField passwordField = new PasswordField();
  private final Button btnContinue = new Button();
  private final TextField labelField = new TextField();
  private final Button btnRegister = new Button();
  private final Span guidance = new Span();
  private final Button btnSignIn = new Button();
  private final Span message = new Span();

  private transient SecretValue presented;
  /**
   * SC090: counts the requests for the fragment and the links entered; only the answer to the
   * latest request, with no link entered since, is accepted.
   */
  private long linkGeneration;
  private transient EnrolmentLinkPreview preview;
  private transient RedeemedEnrolment redeemed;
  private Stage stage = Stage.ENTER;
  private Text shownMessage;
  private Text shownGuidance;

  /** Assembles the view; the link is read in {@link #beforeEnter}. */
  protected EnrolmentLinkView() {
    title.setId(TITLE_ID);
    intro.setId(INTRO_ID);
    linkField.setId(TF_LINK_ID);
    btnCheck.setId(BTN_CHECK_ID);
    btnCheck.addClickListener(event -> {
      String typed = linkField.getValue();
      linkField.clear();
      accept(typed);
    });
    passwordField.setId(PF_PASSWORD_ID);
    btnContinue.setId(BTN_CONTINUE_ID);
    btnContinue.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnContinue.addClickListener(event -> redeem());
    labelField.setId(TF_LABEL_ID);
    labelField.setMaxLength(WebAuthnCredentialRecord.MAX_LABEL_LENGTH);
    btnRegister.setId(BTN_REGISTER_ID);
    btnRegister.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnRegister.addClickListener(event -> register());
    guidance.setId(GUIDANCE_ID);
    btnSignIn.setId(BTN_SIGN_IN_ID);
    btnSignIn.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnSignIn.addClickListener(event -> UI.getCurrent().navigate(loginNavigationTarget()));
    message.setId(MESSAGE_ID);

    HorizontalLayout enter = new HorizontalLayout(linkField, btnCheck);
    enter.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    HorizontalLayout confirm = new HorizontalLayout(passwordField, btnContinue);
    confirm.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    HorizontalLayout register = new HorizontalLayout(labelField, btnRegister);
    register.setDefaultVerticalComponentAlignment(FlexComponent.Alignment.BASELINE);
    VerticalLayout layout = getContent();
    layout.addClassName("enrolment-link-view");
    layout.add(title, intro, enter, confirm, register, guidance, btnSignIn, message, bridge);
    applyTexts();
    stage(Stage.ENTER);
  }

  // ---------------------------------------------------------------------------------------
  // hooks

  /** @return the redemption of the links; non-null */
  protected abstract EnrolmentLinkRedemption enrolmentLinkRedemption();

  /** @return the ceremony service, tenant and origin of the registrations; non-null */
  protected abstract SecurityKeyCeremonies securityKeyCeremonies();

  /**
   * The account service the page asks how many keys the account still needs and stores the
   * labels with. It is used for the account of the redeemed link only.
   *
   * @return the service; non-null
   */
  protected abstract SecurityKeyAccountService securityKeyAccounts();

  /** @return the sign-in page the holder goes to afterwards; non-null */
  protected abstract Class<? extends Component> loginNavigationTarget();

  /**
   * The name the authenticator shows for the account when a key is registered.
   *
   * @param subject the account of the link; non-null
   * @return the display name; the default is the subject id
   */
  protected String displayNameOf(SubjectId subject) {
    return subject.value();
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
  // link

  /**
   * The URL of an enrolment link in the fragment form (SC090):
   * {@code <routeUrl>#token=<token>}, the token URL-encoded. A browser sends the fragment
   * neither in the request line nor in a {@code Referer}, so the token reaches no access log on
   * the way. Hand the result out from {@code SecurityKeyAdministrationView.enrolmentUrlOf}.
   *
   * @param routeUrl the absolute URL of the application's {@link EnrolmentLinkView} route, such
   *                 as {@code https://login.example.org/enrolment}; non-blank, without a fragment
   * @param token    the plain link token; non-blank
   * @return the link
   * @throws IllegalArgumentException when {@code routeUrl} is blank or carries a fragment, or
   *                                  {@code token} is blank
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static String linkUrl(String routeUrl, String token) {
    Objects.requireNonNull(routeUrl, "routeUrl must not be null");
    Objects.requireNonNull(token, "token must not be null");
    if (routeUrl.isBlank()) {
      throw new IllegalArgumentException("routeUrl must not be blank");
    }
    if (routeUrl.indexOf('#') >= 0) {
      throw new IllegalArgumentException("routeUrl must not carry a fragment");
    }
    if (token.isBlank()) {
      throw new IllegalArgumentException("token must not be blank");
    }
    return routeUrl + "#" + FRAGMENT_PREFIX + URLEncoder.encode(token, StandardCharsets.UTF_8);
  }

  @Override
  @SuppressWarnings("removal")
  public void beforeEnter(BeforeEnterEvent event) {
    List<String> values = event.getLocation().getQueryParameters().getParameters()
        .getOrDefault(QUERY_PARAMETER, List.of());
    if (values.isEmpty() || values.getFirst() == null || values.getFirst().isBlank()) {
      // SC090: the link of the fragment form - read in the browser, which also removes it from
      // the address and the history; the token arrives in the body of the answer
      long read = ++linkGeneration;
      event.getUI().getPage().executeJs(READ_FRAGMENT_SCRIPT)
          .then(String.class, hash -> acceptFragment(read, hash));
      return;
    }
    if (QUERY_FORM_REPORTED.compareAndSet(false, true)) {
      logger().warn("enrolment link token arrived in the query string; it reaches access logs - "
          + "issue links in the fragment form (EnrolmentLinkView.linkUrl)");
    }
    // the token leaves the address bar and the history (not the access logs it has reached)
    event.getUI().getPage().getHistory().replaceState(null, event.getLocation().getPath());
    accept(values.getFirst());
  }

  /**
   * Accepts the fragment the browser answered (SC090): only {@code #token=<token>} with a
   * URL-encoded token of at most {@link #MAX_FRAGMENT_TOKEN_LENGTH} characters, and only when no
   * link was entered and no other navigation happened since the fragment was asked for; anything
   * else is ignored.
   *
   * @param read the generation of the request for the fragment
   * @param hash the fragment with its {@code #}, or empty
   */
  void acceptFragment(long read, String hash) {
    if (hash == null || read != linkGeneration) {
      return;
    }
    String fragment = hash.startsWith("#") ? hash.substring(1) : hash;
    if (!fragment.startsWith(FRAGMENT_PREFIX)) {
      return;
    }
    String encoded = fragment.substring(FRAGMENT_PREFIX.length());
    if (encoded.isEmpty() || encoded.length() > 3 * MAX_FRAGMENT_TOKEN_LENGTH
        || encoded.indexOf('&') >= 0 || encoded.indexOf('=') >= 0) {
      return;
    }
    String token;
    try {
      token = URLDecoder.decode(encoded, StandardCharsets.UTF_8);
    } catch (IllegalArgumentException malformed) {
      return;
    }
    if (token.isBlank() || token.length() > MAX_FRAGMENT_TOKEN_LENGTH) {
      return;
    }
    accept(token);
  }

  /** Test seam (SC090): forgets that the query form was reported. */
  static void resetQueryFormReport() {
    QUERY_FORM_REPORTED.set(false);
  }

  /**
   * Inspects a link the holder brought, as the check button does.
   *
   * @param token the link token; blank shows nothing
   */
  public void accept(String token) {
    // a link entered now supersedes a fragment still on its way (SC090)
    linkGeneration++;
    clearMessage();
    forgetLink();
    redeemed = null;
    if (token == null || token.isBlank()) {
      stage(Stage.ENTER);
      return;
    }
    presented = SecretValue.ofString(token.strip());
    Result<EnrolmentLinkPreview, EnrolmentRedemptionError> inspected;
    try {
      inspected = enrolmentLinkRedemption().inspect(securityKeyCeremonies().tenant(), presented,
          VaadinClientAddress.current().filter(address -> !address.isBlank()).orElse(null),
          sessionRef().orElse(null));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The enrolment link could not be checked: {}",
          serviceFailure.getClass().getName());
      inspected = Result.failure(new EnrolmentRedemptionError.Unavailable());
    }
    if (inspected instanceof Result.Failure<EnrolmentLinkPreview, EnrolmentRedemptionError> no) {
      forgetLink();
      stage(Stage.ENTER);
      react(no.error());
      return;
    }
    preview = inspected.getOrThrow();
    stage(Stage.CONFIRM);
  }

  private void redeem() {
    clearMessage();
    if (presented == null || preview == null) {
      stage(Stage.ENTER);
      return;
    }
    String typed = passwordField.getValue();
    passwordField.clear();
    Optional<SecretValue> password = typed == null || typed.isEmpty()
        ? Optional.empty()
        : Optional.of(SecretValue.ofString(typed));
    Result<RedeemedEnrolment, EnrolmentRedemptionError> outcome;
    try {
      outcome = enrolmentLinkRedemption().redeem(securityKeyCeremonies().tenant(), presented,
          password, VaadinClientAddress.current().filter(address -> !address.isBlank())
              .orElse(null), sessionRef().orElse(null));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The enrolment link could not be redeemed: {}",
          serviceFailure.getClass().getName());
      outcome = Result.failure(new EnrolmentRedemptionError.Unavailable());
    } finally {
      password.ifPresent(SecretValue::destroy);
    }
    if (outcome instanceof Result.Failure<RedeemedEnrolment, EnrolmentRedemptionError> no) {
      react(no.error());
      return;
    }
    forgetLink();
    redeemed = outcome.getOrThrow();
    stage(Stage.REGISTER);
    int needed = stillNeeded(0);
    shownGuidance = new Text(KEY_REGISTER_NOW, FALLBACK_REGISTER_NOW, needed);
    applyGuidance();
  }

  private void react(EnrolmentRedemptionError error) {
    switch (error) {
      case EnrolmentRedemptionError.Rejected ignored -> show(stage == Stage.CONFIRM
          ? new Text(KEY_REJECTED, FALLBACK_REJECTED)
          : new Text(KEY_INVALID, FALLBACK_INVALID));
      case EnrolmentRedemptionError.PasswordRequired ignored ->
          show(new Text(KEY_PASSWORD_REQUIRED, FALLBACK_PASSWORD_REQUIRED));
      case EnrolmentRedemptionError.Throttled ignored -> show(SecurityKeyMessages.THROTTLED);
      case EnrolmentRedemptionError.Unavailable ignored -> show(SecurityKeyMessages.UNAVAILABLE);
    }
  }

  // ---------------------------------------------------------------------------------------
  // registration

  /** Starts the registration of a key, as the register button does. */
  public void register() {
    clearMessage();
    if (redeemed == null) {
      stage(Stage.ENTER);
      return;
    }
    Result<CeremonyBinding, String> binding = securityKeyCeremonies().binding(REGISTRATION_SCOPE);
    if (binding instanceof Result.Failure<CeremonyBinding, String> failure) {
      logger().warn("A security key cannot be registered without a session: {}", failure.error());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    CeremonyBinding bindingOfCeremony = binding.getOrThrow();
    RedeemedEnrolment enrolment = redeemed;
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = securityKeyCeremonies().service().startRegistration(
          enrolment.registrationRequest(displayNameOf(enrolment.subject()), bindingOfCeremony));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The registration could not be started: {}",
          serviceFailure.getClass().getName());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refused) {
      registrationRefused(refused.error());
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    btnRegister.setEnabled(false);
    bridge.create(options.publicKeyOptionsJson(),
        outcome -> registered(enrolment, options, bindingOfCeremony, outcome));
  }

  private void registered(RedeemedEnrolment enrolment, CeremonyOptions options,
                          CeremonyBinding binding, WebAuthnClientOutcome outcome) {
    btnRegister.setEnabled(true);
    if (!(outcome instanceof WebAuthnClientOutcome.Credential credential)) {
      show(SecurityKeyMessages.of(outcome));
      return;
    }
    Result<WebAuthnCredentialRecord, CeremonyError> finished;
    try {
      finished = securityKeyCeremonies().service().finishRegistration(options.id(),
          credential.json(), binding);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The registration could not be finished: {}",
          serviceFailure.getClass().getName());
      show(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (finished instanceof Result.Failure<WebAuthnCredentialRecord, CeremonyError> refused) {
      registrationRefused(refused.error());
      return;
    }
    WebAuthnCredentialRecord key = finished.getOrThrow();
    storeLabel(enrolment, key);
    int needed = stillNeeded(1);
    if (needed > 0) {
      shownGuidance = new Text(KEY_NEXT, FALLBACK_NEXT, needed);
      applyGuidance();
      labelField.focus();
      return;
    }
    redeemed = null;
    stage(Stage.DONE);
    show(new Text(KEY_DONE, FALLBACK_DONE));
  }

  private void registrationRefused(CeremonyError error) {
    logger().info("The enrolment registration was refused: {}", error.code());
    switch (error) {
      case CeremonyError.EnrolmentLinkRejected ignored -> {
        redeemed = null;
        stage(Stage.ENTER);
        show(new Text(KEY_EXPIRED, FALLBACK_EXPIRED));
      }
      case CeremonyError.DuplicateCredential ignored ->
          show(SecurityKeyMessages.ALREADY_REGISTERED);
      default -> show(SecurityKeyMessages.of(error));
    }
  }

  private void storeLabel(RedeemedEnrolment enrolment, WebAuthnCredentialRecord key) {
    String typed = labelField.getValue();
    labelField.clear();
    if (typed == null || typed.isBlank()) {
      return;
    }
    try {
      Result<?, KeyChangeError> renamed = securityKeyAccounts().rename(enrolment.tenant(),
          enrolment.subject(), key.credentialId(), typed);
      if (renamed instanceof Result.Failure<?, KeyChangeError> refused) {
        logger().info("The label of the new key was not stored: {}", refused.error().code());
      }
    } catch (RuntimeException serviceFailure) {
      logger().warn("The label of the new key was not stored: {}",
          serviceFailure.getClass().getName());
    }
  }

  /**
   * How many keys the account still needs: the rule's missing keys, and at least one until a key
   * was registered on this page.
   */
  private int stillNeeded(int registeredNow) {
    int missing = 0;
    try {
      Result<AccountKeys, KeyChangeError> keys = securityKeyAccounts().myKeys(
          redeemed.tenant(), redeemed.subject());
      missing = keys.fold(AccountKeys::keysStillNeeded, refused -> 0);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The keys of the account could not be read: {}",
          serviceFailure.getClass().getName());
    }
    return registeredNow == 0 ? Math.max(1, missing) : missing;
  }

  // ---------------------------------------------------------------------------------------
  // rendering

  private void stage(Stage next) {
    stage = next;
    boolean enter = next == Stage.ENTER;
    boolean confirm = next == Stage.CONFIRM;
    boolean register = next == Stage.REGISTER;
    linkField.setVisible(enter);
    btnCheck.setVisible(enter);
    passwordField.setVisible(confirm && preview != null && preview.passwordRequired());
    btnContinue.setVisible(confirm);
    labelField.setVisible(register);
    btnRegister.setVisible(register);
    btnSignIn.setVisible(next == Stage.DONE);
    if (!register) {
      shownGuidance = null;
    }
    applyGuidance();
    applyIntro();
  }

  private void applyIntro() {
    boolean named = preview != null && (stage == Stage.CONFIRM || stage == Stage.REGISTER);
    intro.setVisible(named);
    intro.setText(named
        ? VaadinTranslations.tr(this, KEY_INTRO, FALLBACK_INTRO, preview.subject().value(),
        format(preview.expiresAt()))
        : "");
  }

  private void applyGuidance() {
    guidance.setText(shownGuidance == null ? "" : shownGuidance.render(this));
    guidance.setVisible(shownGuidance != null);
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
  }

  /** Destroys the presented token; after a redemption it is of no further use. */
  private void forgetLink() {
    SecurityKeyAdministrationView.destroyQuietly(presented);
    presented = null;
  }

  /** The reference of the HTTP session for the audit trail; never the raw session id. */
  private static Optional<String> sessionRef() {
    VaadinSession session = VaadinSession.getCurrent();
    if (session == null) {
      return Optional.empty();
    }
    try {
      WrappedSession wrapped = session.getSession();
      String id = wrapped == null ? null : wrapped.getId();
      return id == null || id.isBlank() ? Optional.empty() : Optional.of(SessionRef.of(id));
    } catch (RuntimeException invalidated) {
      return Optional.empty();
    }
  }

  private String format(Instant instant) {
    Locale locale = getLocale() == null ? Locale.ENGLISH : getLocale();
    return DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withLocale(locale)
        .withZone(displayZone())
        .format(instant);
  }

  private void applyTexts() {
    title.setText(VaadinTranslations.tr(this, KEY_TITLE, FALLBACK_TITLE));
    linkField.setLabel(VaadinTranslations.tr(this, KEY_LINK, FALLBACK_LINK));
    btnCheck.setText(VaadinTranslations.tr(this, KEY_CHECK, FALLBACK_CHECK));
    passwordField.setLabel(VaadinTranslations.tr(this, KEY_PASSWORD, FALLBACK_PASSWORD));
    btnContinue.setText(VaadinTranslations.tr(this, KEY_CONTINUE, FALLBACK_CONTINUE));
    labelField.setLabel(VaadinTranslations.tr(this, KEY_LABEL, FALLBACK_LABEL));
    btnRegister.setText(VaadinTranslations.tr(this, KEY_REGISTER, FALLBACK_REGISTER));
    btnSignIn.setText(VaadinTranslations.tr(this, KEY_SIGN_IN, FALLBACK_SIGN_IN));
    if (shownMessage != null) {
      message.setText(shownMessage.render(this));
    }
    applyGuidance();
    applyIntro();
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }

  /** A translatable text with its parameters, kept so that a locale change can render it again. */
  private record Text(String key, String fallback, Object... params) implements Serializable {

    String render(EnrolmentLinkView view) {
      return VaadinTranslations.tr(view, key, fallback, params);
    }
  }
}
