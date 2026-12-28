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
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.button.ButtonVariant;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Paragraph;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.notification.Notification;
import com.vaadin.flow.component.orderedlayout.FlexComponent;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.orderedlayout.VerticalLayout;
import com.vaadin.flow.component.radiobutton.RadioButtonGroup;
import com.vaadin.flow.i18n.LocaleChangeEvent;
import com.vaadin.flow.i18n.LocaleChangeObserver;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService;
import eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryRedemption;
import eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin.RecoveryCodeSecondFactor;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.totp.vaadin.TotpSecondFactor;

import java.io.Serial;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Scaffold of the view that completes a login with its second factor (00.86.00, S4a;
 * Architecture-WebAuthn 7.1, TOTP concept A.5). {@link LoginView} navigates here when
 * {@link LoginView#afterCredentialsVerified()} answered
 * {@link LoginContinuation.SecondFactorRequired}.
 *
 * <p>The view shows a title, a prompt, the choice of the factors the {@link PendingSecondFactor}
 * offers - security key, TOTP, recovery code; hidden when there is only one - the component of
 * the chosen factor ({@link #factorComponent(ProofMethod, PendingSecondFactor)}) and a cancel
 * button. It verifies nothing itself: the factor adapters of 00.86.00 (the security key in
 * {@code jCustos-webauthn-vaadin}, TOTP and recovery codes) supply the components, verify the
 * factor and call {@link #completeLogin(AuthenticationProof)} - or
 * {@link #reportFailedFactor(ProofMethod, String)} after a failed attempt. The recovery-code
 * and the TOTP components ship with this module: {@link #recoveryCodeComponent(RecoveryCodeService,
 * PendingSecondFactor)} and {@link #totpComponent(TotpVerificationService, PendingSecondFactor)};
 * the TOTP component offers a switch to the recovery code when the pending login offers one.
 *
 * <p><strong>One login per view (CWE-287, CWE-367).</strong> The view keeps the
 * {@link PendingSecondFactor} it read on entering and hands exactly that state to
 * {@link #factorComponent(ProofMethod, PendingSecondFactor)}, the adapters' input. Both
 * {@link #completeLogin(AuthenticationProof)} and {@link #reportFailedFactor(ProofMethod, String)}
 * pass it on to {@link SecondFactorLogin}: when another tab of the same session started a login
 * for another account meanwhile, the factor proved here is refused
 * ({@link SecondFactorLogin#PENDING_MISMATCH}) and binds nothing.
 *
 * <p><strong>Duties of the factor adapters.</strong> The failure count of a pending login
 * ({@link SecondFactorLogin#MAX_FAILURES}) starts again with every correct password, so it is
 * no per-account bound. An adapter consults the login-attempt policy of its sign-in path
 * ({@code SignInPathPolicies}, Architecture 5.9, 6.6; TOTP concept A.5) before it verifies a
 * factor, informs it after each attempt, and reports every failed attempt through
 * {@link #reportFailedFactor(ProofMethod, String)}, which publishes the audit event
 * {@code SecondFactorFailedAfterPassword} - the adapter does not publish it itself. An adapter
 * whose check has lasting or audited side effects - it uses the factor up (a recovery code, a
 * TOTP time step), advances a counter (a security key's sign count) or publishes an audit
 * event (a successful key sign-in) - calls {@link #confirmStillPending()} first, so that an
 * expired or replaced login consumes, changes and audits nothing (RF06; the security key since
 * 00.87.00, SC098).
 *
 * <p><strong>Without a pending login</strong> - none was started, it expired, it was created
 * under another session id, or a login completed meanwhile - the view forwards to
 * {@link #loginNavigationTarget()} before it renders anything.
 *
 * <p><strong>Routing.</strong> Applications subclass it with {@code @Route}. The route is
 * reached without a subject, like the login view: it carries no restriction annotation, and with
 * deny-by-default it is marked {@code @PublicRoute}. It grants nothing - the subject is bound
 * only by {@link SecondFactorLogin#complete}.
 *
 * <p><strong>Translations.</strong> Every text comes from the application's
 * {@code I18NProvider} through {@link VaadinTranslations}, with an English fallback, under the
 * keys {@link #KEY_TITLE}, {@link #KEY_PROMPT}, {@link #KEY_CHOICE}, {@link #KEY_SECURITY_KEY},
 * {@link #KEY_TOTP}, {@link #KEY_USE_RECOVERY_CODE}, {@link #KEY_NOT_AVAILABLE} and
 * {@link #KEY_CANCEL}. The texts follow {@code UI.setLocale}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public abstract class SecondFactorView
    extends Composite<VerticalLayout>
    implements BeforeEnterObserver, HasLogger {

  /** Test ID of the title. */
  public static final String TITLE_ID = "secondfactor-title";
  /** Test ID of the prompt. */
  public static final String PROMPT_ID = "secondfactor-prompt";
  /** Test ID of the factor choice. */
  public static final String RG_FACTOR_ID = "secondfactor-rg-factor";
  /** Test ID of the container that holds the component of the chosen factor. */
  public static final String FACTOR_CONTAINER_ID = "secondfactor-factor";
  /** Test ID of the text shown for a factor without a component. */
  public static final String NOT_AVAILABLE_ID = "secondfactor-not-available";
  /** Test ID of the cancel button. */
  public static final String BTN_CANCEL_ID = "secondfactor-btn-cancel";

  /**
   * Code passed to {@link #reactOnSecondFactorRefused(String)} when
   * {@link #refreshBoundSubject()} refused the completed login (SC020).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SUBJECT_REFRESH_REFUSED = "second-factor/subject-refresh-refused";

  /**
   * Reason of the {@code SessionInvalidated} event when {@link #refreshBoundSubject()} refused
   * the completed login (SC020).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REASON_REFRESH_REFUSED = "SubjectRefreshRefused";

  /** Translation key of the title; fallback "Second factor". */
  public static final String KEY_TITLE = "jcustos.webauthn.second-factor.title";
  /** Translation key of the prompt; fallback "Confirm your sign-in with a second factor.". */
  public static final String KEY_PROMPT = "jcustos.webauthn.second-factor.prompt";
  /** Translation key of the label of the factor choice; fallback "Method". */
  public static final String KEY_CHOICE = "jcustos.webauthn.second-factor.choice";
  /** Translation key of the security-key choice; fallback "Security key". */
  public static final String KEY_SECURITY_KEY = "jcustos.webauthn.second-factor.security-key";
  /** Translation key of the TOTP choice; fallback "Authenticator app (TOTP)". */
  public static final String KEY_TOTP = "jcustos.webauthn.second-factor.totp";
  /** Translation key of the recovery-code choice; fallback "Use a recovery code". */
  public static final String KEY_USE_RECOVERY_CODE =
      "jcustos.webauthn.second-factor.use-recovery-code";
  /**
   * Translation key of the text for a factor this application offers no component for; fallback
   * "This method is not available here.".
   */
  public static final String KEY_NOT_AVAILABLE = "jcustos.webauthn.second-factor.not-available";
  /** Translation key of the cancel button; fallback "Cancel". */
  public static final String KEY_CANCEL = "jcustos.webauthn.second-factor.cancel";

  private static final String FALLBACK_TITLE = "Second factor";
  private static final String FALLBACK_PROMPT = "Confirm your sign-in with a second factor.";
  private static final String FALLBACK_CHOICE = "Method";
  private static final String FALLBACK_SECURITY_KEY = "Security key";
  private static final String FALLBACK_TOTP = "Authenticator app (TOTP)";
  private static final String FALLBACK_USE_RECOVERY_CODE = "Use a recovery code";
  private static final String FALLBACK_NOT_AVAILABLE = "This method is not available here.";
  private static final String FALLBACK_CANCEL = "Cancel";

  private final H2 title = new H2();
  private final Paragraph prompt = new Paragraph();
  private final RadioButtonGroup<ProofMethod> choice = new RadioButtonGroup<>();
  private final Div factorContainer = new Div();
  private final Button btnCancel = new Button();

  private PendingSecondFactor pending;

  /** Assembles the layout; the content follows on entering the view. */
  protected SecondFactorView() {
    title.setId(TITLE_ID);
    prompt.setId(PROMPT_ID);
    choice.setId(RG_FACTOR_ID);
    choice.setItemLabelGenerator(this::labelOf);
    choice.setVisible(false);
    choice.addValueChangeListener(event -> showFactor(event.getValue()));
    factorContainer.setId(FACTOR_CONTAINER_ID);
    factorContainer.setWidthFull();
    btnCancel.setId(BTN_CANCEL_ID);
    btnCancel.addThemeVariants(ButtonVariant.LUMO_TERTIARY);
    btnCancel.addClickListener(event -> cancel());

    final VerticalLayout wrapper = getContent();
    wrapper.addClassName("second-factor-view");
    wrapper.setSizeFull();
    wrapper.setDefaultHorizontalComponentAlignment(FlexComponent.Alignment.CENTER);
    wrapper.setJustifyContentMode(FlexComponent.JustifyContentMode.CENTER);
    wrapper.add(new SecondFactorCard());
    applyTexts();
  }

  /**
   * Shows the pending login, or forwards to {@link #loginNavigationTarget()} when there is
   * none.
   *
   * @param event the navigation event; non-null
   */
  @Override
  public void beforeEnter(BeforeEnterEvent event) {
    Optional<PendingSecondFactor> current = SecondFactorLogin.pending();
    if (current.isEmpty()) {
      pending = null;
      event.forwardTo(loginNavigationTarget());
      return;
    }
    pending = current.get();
    List<ProofMethod> offered = List.copyOf(pending.factors());
    // setItems clears the value, so setting the first factor always shows its component
    choice.setItems(offered);
    choice.setVisible(offered.size() > 1);
    choice.setValue(offered.getFirst());
  }

  /**
   * The pending login this view shows.
   *
   * @return the state read on entering the view; empty before that or without one
   */
  public Optional<PendingSecondFactor> pendingLogin() {
    return Optional.ofNullable(pending);
  }

  /**
   * The factor shown at the moment.
   *
   * @return the chosen factor; empty before the view was entered
   */
  public Optional<ProofMethod> selectedFactor() {
    return Optional.ofNullable(choice.getValue());
  }

  /**
   * Switches to another offered factor, as the choice does.
   *
   * @param factor the factor; non-null, offered by the pending login
   * @throws IllegalArgumentException when the pending login does not offer it
   */
  public void selectFactor(ProofMethod factor) {
    Objects.requireNonNull(factor, "factor must not be null");
    if (pending == null || !pending.offers(factor)) {
      throw new IllegalArgumentException(factor + " is not offered by the pending login");
    }
    choice.setValue(factor);
  }

  /**
   * The component that lets the user prove {@code factor} - for instance the security-key
   * button of {@code jCustos-webauthn-vaadin} or a TOTP field. The default offers none; the
   * view then shows {@link #KEY_NOT_AVAILABLE}.
   *
   * @param factor  the chosen factor; one of the pending login's factors
   * @param pending the pending login; non-null. The component verifies the factor against
   *                this account only - for a security key the challenge is bound to this
   *                state - and leaves completion and failures to
   *                {@link #completeLogin(AuthenticationProof)} and
   *                {@link #reportFailedFactor(ProofMethod, String)}
   * @return the component, or empty when this application offers none for the factor
   */
  protected Optional<Component> factorComponent(ProofMethod factor, PendingSecondFactor pending) {
    return Optional.empty();
  }

  /**
   * The component of the recovery-code factor (S8): a field and a confirm button that redeem
   * the code for the account of {@code pending} through {@code service}, complete the login with
   * the {@link ProofMethod#RECOVERY_CODE} proof and report a refused code through
   * {@link #reportFailedFactor(ProofMethod, String)}. Return it from
   * {@link #factorComponent(ProofMethod, PendingSecondFactor)} for
   * {@link ProofMethod#RECOVERY_CODE}:
   *
   * <pre>{@code
   * case RECOVERY_CODE -> Optional.of(recoveryCodeComponent(recoveryCodes, pending));
   * }</pre>
   *
   * @param service the recovery-code service; non-null
   * @param pending the pending login {@code factorComponent} received; non-null
   * @return the component
   * @since 00.86.00
   */
  protected final Component recoveryCodeComponent(RecoveryCodeService service,
                                                  PendingSecondFactor pending) {
    return new RecoveryCodeSecondFactor(service, pending, this::completeLogin,
        this::reportFailedFactor, this::onRecoveryCodeRedeemed, this::confirmStillPending);
  }

  /**
   * The component of the TOTP factor (T4): a field for the code of the authenticator app and a
   * confirm button that check the code for the account of {@code pending} through
   * {@code service}, complete the login with the {@link ProofMethod#TOTP} proof and report a
   * refused code - a wrong one or a replay - through
   * {@link #reportFailedFactor(ProofMethod, String)}. When the pending login offers
   * {@link ProofMethod#RECOVERY_CODE} as well, a button switches to it
   * ({@link #selectFactor(ProofMethod)}). Return it from
   * {@link #factorComponent(ProofMethod, PendingSecondFactor)} for {@link ProofMethod#TOTP}:
   *
   * <pre>{@code
   * case TOTP -> Optional.of(totpComponent(totpVerification, pending));
   * }</pre>
   *
   * @param service the TOTP verification service; non-null
   * @param pending the pending login {@code factorComponent} received; non-null
   * @return the component
   * @since 00.86.00
   */
  protected final Component totpComponent(TotpVerificationService service,
                                          PendingSecondFactor pending) {
    return new TotpSecondFactor(service, pending, this::completeLogin, this::reportFailedFactor,
        this::selectFactor, this::confirmStillPending);
  }

  /**
   * Called after a recovery code was redeemed and before the login completes (Architecture
   * 5.7) - for instance to remember that the application should lead the holder to the key
   * management after {@link #navigateToApp()}. The default shows a notification when fewer than
   * {@link RecoveryRedemption#LOW_THRESHOLD} codes are left
   * ({@link RecoveryCodeSecondFactor#KEY_RUNNING_LOW}).
   *
   * @param redemption the redemption; non-null
   * @since 00.86.00
   */
  protected void onRecoveryCodeRedeemed(RecoveryRedemption redemption) {
    if (redemption.runningLow()) {
      Notification.show(VaadinTranslations.tr(this, RecoveryCodeSecondFactor.KEY_RUNNING_LOW,
          RecoveryCodeSecondFactor.FALLBACK_RUNNING_LOW, redemption.remaining()));
    }
  }

  /**
   * Completes the login with a verified second factor through
   * {@link SecondFactorLogin#complete}, for the pending login this view shows: on success
   * {@link #onRememberMe(SubjectId)} when the user asked to be remembered on the login form, then
   * {@link #navigateToApp()}; otherwise {@link #reactOnSecondFactorRefused(String)}. Call it
   * only after the factor was verified against the account of the state that
   * {@link #factorComponent(ProofMethod, PendingSecondFactor)} received.
   *
   * @param proof the verified proof; non-null
   * @return the result of {@link SecondFactorLogin#complete}; {@link SecondFactorLogin#NOT_PENDING}
   *         when the view shows no pending login
   */
  protected final Result<PendingSecondFactor, String> completeLogin(AuthenticationProof proof) {
    Objects.requireNonNull(proof, "proof must not be null");
    PendingSecondFactor shown = pending;
    pending = null;
    // ER44: read before complete() takes the state; it counts only if complete() succeeds
    boolean rememberMeRequested = shown != null && SecondFactorLogin.rememberMeRequested(shown);
    Result<PendingSecondFactor, String> completed = shown == null
        ? Result.failure(SecondFactorLogin.NOT_PENDING)
        : SecondFactorLogin.complete(shown, proof, this::onSessionRotated);
    if (completed.isSuccess()) {
      logger().info("Login was completed with its second factor");
      if (!refreshAfterCompletion()) {
        // SC020: the application could not establish the current state of the subject
        VaadinSessionRevocation.endCurrentSession(REASON_REFRESH_REFUSED);
        react(SUBJECT_REFRESH_REFUSED);
        return Result.failure(SUBJECT_REFRESH_REFUSED);
      }
      if (rememberMeRequested) {
        LoginView.runRememberMeHook(completed.getOrThrow().subject(), this::onRememberMe);
      }
      navigateToApp();
    } else {
      String code = completed.fold(ignored -> SecondFactorLogin.NOT_PENDING, failure -> failure);
      logger().warn("The second factor did not complete the login: {}", code);
      react(code);
    }
    return completed;
  }

  /**
   * Confirms, before a factor is checked, that the pending login this view shows is still the
   * live pending login of the session ({@link SecondFactorLogin#stillPending(PendingSecondFactor)}).
   * A factor whose check has lasting or audited side effects - it uses the factor up (a
   * recovery code, a TOTP time step), advances a security key's sign count or audits a
   * successful key sign-in - must not be checked for a login that can no longer complete (RF06
   * of 00.86.00, SC098 of 00.87.00). When the login expired or is
   * gone, the view drops it and calls {@link #reactOnSecondFactorRefused(String)} with
   * {@link SecondFactorLogin#NOT_PENDING} (or {@link SecondFactorLogin#NO_SESSION}); when
   * another tab replaced it, the session's pending login is dropped as by
   * {@link #completeLogin(AuthenticationProof)} and the code is
   * {@link SecondFactorLogin#PENDING_MISMATCH}. The adapter then checks nothing. The
   * recovery-code, the TOTP and the security-key components call it (the security key before
   * the ceremony starts and before its answer is checked); an adapter of the application
   * whose check has such side effects has to do the same.
   *
   * @return {@code true} when the login is still pending and the factor may be checked
   * @since 00.86.00
   */
  protected final boolean confirmStillPending() {
    Result<PendingSecondFactor, String> current = pending == null
        ? Result.failure(SecondFactorLogin.NOT_PENDING)
        : SecondFactorLogin.stillPending(pending);
    if (current.isSuccess()) {
      return true;
    }
    pending = null;
    String code = current.fold(ignored -> SecondFactorLogin.NOT_PENDING, failure -> failure);
    logger().info("The pending login is no longer valid; the factor is not checked: {}", code);
    react(code);
    return false;
  }

  /**
   * Counts a failed attempt against the pending login this view shows and audits it
   * ({@link SecondFactorLogin#recordFailure(PendingSecondFactor, ProofMethod, String)}, which
   * publishes {@code SecondFactorFailedAfterPassword}). When the login is dropped -
   * {@link SecondFactorLogin#MAX_FAILURES} reached, expired, or replaced by another login -
   * {@link #reactOnSecondFactorRefused(String)} is called.
   *
   * @param factor      the factor that failed; non-null, a second factor
   * @param failureCode the stable code of the refusal, such as {@code totp/code-invalid};
   *                    non-null
   * @return the result of {@link SecondFactorLogin#recordFailure}; {@link SecondFactorLogin#NOT_PENDING}
   *         when the view shows no pending login
   * @throws IllegalArgumentException when {@code factor} is no second factor or
   *                                  {@code failureCode} is no stable code
   */
  protected final Result<PendingSecondFactor, String> reportFailedFactor(ProofMethod factor,
                                                                         String failureCode) {
    Result<PendingSecondFactor, String> counted = pending == null
        ? Result.failure(SecondFactorLogin.NOT_PENDING)
        : SecondFactorLogin.recordFailure(pending, factor, failureCode);
    if (counted.isSuccess()) {
      pending = counted.getOrThrow();
    } else {
      pending = null;
      react(counted.fold(ignored -> SecondFactorLogin.NOT_PENDING, failure -> failure));
    }
    return counted;
  }

  /** Asks {@link #refreshBoundSubject()}; an exception counts as {@code false} (fail closed). */
  private boolean refreshAfterCompletion() {
    try {
      return refreshBoundSubject();
    } catch (RuntimeException refreshFailure) {
      logger().warn("refreshBoundSubject failed with {}; the session is ended",
          refreshFailure.getClass().getName());
      return false;
    }
  }

  /**
   * Called once after the second factor completed the login - session id rotated, proofs
   * recorded - and before {@link #onRememberMe(SubjectId)} and {@link #navigateToApp()} (SC020,
   * CWE-613). The subject bound now is the object the password step bound, up to
   * {@link SecondFactorLogin#MAX_TIMEOUT} earlier. An application whose subject object carries
   * roles or other account state - an {@code AuthorizationService} that reads the roles from the
   * object - reloads it here and binds the fresh one, as the demo {@code MyLoginView} of
   * {@code demo-jcustos-vaadin-hardening} does after a login without a second factor (SB40).
   * Answer {@code false} when the account can no longer sign in; the session is then ended
   * ({@code SessionInvalidated} with {@value #REASON_REFRESH_REFUSED}) and
   * {@link #reactOnSecondFactorRefused(String)} receives {@value #SUBJECT_REFRESH_REFUSED}. An
   * exception counts as {@code false}.
   * <p>
   * The hook does not replace the version check of {@link SecondFactorLogin#complete}: that one
   * also refuses a login whose password was changed meanwhile, which a reloaded subject object
   * does not show. The default does nothing and answers {@code true}.
   *
   * @return {@code true} to let the login go on
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  protected boolean refreshBoundSubject() {
    return true;
  }

  /** Drops the pending login and returns to the login view. */
  private void cancel() {
    SecondFactorLogin.abandon();
    pending = null;
    navigateToLogin();
  }

  private void react(String code) {
    try {
      reactOnSecondFactorRefused(code);
    } catch (RuntimeException reactionFailure) {
      // the session may have been ended; a reaction that cannot render must not turn the
      // refusal into an error page
      logger().warn("reactOnSecondFactorRefused failed: {}",
          reactionFailure.getClass().getName());
    }
  }

  /**
   * Called when the second factor did not complete the login, with the code of
   * {@link SecondFactorLogin}: {@link SecondFactorLogin#NOT_PENDING},
   * {@link SecondFactorLogin#PENDING_MISMATCH}, {@link SecondFactorLogin#FACTOR_NOT_OFFERED}, {@link SecondFactorLogin#BINDING_FAILED},
   * {@link SecondFactorLogin#ROTATION_FAILED} (the session has been ended),
   * {@link SecondFactorLogin#SNAPSHOT_CAPTURE_FAILED} (the session has been ended; since 00.87.00),
   * {@link SecondFactorLogin#TOO_MANY_FAILURES}, {@link SecondFactorLogin#CREDENTIAL_CHANGED} (the
   * password, the lock state or the roles of the account changed after the password step;
   * since 00.87.00), {@link SecondFactorLogin#VERSION_UNAVAILABLE} (since 00.87.00), or
   * {@link #SUBJECT_REFRESH_REFUSED} (the session has been ended; since 00.87.00). No subject is
   * bound. The default returns to the login view.
   *
   * @param code the code; non-null
   */
  protected void reactOnSecondFactorRefused(String code) {
    navigateToLogin();
  }

  /**
   * Called once when a login whose user ticked the remember-me checkbox of the login form
   * ({@link LoginView#rememberMe()}) has been completed by its second factor (ER44): after the
   * session id rotated and both proofs were recorded, right before {@link #navigateToApp()}. It
   * is never called after the password step alone, nor for a factor that failed, a login that
   * expired or one replaced by another tab. A view whose login form offers remember-me
   * ({@link LoginView#offerRememberMe()}) implements it as {@link LoginView#onRememberMe(SubjectId)}
   * does - typically both delegate to the same code. An exception is logged with its class only
   * and does not undo the login. The default does nothing.
   *
   * @param subjectId the subject of the completed login ({@link PendingSecondFactor#subject()});
   *                  non-null
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  protected void onRememberMe(SubjectId subjectId) {
    // default: remember-me is not wired
  }

  /**
   * Called once after the session id rotated when the second factor completed the login, as
   * {@link LoginView#onSessionRotated(String, String)} is for a login without one. The default
   * does nothing.
   *
   * @param previousSessionId the id before the rotation; may be {@code null}
   * @param currentSessionId  the surviving id
   */
  protected void onSessionRotated(String previousSessionId, String currentSessionId) {
    // default: nothing to re-key
  }

  /**
   * The login view this view returns to: without a pending login, after cancel, and by default
   * after a refusal.
   *
   * @return the route class of the login view
   */
  protected abstract Class<? extends Component> loginNavigationTarget();

  /**
   * Called after the second factor completed the login. Implementations typically navigate to
   * the main application view, as {@link LoginView#navigateToApp()} does.
   */
  public abstract void navigateToApp();

  private void navigateToLogin() {
    getUI().orElseGet(UI::getCurrent).navigate(loginNavigationTarget());
  }

  private void showFactor(ProofMethod factor) {
    factorContainer.removeAll();
    if (factor == null || pending == null) {
      return;
    }
    Optional<Component> component;
    try {
      component = Objects.requireNonNullElse(factorComponent(factor, pending), Optional.empty());
    } catch (RuntimeException componentFailure) {
      logger().warn("The component of the second factor {} could not be created: {}", factor,
          componentFailure.getClass().getName());
      component = Optional.empty();
    }
    if (component.isPresent()) {
      factorContainer.add(component.get());
    } else {
      Span notAvailable = new Span(
          VaadinTranslations.tr(this, KEY_NOT_AVAILABLE, FALLBACK_NOT_AVAILABLE));
      notAvailable.setId(NOT_AVAILABLE_ID);
      factorContainer.add(notAvailable);
    }
  }

  private String labelOf(ProofMethod factor) {
    return switch (factor) {
      case SECURITY_KEY -> VaadinTranslations.tr(this, KEY_SECURITY_KEY, FALLBACK_SECURITY_KEY);
      case TOTP -> VaadinTranslations.tr(this, KEY_TOTP, FALLBACK_TOTP);
      case RECOVERY_CODE ->
          VaadinTranslations.tr(this, KEY_USE_RECOVERY_CODE, FALLBACK_USE_RECOVERY_CODE);
      default -> factor.name();
    };
  }

  private void applyTexts() {
    title.setText(VaadinTranslations.tr(this, KEY_TITLE, FALLBACK_TITLE));
    prompt.setText(VaadinTranslations.tr(this, KEY_PROMPT, FALLBACK_PROMPT));
    choice.setLabel(VaadinTranslations.tr(this, KEY_CHOICE, FALLBACK_CHOICE));
    // the generator reads the locale again
    choice.setItemLabelGenerator(this::labelOf);
    btnCancel.setText(VaadinTranslations.tr(this, KEY_CANCEL, FALLBACK_CANCEL));
    factorContainer.getChildren()
        .filter(child -> child.getId().filter(NOT_AVAILABLE_ID::equals).isPresent())
        .forEach(child -> ((Span) child).setText(
            VaadinTranslations.tr(this, KEY_NOT_AVAILABLE, FALLBACK_NOT_AVAILABLE)));
  }

  /**
   * The card of the view. It observes the locale on behalf of the view, so the view's own type
   * does not gain {@link LocaleChangeObserver}.
   */
  private final class SecondFactorCard extends VerticalLayout implements LocaleChangeObserver {

    @Serial
    private static final long serialVersionUID = 1L;

    private SecondFactorCard() {
      super(title, prompt, choice, factorContainer,
          new HorizontalLayout(btnCancel));
      addClassName("second-factor-card");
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
}
