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
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.ProofMethod;
import eu.jsentinel.jcustos.authorization.PendingSecondFactor;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.AuthenticationRequest;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyOptions;
import eu.jsentinel.jcustos.credential.webauthn.VerifiedAssertion;
import eu.jsentinel.jcustos.i18n.vaadin.VaadinTranslations;

import java.io.Serial;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * The security key as second factor of the sign-in (00.86.00, S4b; Architecture 5.2, 7.1): a
 * button that asks the browser for an assertion of the account whose password was verified.
 * {@code SecondFactorView} shows it for {@link ProofMethod#SECURITY_KEY}, for example through
 * {@link SecurityKeySecondFactorView}.
 *
 * <ol>
 *   <li>The button starts a {@link AuthenticationRequest.SecondFactor} ceremony for the
 *       account of the {@link PendingSecondFactor} the view showed - never another one. The
 *       challenge is bound to the HTTP session id, the UI and the pending login
 *       ({@link SecurityKeyCeremonies#binding(String)}).</li>
 *   <li>The {@link WebAuthnBridge} runs {@code navigator.credentials.get()}; its answer goes to
 *       {@code finishAuthentication} of the ceremony service, which verifies it and runs the
 *       security-key path of the sign-in path policies (lockout, account gate).</li>
 *   <li>Verified: the login completes with the {@link VerifiedAssertion#toProof() proof} of the
 *       key through the view's {@code completeLogin} - the subject is bound and the session id
 *       rotated only now.</li>
 *   <li>A refused key: one generic message ({@link SecurityKeyMessages#REJECTED}), and the
 *       failure is reported to the pending login through the view's
 *       {@code reportFailedFactor} with the precise code, which publishes
 *       {@code SecondFactorFailedAfterPassword}. A lockout, a store that is down, an expired
 *       challenge or a cancelled dialog show their message and count nothing against the
 *       pending login.</li>
 * </ol>
 *
 * <p><strong>Translations.</strong> {@link #KEY_USE_KEY} and the keys of
 * {@link SecurityKeyMessages}, through {@link VaadinTranslations}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public class SecurityKeySecondFactor extends Composite<VerticalLayout>
    implements LocaleChangeObserver, HasLogger {

  @Serial
  private static final long serialVersionUID = 1L;

  /** Test ID of the button. */
  public static final String BTN_USE_KEY_ID = "security-key-second-factor-btn-use";
  /** Test ID of the message line. */
  public static final String MESSAGE_ID = "security-key-second-factor-message";

  /** Translation key of the button; fallback "Use security key". */
  public static final String KEY_USE_KEY = "jcustos.webauthn.second-factor.use-key";
  private static final String FALLBACK_USE_KEY = "Use security key";

  private final transient SecurityKeyCeremonies ceremonies;
  private final transient PendingSecondFactor pending;
  private final transient Function<AuthenticationProof, ?> complete;
  private final transient BiFunction<ProofMethod, String, ?> reportFailure;
  private final WebAuthnBridge bridge = new WebAuthnBridge();
  private final Button btnUseKey = new Button();
  private final Span message = new Span();
  private SecurityKeyMessages shown;

  /**
   * The factor for one pending login.
   *
   * @param ceremonies    the ceremony service, tenant and origin; non-null
   * @param pending       the pending login the view shows; non-null
   * @param complete      completes the login with the proof - the view's
   *                      {@code completeLogin}; non-null
   * @param reportFailure reports a refused key - the view's {@code reportFailedFactor};
   *                      non-null
   */
  public SecurityKeySecondFactor(SecurityKeyCeremonies ceremonies, PendingSecondFactor pending,
                                 Function<AuthenticationProof, ?> complete,
                                 BiFunction<ProofMethod, String, ?> reportFailure) {
    this.ceremonies = Objects.requireNonNull(ceremonies, "ceremonies must not be null");
    this.pending = Objects.requireNonNull(pending, "pending must not be null");
    this.complete = Objects.requireNonNull(complete, "complete must not be null");
    this.reportFailure = Objects.requireNonNull(reportFailure, "reportFailure must not be null");
    btnUseKey.setId(BTN_USE_KEY_ID);
    btnUseKey.addThemeVariants(ButtonVariant.LUMO_PRIMARY);
    btnUseKey.setDisableOnClick(true);
    btnUseKey.addClickListener(event -> start());
    message.setId(MESSAGE_ID);
    message.setVisible(false);
    VerticalLayout layout = getContent();
    layout.addClassName("security-key-second-factor");
    layout.setPadding(false);
    layout.add(btnUseKey, message, bridge);
    applyTexts();
  }

  /** Starts the ceremony, as the button does. */
  public void start() {
    message.setVisible(false);
    Result<CeremonyBinding, String> bound = ceremonies.binding(pending.loginId());
    if (bound instanceof Result.Failure<CeremonyBinding, String> failure) {
      logger().warn("The security key cannot be used without a session: {}", failure.error());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    CeremonyBinding binding = bound.getOrThrow();
    Result<CeremonyOptions, CeremonyError> started;
    try {
      started = ceremonies.service().startAuthentication(
          new AuthenticationRequest.SecondFactor(pending.tenant(), pending.subject(), binding));
    } catch (RuntimeException serviceFailure) {
      logger().warn("The security-key ceremony could not be started: {}",
          serviceFailure.getClass().getName());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (started instanceof Result.Failure<CeremonyOptions, CeremonyError> refused) {
      logger().info("The security-key ceremony was not started: {}", refused.error().code());
      finished(refused.error() instanceof CeremonyError.CredentialUnknown
          ? SecurityKeyMessages.NOT_REGISTERED
          : SecurityKeyMessages.of(refused.error()));
      return;
    }
    CeremonyOptions options = started.getOrThrow();
    bridge.get(options.publicKeyOptionsJson(), outcome -> answered(options, binding, outcome));
  }

  private void answered(CeremonyOptions options, CeremonyBinding binding,
                        WebAuthnClientOutcome outcome) {
    if (!(outcome instanceof WebAuthnClientOutcome.Credential credential)) {
      logger().info("The browser answered the security-key ceremony without a key: {}", outcome);
      finished(SecurityKeyMessages.of(outcome));
      return;
    }
    Result<VerifiedAssertion, CeremonyError> verified;
    try {
      verified = ceremonies.service().finishAuthentication(options.id(), credential.json(),
          binding);
    } catch (RuntimeException serviceFailure) {
      logger().warn("The security key could not be checked: {}",
          serviceFailure.getClass().getName());
      finished(SecurityKeyMessages.UNAVAILABLE);
      return;
    }
    if (verified instanceof Result.Failure<VerifiedAssertion, CeremonyError> refused) {
      CeremonyError error = refused.error();
      finished(SecurityKeyMessages.of(error));
      if (SecurityKeyMessages.countsAsFailedFactor(error)) {
        reportFailure.apply(ProofMethod.SECURITY_KEY, error.code());
      }
      return;
    }
    VerifiedAssertion assertion = verified.getOrThrow();
    if (!assertion.tenant().equals(pending.tenant())
        || !assertion.subject().equals(pending.subject())) {
      // CWE-287: the service verified a key of another account; never complete with it
      logger().warn("A security key of another account answered the second factor; refused");
      finished(SecurityKeyMessages.REJECTED);
      reportFailure.apply(ProofMethod.SECURITY_KEY, "webauthn/credential-unknown");
      return;
    }
    complete.apply(assertion.toProof());
  }

  private void finished(SecurityKeyMessages messages) {
    shown = messages;
    message.setText(VaadinTranslations.tr(this, messages.key(), messages.fallback()));
    message.setVisible(true);
    btnUseKey.setEnabled(true);
  }

  private void applyTexts() {
    btnUseKey.setText(VaadinTranslations.tr(this, KEY_USE_KEY, FALLBACK_USE_KEY));
    if (shown != null) {
      message.setText(VaadinTranslations.tr(this, shown.key(), shown.fallback()));
    }
  }

  @Override
  public void localeChange(LocaleChangeEvent event) {
    applyTexts();
  }
}
