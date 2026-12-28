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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;

import java.util.Objects;

/**
 * The messages the security-key components show, as translation key and English fallback
 * (00.86.00, S4b; Architecture 6.7, 7.1). Every text goes through
 * {@code VaadinTranslations.tr(...)}; the German texts are listed in
 * {@code docs/dx/5-minute-setup-vaadin.md} of the repository.
 *
 * <p>Towards the user every refused assertion is one message, {@link #REJECTED}: the precise
 * reason stays in the audit trail and never tells whether a key or an account exists
 * (Architecture 6.7).</p>
 *
 * @param key      the translation key; non-blank
 * @param fallback the English text without a translation; non-blank
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyMessages(String key, String fallback) {

  /** The user cancelled the dialog of the browser, or it timed out. */
  public static final SecurityKeyMessages CANCELLED = new SecurityKeyMessages(
      "jcustos.webauthn.error.cancelled", "The confirmation with the security key was cancelled.");
  /** Any refused assertion or registration. */
  public static final SecurityKeyMessages REJECTED = new SecurityKeyMessages(
      "jcustos.webauthn.error.rejected", "The security key was not accepted.");
  /** The account has no security key it may use here (after the password only). */
  public static final SecurityKeyMessages NOT_REGISTERED = new SecurityKeyMessages(
      "jcustos.webauthn.error.not-registered", "No usable security key is registered.");
  /** The browser has no WebAuthn. */
  public static final SecurityKeyMessages UNSUPPORTED = new SecurityKeyMessages(
      "jcustos.webauthn.error.unsupported", "This browser does not support security keys.");
  /** The page is no secure context. */
  public static final SecurityKeyMessages INSECURE_CONTEXT = new SecurityKeyMessages(
      "jcustos.webauthn.error.insecure-context",
      "Security keys need a secure connection (HTTPS).");
  /** The authenticator already holds a key of this account. */
  public static final SecurityKeyMessages ALREADY_REGISTERED = new SecurityKeyMessages(
      "jcustos.webauthn.error.already-registered",
      "This security key is already registered.");
  /** The security-key path is locked for now. */
  public static final SecurityKeyMessages THROTTLED = new SecurityKeyMessages(
      "jcustos.webauthn.error.throttled", "Too many attempts. Please try again later.");
  /** The challenge expired or belongs to another page; the user starts again. */
  public static final SecurityKeyMessages EXPIRED = new SecurityKeyMessages(
      "jcustos.webauthn.error.expired", "The confirmation took too long. Please try again.");
  /**
   * The pending login of the second factor is no longer the live one - expired, or replaced by
   * another sign-in of the session - so the key is not checked (SC098, decision SC098-D1): the
   * text of the TOTP and the recovery-code components.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final SecurityKeyMessages LOGIN_EXPIRED = new SecurityKeyMessages(
      "jcustos.webauthn.second-factor.login-expired", "The sign-in has expired. Please sign in again.");
  /** A store or the service is not available. */
  public static final SecurityKeyMessages UNAVAILABLE = new SecurityKeyMessages(
      "jcustos.webauthn.error.unavailable",
      "Security keys cannot be checked at the moment. Please try again later.");

  /** Validates the components. */
  public SecurityKeyMessages {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(fallback, "fallback must not be null");
  }

  /**
   * The message of a refusal of the ceremony service.
   *
   * @param error the refusal; non-null
   * @return {@link #THROTTLED}, {@link #UNAVAILABLE}, {@link #EXPIRED} or {@link #REJECTED}
   */
  public static SecurityKeyMessages of(CeremonyError error) {
    Objects.requireNonNull(error, "error must not be null");
    return switch (error) {
      case CeremonyError.Throttled ignored -> THROTTLED;
      case CeremonyError.Unavailable ignored -> UNAVAILABLE;
      case CeremonyError.ChallengeExpired ignored -> EXPIRED;
      case CeremonyError.ChallengeUnknownOrUsed ignored -> EXPIRED;
      case CeremonyError.BindingMismatch ignored -> EXPIRED;
      // SC048: the keys were reset while the registration ran - it is started again
      case CeremonyError.KeysReset ignored -> EXPIRED;
      default -> REJECTED;
    };
  }

  /**
   * The message of an answer of the browser that carries no credential.
   *
   * @param outcome the answer; non-null
   * @return the message; {@link #REJECTED} for a {@link WebAuthnClientOutcome.Credential}, which
   *         has no message of its own
   */
  public static SecurityKeyMessages of(WebAuthnClientOutcome outcome) {
    Objects.requireNonNull(outcome, "outcome must not be null");
    return switch (outcome) {
      case WebAuthnClientOutcome.Cancelled ignored -> CANCELLED;
      case WebAuthnClientOutcome.Unsupported ignored -> UNSUPPORTED;
      case WebAuthnClientOutcome.InsecureContext ignored -> INSECURE_CONTEXT;
      case WebAuthnClientOutcome.AlreadyRegistered ignored -> ALREADY_REGISTERED;
      case WebAuthnClientOutcome.Credential ignored -> REJECTED;
      case WebAuthnClientOutcome.Failed ignored -> REJECTED;
    };
  }

  /**
   * Whether a refusal counts as a failed attempt of the pending second factor: a key that was
   * presented and refused, not a lock, a store that is down or a challenge that expired.
   * Delegates to {@link CeremonyError#countsAsFailedFactor()}, the one predicate of every
   * channel (REST, Vaadin, OAuth2 server).
   *
   * @param error the refusal; non-null
   * @return {@code true} when the factor failed
   */
  public static boolean countsAsFailedFactor(CeremonyError error) {
    Objects.requireNonNull(error, "error must not be null");
    return error.countsAsFailedFactor();
  }
}
