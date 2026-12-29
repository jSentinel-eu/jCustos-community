/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.abuse;

/**
 * Categories of credential-sensitive operations the
 * {@link AbuseDetectionService} tracks independently.
 *
 * <p>Each attempt type gets its own counters per dimension — a wave of
 * reset requests must not exhaust the login budget and vice versa
 * (CWE-307 / CWE-770).</p>
 */
public enum AbuseAttemptType {
  LOGIN,
  PASSWORD_CHANGE,
  RESET_REQUEST,
  RESET_CONSUME,
  /**
   * A request for an email-verification link
   * ({@code accountlifecycle.EmailVerificationService}). Counted apart from
   * {@link #RESET_REQUEST}, so a wave of verification requests does not use
   * up the reset budget of the same account (SB17). Like
   * {@code RESET_REQUEST}, its per-username counter counts every request.
   *
   * @since 00.84.30
   */
  VERIFICATION_REQUEST,
  /**
   * The start of a WebAuthn ceremony - registration, sign-in or step-up - which stores a
   * challenge (Architecture 6.6 of 00.86.00). A volume counter on every dimension, the user
   * name included: challenges cost memory whether or not the ceremony succeeds. The defaults
   * limit it per client address and globally.
   *
   * <p>Since 00.87.00 the unauthenticated passwordless start is counted apart, as
   * {@link #WEBAUTHN_PASSWORDLESS_START}, whenever the throttle names a limit for that type per
   * client address and globally; this type then counts the starts of a known account only
   * (WA-CAP).</p>
   *
   * @since 00.86.00
   */
  WEBAUTHN_CEREMONY_START,
  /**
   * The start of an unauthenticated passwordless WebAuthn sign-in, which stores a challenge
   * before anybody is known (WA-CAP, decision S4b-D3). Counted apart from
   * {@link #WEBAUTHN_CEREMONY_START}, so that anonymous starts cannot trip the global limit of
   * the starts of signed-in accounts - second factor, step-up, registration. A volume counter on
   * every dimension. The defaults limit it per client address and globally, the global limit
   * sized to the capacity budget of the passwordless ceremonies.
   *
   * <p>A throttle that names no limit for this type per client address and globally
   * ({@link AbuseDetectionService#limitWindow}) - an {@link AbuseLimitsPolicy} built before
   * 00.87.00, for instance - is asked with {@link #WEBAUTHN_CEREMONY_START} instead, as until
   * 00.87.00, so that such a configuration does not throttle the passwordless start less than
   * before.</p>
   *
   * @since 00.87.00
   */
  WEBAUTHN_PASSWORDLESS_START,
  /**
   * The check of a WebAuthn assertion - a sign-in or step-up with a security key or passkey.
   * Its per-username counter counts failures: every assertion whose key names an account is
   * admitted on that account, a failed signature check counts, a verified one clears it. The
   * sign-in path {@code bruteforce.SignInPath.SECURITY_KEY} has its own lockout besides. Its
   * per-address counter counts the passwordless finishes refused before the account is known.
   *
   * @since 00.86.00
   */
  WEBAUTHN_ASSERTION,
  /**
   * The completion of a WebAuthn registration, admitted per account and client address before
   * the attestation is verified. A volume counter on every dimension: every registration stores
   * a key, accepted ones included.
   *
   * @since 00.86.00
   */
  WEBAUTHN_REGISTRATION,
  /**
   * The redemption of a recovery code instead of the second factor. Its per-username counter
   * counts failures; the sign-in path {@code bruteforce.SignInPath.RECOVERY_CODE} has its own
   * lockout besides.
   *
   * @since 00.86.00
   */
  RECOVERY_CODE,
  /**
   * The issue of a new generation of recovery codes by a signed-in account
   * ({@code DefaultRecoveryCodeService.regenerate}, SC109). A volume counter on every dimension,
   * the user name included: every generation costs a KDF run per code and stores the codes,
   * accepted ones included. The defaults limit it per user name.
   *
   * @since 00.87.00
   */
  RECOVERY_CODE_GENERATION,
  /**
   * The check of a time-based one-time password (TOTP concept A.5 of 00.86.00). Its
   * per-username counter counts failures - a replayed code is one; the sign-in path
   * {@code bruteforce.SignInPath.TOTP} has its own lockout besides.
   *
   * @since 00.86.00
   */
  TOTP_VERIFICATION
}
