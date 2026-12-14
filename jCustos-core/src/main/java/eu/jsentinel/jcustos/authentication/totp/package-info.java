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
/**
 * Time-based one-time passwords after RFC 6238 as a second factor (00.86.00, T1 and T2).
 * <p>
 * The algorithm runs on the HMAC of the JCA ({@link javax.crypto.Mac}); there is no third-party
 * library. {@link eu.jsentinel.jcustos.authentication.totp.TotpParameters} fixes the algorithm
 * (SHA-1 by default, SHA-256 and SHA-512 selectable), the number of digits (6 or 8), the time
 * step (30 seconds by default) and the tolerance window (0 or 1 step, never more).
 * {@link eu.jsentinel.jcustos.authentication.totp.TotpGenerator} computes the code of a time
 * step; {@link eu.jsentinel.jcustos.authentication.totp.TotpVerifier} checks a presented code
 * against every step of the window in constant time and refuses replays: only a code whose step
 * is greater than the last accepted step of the account is accepted.
 * {@link eu.jsentinel.jcustos.authentication.totp.TotpSecrets} generates secrets and renders
 * them in Base32 for the {@code otpauth} URI.
 * <p>
 * The algorithm holds no state. Since T2 the package also holds the storage of a credential:
 * {@link eu.jsentinel.jcustos.authentication.totp.TotpSecretCipher} seals the secret with
 * authenticated encryption bound to tenant, account and enrolment
 * ({@link eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher}: AES-256-GCM, keys
 * from a key directory or the environment like the pepper, decision TOTP-3 a);
 * {@link eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore} keeps the
 * {@link eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord} of each account and stores
 * the last accepted step by compare-and-set, so that of two concurrent checks of the same code
 * exactly one wins. Enrolment, sign-in, step-up, the failure limit and the administrative reset
 * live in {@link eu.jsentinel.jcustos.authentication.totp.service} (T3).
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.authentication.totp;
