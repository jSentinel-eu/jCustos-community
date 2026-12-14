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
 * The TOTP services of 00.86.00 (T3; TOTP concept A.1, A.4, A.5, decision TOTP-1 a): enrolment,
 * sign-in and step-up checks, and the administrative reset, on top of the algorithm and the
 * storage of {@link eu.jsentinel.jcustos.authentication.totp}.
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.authentication.totp.service.TotpEnrolmentService} - start
 *       (fresh proof, secret, sealed pending enrolment as a single-use token of
 *       {@code totp-enrolment}, {@code otpauth} URI), confirmation with the first code, removal by
 *       the holder. The password alone starts only the first enrolment of an account without any
 *       second factor ({@link eu.jsentinel.jcustos.authentication.totp.service.OtherSecondFactors},
 *       default fail closed).</li>
 *   <li>{@link eu.jsentinel.jcustos.authentication.totp.service.TotpVerificationService} - the
 *       code as second factor after the password and as step-up, on the sign-in path
 *       {@code SignInPath.TOTP} with its own failure limit; replays count as failures.</li>
 *   <li>{@link eu.jsentinel.jcustos.authentication.totp.service.TotpAdministration} - the reset by
 *       an administrator, with the four-eyes rule and {@code Cause.TOTP_RESET}; sessions and
 *       tokens are revoked only with a configured {@code RevokingCredentialChangeListener}.</li>
 *   <li>{@link eu.jsentinel.jcustos.authentication.totp.service.TotpEligibility} - the policy: an
 *       account whose rule has a hardware requirement is never offered TOTP, and
 *       {@link eu.jsentinel.jcustos.authentication.totp.service.TotpProofMethods} carries that
 *       into the step-up offer.</li>
 * </ul>
 * The proof of an accepted code is {@code ProofMethod.TOTP} ({@code amr} {@code otp}); with a
 * password it rates {@code MULTI_FACTOR}, never {@code PHISHING_RESISTANT}.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.authentication.totp.service;
