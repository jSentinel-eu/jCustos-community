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
 * Recovery codes for accounts with security keys or TOTP (decision WebAuthn-5, Architecture
 * 3.2, 4.4, 5.7, 6.7 of 00.86.00; ER07-B 3.1): the
 * {@link eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeService} and its
 * implementation over the single-use token core, the
 * {@link eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeFormat} (selector plus
 * KDF hash, a dummy KDF run for an unknown selector), the stored
 * {@link eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeRecord} and the
 * {@link eu.jsentinel.jcustos.credential.webauthn.recovery.RecoveryCodeEligibility} that keeps
 * the codes away from every account with a hardware requirement.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.recovery;
