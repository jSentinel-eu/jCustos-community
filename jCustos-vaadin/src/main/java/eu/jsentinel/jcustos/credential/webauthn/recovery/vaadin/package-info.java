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
 * Vaadin components of the recovery codes (S8 of 00.86.00; Architecture 7.1): the
 * {@link eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin.RecoveryCodesPanel} on the
 * account page, which creates a new generation and shows it exactly once, and the
 * {@link eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin.RecoveryCodeSecondFactor} of
 * the second-factor view. Shared by security keys and TOTP; {@code jCustos-webauthn-vaadin} and
 * the TOTP views embed them.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.recovery.vaadin;
