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
 * Vaadin components of TOTP as a second factor (T4 of 00.86.00; TOTP concept A.4 to A.6,
 * decisions TOTP-1 a and TOTP-2 a), without a third-party dependency:
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.totp.vaadin.TotpEnrolmentPanel} - the entry of the account
 *       page next to the security keys and the recovery codes: set up with a QR code and the key
 *       for manual entry, confirm with the first code, set up again, remove;</li>
 *   <li>{@link eu.jsentinel.jcustos.totp.vaadin.TotpSecondFactor} - the TOTP factor of the
 *       {@code SecondFactorView}, with the switch to the recovery code;</li>
 *   <li>{@link eu.jsentinel.jcustos.totp.vaadin.TotpStepUpForm} and
 *       {@link eu.jsentinel.jcustos.totp.vaadin.TotpStepUpDialog} - a step-up with a code;</li>
 *   <li>{@link eu.jsentinel.jcustos.totp.vaadin.TotpAdministrationView} - the administrative
 *       reset (permission {@code admin:second-factors});</li>
 *   <li>{@link eu.jsentinel.jcustos.totp.vaadin.QrCode} - the own QR encoder with SVG output.</li>
 * </ul>
 * Texts live under {@code jcustos.totp.*} with English fallbacks.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.totp.vaadin;
