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
 * Security keys and passkeys over REST (00.86.00, S10a; Architecture-WebAuthn 2.5, 6.10, 7.2).
 *
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.rest.WebAuthnRestHandler} - the ceremony endpoints:
 *       registration of a key from a signed-in session, sign-in with a key as second factor
 *       (opened by the interim token of the password login,
 *       {@code eu.jsentinel.jcustos.rest.RestSecondFactorTokens}) or without a password, and the
 *       step-up of a signed-in session. Every endpoint runs the origin guard; every refused
 *       assertion is answered with one code.</li>
 * </ul>
 *
 * <p>The main code uses the ceremony SPI of {@code jCustos-core} ({@code WebAuthnCeremonyService})
 * only; its implementation is {@code DefaultWebAuthnCeremonyService} in {@code jCustos-webauthn}.
 * The client JSON is handed through as a {@code String} and verified there, never here; the
 * request bodies are read with {@code BoundedJson} of {@code jCustos-core}.</p>
 *
 * <p>Key management, recovery codes, enrolment links and the administration over REST follow
 * in work package S10b.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.webauthn.rest;
