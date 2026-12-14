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
 * Security keys and passkeys in Vaadin Flow (00.86.00, S4b, S4c, S5b, S6; Architecture-WebAuthn
 * 2.5, 5.4, 5.8, 7.1).
 *
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.WebAuthnBridge} - the JavaScript module
 *       {@code ./jcustos/webauthn.js} that runs {@code navigator.credentials.create()} and
 *       {@code get()} over Vaadin's UIDL channel, and its answer
 *       {@link eu.jsentinel.jcustos.webauthn.vaadin.WebAuthnClientOutcome}.</li>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeySecondFactor} and
 *       {@link eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeySecondFactorView} - the security
 *       key as second factor after the password, on the second-factor view of
 *       {@code jCustos-vaadin}.</li>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyLoginSupport} - the passwordless
 *       sign-in button for a {@code LoginView}.</li>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyManagementPanel} (S4c) - the
 *       holder's keys on the account page: list, add with the two-key guidance, rename, remove,
 *       and the refusal of the last key a requirement depends on.</li>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.StepUpDialog} (S5b) - the step-up with a
 *       security key; the {@code StepUpGuard} of {@code jCustos-vaadin-starter} opens it instead
 *       of refusing a navigation and repeats the navigation after the proof.</li>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyAdministrationView} (S6) - the
 *       administration of other accounts' keys: remove a key, reset all keys with a one-time
 *       enrolment link, issue a link; four-eyes rule, fresh proof and reason.</li>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.EnrolmentLinkView} (S6) - the page behind
 *       the link: redeem it once (with the password when the account has a usable one) and
 *       register new keys.</li>
 *   <li>{@link eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyCeremonies} - service, tenant,
 *       configured origin and the session binding of a ceremony;
 *       {@link eu.jsentinel.jcustos.webauthn.vaadin.SecurityKeyMessages} - the texts.</li>
 * </ul>
 *
 * <p>The main code uses the ceremony SPI of {@code jCustos-core}
 * ({@code WebAuthnCeremonyService}) only; its implementation is
 * {@code DefaultWebAuthnCeremonyService} in {@code jCustos-webauthn}. The client JSON is handed
 * through as a {@code String} and verified there, never here.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.webauthn.vaadin;
