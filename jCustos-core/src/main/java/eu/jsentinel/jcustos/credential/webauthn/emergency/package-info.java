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
 * Storage and format of the emergency access for the last administrator (Architecture-WebAuthn
 * 8 of 00.86.00, decision WebAuthn-7 a, work package S12).
 *
 * <p>The emergency access has two anchors: access to the host (the operating-system account
 * that owns configuration and data store) and the PUK, a secret kept offline. The host command
 * in {@code jCustos-admin-cli} checks both and issues a single-use enrolment link of purpose
 * {@link eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose#EMERGENCY} for exactly
 * one named administrator; it never signs anybody in. This package holds what the command and
 * the data store share:</p>
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukFormat} - the
 *       PUK: 31 random Crockford Base32 symbols (155 bits) and a check symbol, shown in eight
 *       groups of four;</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyPukHasher} - the
 *       PUK only as a KDF hash of the password pipeline (Argon2id with
 *       {@code jCustos-crypto-bc}), labelled
 *       {@link eu.jsentinel.jcustos.credential.CredentialType#EMERGENCY_PUK};</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAccessStore} - the
 *       PUK record, replaced by compare-and-set when the PUK is used, and the attempt counter
 *       per host with its lockout
 *       ({@link eu.jsentinel.jcustos.credential.webauthn.emergency.EmergencyAttemptLimit});
 *       {@link eu.jsentinel.jcustos.credential.webauthn.emergency.InMemoryEmergencyAccessStore}
 *       and the owner-only
 *       {@link eu.jsentinel.jcustos.credential.webauthn.emergency.FileEmergencyAccessStore}.</li>
 * </ul>
 * <p>The redemption of an emergency link is part of
 * {@link eu.jsentinel.jcustos.credential.webauthn.enrolment.EnrolmentLinkRedemption}: it revokes
 * every key of the account ({@code withEmergencyRevocation}) besides its sessions and tokens,
 * and since 00.87.00 (SC040) retires its open recovery codes ({@code withRecoveryCodes}, or
 * {@code withoutRecoveryCodes} for an application without codes) and removes the step-up
 * assurances of all its sessions ({@code withStepUp}); without these an emergency link is
 * refused before it is consumed.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.emergency;
