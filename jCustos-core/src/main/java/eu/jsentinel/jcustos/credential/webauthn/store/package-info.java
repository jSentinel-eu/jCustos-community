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
 * Storage of the security keys and passkeys (00.86.00, work package S2b; Architecture 2.2, 2.6,
 * 3): the store SPIs, their in-memory implementations, and the ceremony and enrolment-link
 * stores on the single-use core of ER07-B.
 *
 * <ul>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore} - the
 *       registered keys ({@link eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord}),
 *       with compare-and-set for the signature counter.</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountStateStore} - the
 *       per-account state: user handle, mode, requirement and deadline, recovery generation.</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore} - the
 *       pending challenges, single use and bound, on a
 *       {@code SingleUseTokenStore<CeremonyRecord>}.</li>
 *   <li>{@link eu.jsentinel.jcustos.credential.webauthn.store.EnrolmentLinkStore} - the one-time
 *       enrolment links, on a {@code SingleUseTokenStore<EnrolmentLinkRecord>}.</li>
 * </ul>
 *
 * <p>Applications that keep their accounts themselves implement the SPIs against their own
 * storage; the contracts in {@code jCustos-persistence-testkit} are the measure of a correct
 * implementation. The in-memory implementations live as long as the process.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn.store;
