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
 * WebAuthn / FIDO2 ceremonies for jCustos (00.86.00, work package S1).
 *
 * <p>This package is the only place in jCustos that talks to webauthn4j. Its public types
 * carry no webauthn4j or Jackson type: the client JSON goes in as a {@code String}, the
 * options for {@code navigator.credentials.create()} / {@code get()} come out as a
 * {@code String}, and every rejection is a {@link eu.jsentinel.jcustos.credential.webauthn.CeremonyError}
 * with a stable {@code webauthn/...} code. No exception of the library leaves the package as
 * control flow.</p>
 *
 * <p>Entry point: {@link eu.jsentinel.jcustos.webauthn.WebAuthnCeremonies}, configured
 * through {@link eu.jsentinel.jcustos.webauthn.WebAuthnConfiguration}. The service keeps
 * the pending challenges itself (single use, bound to a session or sign-in transaction,
 * limited in time and number); registered keys are handed back to the caller as
 * {@link eu.jsentinel.jcustos.webauthn.SecurityKeyCredential} and handed in again for an
 * assertion. Storing them is the caller's business until the store SPIs of jCustos-core
 * follow (work package S2).</p>
 *
 * <p>Everything here is {@link eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi
 * experimental}: it is the spike of 00.86.00 and will be wired to the core SPIs
 * ({@code WebAuthnCeremonyService}, the credential and ceremony stores) in the following
 * work packages.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.webauthn;
