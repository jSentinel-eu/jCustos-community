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
 * <p>Operational entry point (S4b): {@link eu.jsentinel.jcustos.webauthn.DefaultWebAuthnCeremonyService},
 * the implementation of the core SPI
 * {@link eu.jsentinel.jcustos.credential.webauthn.WebAuthnCeremonyService}. It keeps the
 * challenges in the core's {@code WebAuthnCeremonyStore}, the keys in the
 * {@code WebAuthnCredentialStore} and the user handles in the
 * {@code SecurityKeyAccountStateStore}, asks the account's rule
 * ({@link eu.jsentinel.jcustos.webauthn.SecurityKeyRules}) and throttles every assertion on the
 * sign-in path {@code SECURITY_KEY}; a registration from a session needs a fresh proof
 * ({@link eu.jsentinel.jcustos.webauthn.FreshProofCheck}).</p>
 *
 * <p>The service is the only public way to start or finish a ceremony (RF12). The webauthn4j
 * verification core of the S1 spike it builds on is package-private and has no start or finish
 * path of its own: a finish path that skipped the key status, the lockout and throttling of the
 * sign-in path, the stored counter and the suspension of a key whose counter went back would
 * contradict Architecture 6.3 and 6.6. The relying party is configured through
 * {@link eu.jsentinel.jcustos.webauthn.WebAuthnConfiguration}.</p>
 *
 * <p>Everything here is {@link eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi
 * experimental}.</p>
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.webauthn;
