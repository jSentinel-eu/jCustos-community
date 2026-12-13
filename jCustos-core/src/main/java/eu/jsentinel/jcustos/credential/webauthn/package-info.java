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
 * Security keys and passkeys (WebAuthn/FIDO2) in the core of jCustos, without a dependency on
 * a WebAuthn library (decision WebAuthn-1 b of 00.86.00): the value types the stores and the
 * audit trail share. The role policy lives in
 * {@link eu.jsentinel.jcustos.credential.webauthn.policy}; the ceremonies are implemented by the
 * module {@code jCustos-webauthn}.
 *
 * @since 00.86.00
 */
package eu.jsentinel.jcustos.credential.webauthn;
