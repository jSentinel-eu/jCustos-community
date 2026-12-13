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
package eu.jsentinel.jcustos.credential.webauthn.policy;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * A second factor a role accepts after the password (TOTP and bridge concept A.1 of 00.86.00,
 * decision TOTP-1 a). Several roles merge to the intersection of their factors.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum SecondFactorKind {
  /** A security key or passkey (WebAuthn). */
  SECURITY_KEY,
  /** A time-based one-time password (RFC 6238); never accepted by a role with a hardware requirement. */
  TOTP
}
