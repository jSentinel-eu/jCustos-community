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
package eu.jsentinel.jcustos.authentication.assurance;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * The method by which a subject proved its identity in a session. A session collects one
 * {@link AuthenticationProof} per method it completed; an {@link AssuranceVocabulary} maps them
 * to {@code amr} values (RFC 8176) and an {@link AssuranceLevel}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum ProofMethod {

  /** A password (knowledge). */
  PASSWORD,

  /** A WebAuthn assertion: hardware security key or passkey (possession, origin-bound). */
  SECURITY_KEY,

  /** A time-based one-time password, RFC 6238 (possession). */
  TOTP,

  /** A recovery code, a one-time code from a printed or stored list (possession). */
  RECOVERY_CODE,

  /**
   * A one-time enrolment link issued by an administrator to register a new security key. It is
   * not an authentication factor of its own and never counts towards several factors.
   */
  ENROLMENT_LINK,

  /** A login at an upstream OpenID provider; its strength comes from that provider. */
  FEDERATED
}
