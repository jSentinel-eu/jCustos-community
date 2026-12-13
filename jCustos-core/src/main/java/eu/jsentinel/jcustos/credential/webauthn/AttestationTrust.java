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
package eu.jsentinel.jcustos.credential.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * What the attestation of a security key proved at registration (Architecture 3.1 of
 * 00.86.00). Only the result is kept, never the raw attestation (open point 12).
 *
 * <p>Moved from the {@code jCustos-webauthn} spike (S1) to the core in S2a, so that the store
 * records and the audit trail can name it without a dependency on the WebAuthn library.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum AttestationTrust {
  /** No attestation ({@code none}): nothing is known about the authenticator model. */
  NONE,
  /** Self attestation: signed with the credential key itself, no statement about the model. */
  SELF,
  /** A certificate chain was presented and its signature checked, but not against a trust anchor. */
  UNVERIFIED_CHAIN,
  /** The chain ends in a configured trust anchor and the AAGUID is on the allow list. */
  TRUSTED_ANCHOR,
  /** As {@link #TRUSTED_ANCHOR}, additionally confirmed by the FIDO Metadata Service (later work package). */
  METADATA_VERIFIED
}
