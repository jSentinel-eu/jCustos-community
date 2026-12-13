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
package eu.jsentinel.jcustos.webauthn;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Objects;

/**
 * What the adapter sends to the browser to start a ceremony.
 *
 * @param id                   handle of the pending ceremony; comes back with the response
 * @param publicKeyOptionsJson the {@code publicKey} options in the WebAuthn JSON form (binary
 *                             values as unpadded base64url), ready for
 *                             {@code PublicKeyCredential.parseCreationOptionsFromJSON} or
 *                             {@code parseRequestOptionsFromJSON}
 * @param expiresAt            after this instant the ceremony is refused
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CeremonyOptions(CeremonyId id, String publicKeyOptionsJson, Instant expiresAt) {

  public CeremonyOptions {
    Objects.requireNonNull(id, "id must not be null");
    Objects.requireNonNull(publicKeyOptionsJson, "publicKeyOptionsJson must not be null");
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
  }
}
