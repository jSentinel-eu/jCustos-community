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
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;

import java.time.Instant;
import java.util.Objects;

/**
 * A verified assertion: the key proved possession, at the configured origin, for the challenge
 * of this ceremony.
 *
 * @param kind         second factor or passwordless
 * @param credential   the key, updated with the new signature counter, backup state and time
 *                     of use; {@link DefaultWebAuthnCeremonyService} stores it with
 *                     compare-and-set
 * @param userVerified whether the authenticator verified the user (PIN, biometrics)
 * @param at           time of the verification
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record VerifiedAssertion(CeremonyKind kind, SecurityKeyCredential credential,
                                boolean userVerified, Instant at) {

  public VerifiedAssertion {
    Objects.requireNonNull(kind, "kind must not be null");
    Objects.requireNonNull(credential, "credential must not be null");
    Objects.requireNonNull(at, "at must not be null");
    if (kind == CeremonyKind.REGISTRATION) {
      throw new IllegalArgumentException("an assertion is never a registration");
    }
  }
}
