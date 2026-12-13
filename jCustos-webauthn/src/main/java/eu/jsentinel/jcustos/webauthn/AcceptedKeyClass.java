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

import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Which keys a registration accepts (Architecture 4.2, 6.4). Ordered by strictness:
 * {@link AttestedHardware} &gt; {@link DeviceBound} &gt; {@link AnyAuthenticator}.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface AcceptedKeyClass {

  /**
   * Any authenticator, synchronised passkeys included. The options ask for
   * {@code attestation=none} (data minimisation); an attestation that is sent anyway is
   * checked for consistency but not for trust. A format the module cannot check
   * ({@code android-safetynet}, unknown formats) is refused.
   */
  record AnyAuthenticator() implements AcceptedKeyClass {
  }

  /**
   * As {@link AnyAuthenticator}, but the backup-eligible flag (BE) must be 0: no synchronised
   * passkeys.
   */
  record DeviceBound() implements AcceptedKeyClass {
  }

  /**
   * Hardware keys of known models: device-bound (BE = 0), attestation {@code direct} with a
   * certificate chain ({@code packed} with x5c, {@code fido-u2f}, {@code tpm}) that ends in a
   * trust anchor of {@link WebAuthnConfiguration#attestationTrustAnchors()}, and the AAGUID
   * of the model on the allow list. Self attestation and {@code none} are refused.
   *
   * <p>{@code fido-u2f} authenticators report no AAGUID; with an AAGUID allow list they are
   * therefore refused (decision S1-D3). Consulting the FIDO Metadata Service is a later work
   * package.</p>
   *
   * @param aaguidAllowList the authenticator models accepted; not empty
   */
  record AttestedHardware(Set<UUID> aaguidAllowList) implements AcceptedKeyClass {

    public AttestedHardware {
      Objects.requireNonNull(aaguidAllowList, "aaguidAllowList must not be null");
      if (aaguidAllowList.isEmpty()) {
        throw new IllegalArgumentException("webauthn/required-role-without-allowlist: "
            + "attested hardware needs at least one AAGUID on the allow list");
      }
      aaguidAllowList = Set.copyOf(aaguidAllowList);
    }
  }

  /**
   * Whether the backup-eligible flag must be 0.
   *
   * @return {@code true} for {@link DeviceBound} and {@link AttestedHardware}
   */
  default boolean requiresDeviceBound() {
    return !(this instanceof AnyAuthenticator);
  }
}
