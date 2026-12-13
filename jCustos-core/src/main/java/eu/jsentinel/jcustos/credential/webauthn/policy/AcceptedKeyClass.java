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

import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Which keys a role accepts (Architecture 4.2 and 6.4 of 00.86.00, decision WebAuthn-3 c).
 * Ordered by strictness: {@link AttestedHardware} &gt; {@link DeviceBound} &gt;
 * {@link AnyAuthenticator}; two {@link AttestedHardware} classes merge to the intersection of
 * their allow lists.
 *
 * <p>Moved from the {@code jCustos-webauthn} spike (S1) to the core in S2a; the ceremonies use
 * this type.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public sealed interface AcceptedKeyClass {

  /**
   * Any authenticator, synchronised passkeys included. The options ask for
   * {@code attestation=none} (data minimisation); an attestation that is sent anyway is
   * checked for consistency but not for trust.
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
   * certificate chain that ends in a configured trust anchor, and the AAGUID of the model on
   * the allow list. Self attestation and {@code none} are refused.
   *
   * @param aaguidAllowList        the authenticator models accepted; not empty
   * @param consultMetadataService whether the FIDO Metadata Service is consulted in addition
   *                               (optional, open point 13)
   */
  record AttestedHardware(Set<UUID> aaguidAllowList, boolean consultMetadataService)
      implements AcceptedKeyClass {

    /** Validates the allow list and copies it. */
    public AttestedHardware {
      Objects.requireNonNull(aaguidAllowList, "aaguidAllowList must not be null");
      if (aaguidAllowList.isEmpty()) {
        throw new IllegalArgumentException("webauthn/required-role-without-allowlist: "
            + "attested hardware needs at least one AAGUID on the allow list");
      }
      aaguidAllowList = Set.copyOf(aaguidAllowList);
    }

    /**
     * Attested hardware without the FIDO Metadata Service.
     *
     * @param aaguidAllowList the authenticator models accepted; not empty
     */
    public AttestedHardware(Set<UUID> aaguidAllowList) {
      this(aaguidAllowList, false);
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

  /**
   * The rank used by the merge.
   *
   * @return 2 for {@link AttestedHardware}, 1 for {@link DeviceBound}, 0 for
   *     {@link AnyAuthenticator}
   */
  default int strictness() {
    return switch (this) {
      case AttestedHardware ignored -> 2;
      case DeviceBound ignored -> 1;
      case AnyAuthenticator ignored -> 0;
    };
  }
}
