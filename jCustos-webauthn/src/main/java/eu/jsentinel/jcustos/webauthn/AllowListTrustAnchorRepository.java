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

import com.webauthn4j.anchor.TrustAnchorRepository;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;

import java.security.cert.TrustAnchor;
import java.util.Set;
import java.util.UUID;

/**
 * Connects the AAGUID allow list of {@link AcceptedKeyClass.AttestedHardware} with the
 * configured trust anchors: an authenticator model on the list may chain to any configured
 * anchor, a model off the list finds none, and webauthn4j refuses the attestation with
 * {@code TrustAnchorNotFoundException}.
 *
 * <p>FIDO U2F attestation is looked up by key identifier, not by AAGUID; it finds no anchor,
 * because an AAGUID allow list cannot be applied to it (decision S1-D3).</p>
 *
 * <p>Anchors are not scoped per AAGUID: with anchors of two vendors, the CA of one vendor
 * could vouch for an AAGUID of the other. This follows Architecture 6.4 as written; binding
 * anchors to AAGUIDs, as the FIDO Metadata Service does, is left to the metadata work package
 * (decision S1-D4).</p>
 */
final class AllowListTrustAnchorRepository implements TrustAnchorRepository {

  private final Set<TrustAnchor> anchors;
  private final Set<UUID> allowList;

  AllowListTrustAnchorRepository(Set<TrustAnchor> anchors, Set<UUID> allowList) {
    this.anchors = Set.copyOf(anchors);
    this.allowList = Set.copyOf(allowList);
  }

  @Override
  public Set<TrustAnchor> find(AAGUID aaguid) {
    UUID value = aaguid == null ? null : aaguid.getValue();
    return value != null && allowList.contains(value) ? anchors : Set.of();
  }

  @Override
  public Set<TrustAnchor> find(byte[] attestationCertificateKeyIdentifier) {
    return Set.of();
  }
}
