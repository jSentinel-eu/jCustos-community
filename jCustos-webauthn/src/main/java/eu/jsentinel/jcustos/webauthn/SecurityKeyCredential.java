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
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * A registered key as far as the ceremonies need it (a subset of the
 * {@code WebAuthnCredentialRecord} of Architecture 3.1; owner, label, status and version
 * follow with the store SPI). Holds the public key only; nothing in here is secret.
 *
 * <p>The record is immutable; a verified assertion yields an updated copy with the new
 * signature counter, which {@link DefaultWebAuthnCeremonyService} stores with compare-and-set
 * so that parallel sign-ins can neither fake nor hide a counter regression.</p>
 *
 * @param rpId                        RP ID the key was registered under
 * @param credentialId                the authenticator's ID for the key
 * @param userHandle                  the account's WebAuthn {@code user.id}
 * @param cosePublicKey               the public key in COSE form, as the authenticator sent it
 * @param signCount                   last signature counter; {@code 0} that never rose means
 *                                    the authenticator does not count
 * @param aaguid                      model of the authenticator, absent when it reported zeros
 * @param transports                  transports reported at registration
 * @param attestationFormat           format of the attestation statement, for example {@code packed}
 * @param attestationTrust            what the attestation proved
 * @param discoverable                {@code credProps.rk}, if the client reported it
 * @param userVerifiedAtRegistration  UV flag at registration
 * @param backupEligible              BE flag; {@code false} for device-bound hardware keys
 * @param backupState                 BS flag as last seen
 * @param createdAt                   registration time
 * @param lastUsedAt                  time of the last successful assertion
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record SecurityKeyCredential(String rpId,
                                    CredentialId credentialId,
                                    UserHandle userHandle,
                                    byte[] cosePublicKey,
                                    long signCount,
                                    Optional<UUID> aaguid,
                                    Set<KeyTransport> transports,
                                    String attestationFormat,
                                    AttestationTrust attestationTrust,
                                    Optional<Boolean> discoverable,
                                    boolean userVerifiedAtRegistration,
                                    boolean backupEligible,
                                    boolean backupState,
                                    Instant createdAt,
                                    Optional<Instant> lastUsedAt) {

  /** The signature counter is an unsigned 32-bit value. */
  public static final long MAX_SIGN_COUNT = 0xFFFF_FFFFL;

  public SecurityKeyCredential {
    Objects.requireNonNull(rpId, "rpId must not be null");
    Objects.requireNonNull(credentialId, "credentialId must not be null");
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(cosePublicKey, "cosePublicKey must not be null");
    Objects.requireNonNull(aaguid, "aaguid must not be null");
    Objects.requireNonNull(transports, "transports must not be null");
    Objects.requireNonNull(attestationFormat, "attestationFormat must not be null");
    Objects.requireNonNull(attestationTrust, "attestationTrust must not be null");
    Objects.requireNonNull(discoverable, "discoverable must not be null");
    Objects.requireNonNull(createdAt, "createdAt must not be null");
    Objects.requireNonNull(lastUsedAt, "lastUsedAt must not be null");
    if (rpId.isBlank()) {
      throw new IllegalArgumentException("rpId must not be blank");
    }
    if (cosePublicKey.length == 0) {
      throw new IllegalArgumentException("cosePublicKey must not be empty");
    }
    if (signCount < 0 || signCount > MAX_SIGN_COUNT) {
      throw new IllegalArgumentException("signCount must be an unsigned 32-bit value");
    }
    cosePublicKey = cosePublicKey.clone();
    transports = Set.copyOf(transports);
  }

  @Override
  public byte[] cosePublicKey() {
    return cosePublicKey.clone();
  }

  /**
   * The copy after a successful assertion.
   *
   * @param newSignCount the counter the authenticator reported
   * @param newBackupState the BS flag the authenticator reported
   * @param usedAt the time of the assertion
   * @return the updated record
   */
  SecurityKeyCredential afterAssertion(long newSignCount, boolean newBackupState, Instant usedAt) {
    return new SecurityKeyCredential(rpId, credentialId, userHandle, cosePublicKey, newSignCount,
        aaguid, transports, attestationFormat, attestationTrust, discoverable,
        userVerifiedAtRegistration, backupEligible, newBackupState, createdAt, Optional.of(usedAt));
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof SecurityKeyCredential that
        && signCount == that.signCount
        && userVerifiedAtRegistration == that.userVerifiedAtRegistration
        && backupEligible == that.backupEligible
        && backupState == that.backupState
        && rpId.equals(that.rpId)
        && credentialId.equals(that.credentialId)
        && userHandle.equals(that.userHandle)
        && java.util.Arrays.equals(cosePublicKey, that.cosePublicKey)
        && aaguid.equals(that.aaguid)
        && transports.equals(that.transports)
        && attestationFormat.equals(that.attestationFormat)
        && attestationTrust == that.attestationTrust
        && discoverable.equals(that.discoverable)
        && createdAt.equals(that.createdAt)
        && lastUsedAt.equals(that.lastUsedAt);
  }

  @Override
  public int hashCode() {
    return Objects.hash(rpId, credentialId, userHandle, signCount);
  }

  @Override
  public String toString() {
    return "SecurityKeyCredential[rpId=" + rpId + ", credentialId=" + credentialId
        + ", signCount=" + signCount + ", aaguid=" + aaguid.map(UUID::toString).orElse("none")
        + ", attestationFormat=" + attestationFormat + ", attestationTrust=" + attestationTrust
        + ", backupEligible=" + backupEligible + "]";
  }
}
