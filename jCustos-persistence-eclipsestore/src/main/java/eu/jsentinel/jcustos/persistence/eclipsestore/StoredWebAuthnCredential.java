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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.audit.SecurityKeyRef;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * A {@link WebAuthnCredentialRecord} as it is stored in {@code Tables.webAuthnCredentials}
 * (00.86.00, S7). Plain components only - strings, numbers, booleans, instants and byte arrays -
 * so that the stored format does not depend on the shape of the core record, on {@link Optional}
 * or on enum constants: enums are stored by their constant name, an absent optional value as
 * {@code null}, the transports as an array of constant names.
 *
 * <p>A stored type: its name and its components are part of the stored format. The byte arrays
 * are copied on the way in and out. Nothing in it is secret, but the credential id names the
 * key, so {@link #toString()} shows only its {@linkplain SecurityKeyRef reference} and never the
 * public key (Architecture 3, 6.8).</p>
 *
 * @param tenant                     the tenant value
 * @param subject                    the subject value
 * @param rpId                       the RP ID
 * @param credentialId               the credential id
 * @param userHandle                 the account's user handle
 * @param cosePublicKey              the public key in COSE form
 * @param signCount                  the last signature counter
 * @param aaguid                     the AAGUID, or {@code null}
 * @param transports                 the names of the {@link KeyTransport} constants
 * @param attestationFormat          the attestation format
 * @param attestationTrust           the name of the {@link AttestationTrust} constant
 * @param discoverable               {@code credProps.rk}, or {@code null}
 * @param userVerifiedAtRegistration the UV flag at registration
 * @param backupEligible             the BE flag
 * @param backupState                the BS flag
 * @param label                      the holder's label
 * @param status                     the name of the {@link KeyStatus} constant
 * @param createdAt                  registration time
 * @param lastUsedAt                 the time of the last assertion, or {@code null}
 * @param version                    the version for compare-and-set
 */
record StoredWebAuthnCredential(String tenant, String subject, String rpId, byte[] credentialId,
                                byte[] userHandle, byte[] cosePublicKey, long signCount,
                                String aaguid, String[] transports, String attestationFormat,
                                String attestationTrust, Boolean discoverable,
                                boolean userVerifiedAtRegistration, boolean backupEligible,
                                boolean backupState, String label, String status,
                                Instant createdAt, Instant lastUsedAt, long version) {

  /** Copies the arrays. */
  StoredWebAuthnCredential {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(rpId, "rpId");
    credentialId = Objects.requireNonNull(credentialId, "credentialId").clone();
    userHandle = Objects.requireNonNull(userHandle, "userHandle").clone();
    cosePublicKey = Objects.requireNonNull(cosePublicKey, "cosePublicKey").clone();
    transports = Objects.requireNonNull(transports, "transports").clone();
    Objects.requireNonNull(attestationFormat, "attestationFormat");
    Objects.requireNonNull(attestationTrust, "attestationTrust");
    Objects.requireNonNull(label, "label");
    Objects.requireNonNull(status, "status");
    Objects.requireNonNull(createdAt, "createdAt");
  }

  /**
   * The stored form of a record.
   *
   * @param record the record; non-null
   * @return the stored form
   */
  static StoredWebAuthnCredential of(WebAuthnCredentialRecord record) {
    return new StoredWebAuthnCredential(record.tenant().value(), record.subject().value(),
        record.rpId(), record.credentialId().bytes(), record.userHandle().bytes(),
        record.cosePublicKey(), record.signCount(), record.aaguid().map(UUID::toString).orElse(null),
        record.transports().stream().map(Enum::name).sorted().toArray(String[]::new),
        record.attestationFormat(), record.attestationTrust().name(),
        record.discoverable().orElse(null), record.userVerifiedAtRegistration(),
        record.backupEligible(), record.backupState(), record.label(), record.status().name(),
        record.createdAt(), record.lastUsedAt().orElse(null), record.version());
  }

  /**
   * The record of the store interface. The constructors and {@code valueOf} of the core types
   * validate the stored values again, so a damaged entry fails loudly instead of being used.
   *
   * @return the record
   */
  WebAuthnCredentialRecord toRecord() {
    Set<KeyTransport> keyTransports = EnumSet.noneOf(KeyTransport.class);
    for (String transport : transports) {
      keyTransports.add(KeyTransport.valueOf(transport));
    }
    return new WebAuthnCredentialRecord(new TenantId(tenant), new SubjectId(subject), rpId,
        new CredentialId(credentialId), new UserHandle(userHandle), cosePublicKey, signCount,
        Optional.ofNullable(aaguid).map(UUID::fromString), keyTransports, attestationFormat,
        AttestationTrust.valueOf(attestationTrust), Optional.ofNullable(discoverable),
        userVerifiedAtRegistration, backupEligible, backupState, label, KeyStatus.valueOf(status),
        createdAt, Optional.ofNullable(lastUsedAt), version);
  }

  /** @return whether the stored key is {@link KeyStatus#ACTIVE}, without building the record */
  boolean usable() {
    return KeyStatus.valueOf(status).usable();
  }

  @Override
  public byte[] credentialId() {
    return credentialId.clone();
  }

  @Override
  public byte[] userHandle() {
    return userHandle.clone();
  }

  @Override
  public byte[] cosePublicKey() {
    return cosePublicKey.clone();
  }

  @Override
  public String[] transports() {
    return transports.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof StoredWebAuthnCredential that && toRecord().equals(that.toRecord());
  }

  @Override
  public int hashCode() {
    return toRecord().hashCode();
  }

  @Override
  public String toString() {
    return "StoredWebAuthnCredential[tenant=" + tenant + ", subject=" + subject + ", rpId=" + rpId
        + ", key=" + SecurityKeyRef.of(credentialId) + ", transports="
        + Arrays.toString(transports) + ", status=" + status + ", signCount=" + signCount
        + ", version=" + version + "]";
  }
}
