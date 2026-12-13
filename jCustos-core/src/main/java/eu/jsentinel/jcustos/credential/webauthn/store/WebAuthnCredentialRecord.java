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
package eu.jsentinel.jcustos.credential.webauthn.store;

import eu.jsentinel.jcustos.audit.SecurityKeyRef;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.text.Normalizer;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * A registered security key or passkey (Architecture 3.1 of 00.86.00): its owner, the public
 * key, the signature counter, what the attestation proved and the key's status. Nothing in it is
 * secret, but the credential id names the key, so {@link #toString()} shows only its
 * {@linkplain SecurityKeyRef reference} and never the public key (Architecture 3, 6.8).
 *
 * <p>Immutable; the {@code byte[]} is copied in and out. The raw attestation is not kept (open
 * point 12), only its format, the trust result and the AAGUID.</p>
 *
 * <p>The record changes only through its {@code with…} and {@link #afterAssertion} methods,
 * which return a copy with the {@linkplain #version() version} increased by one. A store accepts
 * a change only as compare-and-set against the stored version and only if
 * {@link #requireSuccessor} accepts it: the identity stays, the counter never goes backwards,
 * and {@link KeyStatus#REVOKED} is final.</p>
 *
 * @param tenant                     the owner's tenant; non-null
 * @param subject                    the owner; non-null
 * @param rpId                       the RP ID the key was registered under; non-blank
 * @param credentialId               the authenticator's id of the key; unique per RP ID; non-null
 * @param userHandle                 the account's WebAuthn {@code user.id} at the RP; non-null
 * @param cosePublicKey              the public key in COSE form; not empty
 * @param signCount                  last signature counter, an unsigned 32-bit value; {@code 0}
 *                                   that never rose means the authenticator does not count
 * @param aaguid                     the authenticator model, absent when it reported zeros
 * @param transports                 transports reported at registration
 * @param attestationFormat          format of the attestation statement, for example
 *                                   {@code packed}; non-blank, at most
 *                                   {@value #MAX_ATTESTATION_FORMAT_LENGTH} characters
 * @param attestationTrust           what the attestation proved
 * @param discoverable               {@code credProps.rk}, if the client reported it
 * @param userVerifiedAtRegistration the UV flag at registration
 * @param backupEligible             the BE flag; {@code false} for a device-bound key
 * @param backupState                the BS flag as last seen; only with {@code backupEligible}
 * @param label                      the holder's name for the key; normalised (NFKC, stripped),
 *                                   1 to {@value #MAX_LABEL_LENGTH} characters, no control
 *                                   characters
 * @param status                     the key's status
 * @param createdAt                  registration time
 * @param lastUsedAt                 time of the last successful assertion
 * @param version                    version for compare-and-set; at least 0
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record WebAuthnCredentialRecord(TenantId tenant,
                                       SubjectId subject,
                                       String rpId,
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
                                       String label,
                                       KeyStatus status,
                                       Instant createdAt,
                                       Optional<Instant> lastUsedAt,
                                       long version) {

  /** The signature counter is an unsigned 32-bit value. */
  public static final long MAX_SIGN_COUNT = 0xFFFF_FFFFL;
  /** Upper bound on the length of a label, after normalisation. */
  public static final int MAX_LABEL_LENGTH = 64;
  /** Upper bound on the length of an RP ID (a domain name). */
  public static final int MAX_RP_ID_LENGTH = 253;
  /** Upper bound on the length of the attestation format identifier. */
  public static final int MAX_ATTESTATION_FORMAT_LENGTH = 32;

  /**
   * Validates the components, normalises the label and copies the public key and the
   * transports.
   *
   * @throws IllegalArgumentException for a component out of range, a backup state without
   *                                  backup eligibility, or an unusable label
   */
  public WebAuthnCredentialRecord {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    rpId = requireRpId(rpId);
    Objects.requireNonNull(credentialId, "credentialId must not be null");
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(cosePublicKey, "cosePublicKey must not be null");
    if (cosePublicKey.length == 0) {
      throw new IllegalArgumentException("cosePublicKey must not be empty");
    }
    cosePublicKey = cosePublicKey.clone();
    if (signCount < 0 || signCount > MAX_SIGN_COUNT) {
      throw new IllegalArgumentException("signCount must be an unsigned 32-bit value");
    }
    Objects.requireNonNull(aaguid, "aaguid must not be null");
    Objects.requireNonNull(transports, "transports must not be null");
    transports = Set.copyOf(transports);
    Objects.requireNonNull(attestationFormat, "attestationFormat must not be null");
    if (attestationFormat.isBlank() || attestationFormat.length() > MAX_ATTESTATION_FORMAT_LENGTH) {
      throw new IllegalArgumentException("attestationFormat must have 1 to "
          + MAX_ATTESTATION_FORMAT_LENGTH + " characters");
    }
    Objects.requireNonNull(attestationTrust, "attestationTrust must not be null");
    Objects.requireNonNull(discoverable, "discoverable must not be null");
    if (backupState && !backupEligible) {
      // WebAuthn Level 3, 6.1: BS = 1 with BE = 0 is an invalid combination.
      throw new IllegalArgumentException("backupState requires backupEligible");
    }
    label = normalizeLabel(label);
    Objects.requireNonNull(status, "status must not be null");
    Objects.requireNonNull(createdAt, "createdAt must not be null");
    Objects.requireNonNull(lastUsedAt, "lastUsedAt must not be null");
    if (version < 0) {
      throw new IllegalArgumentException("version must be >= 0");
    }
  }

  /**
   * Normalises a label the way the record stores it: NFKC, stripped.
   *
   * @param label the label as entered; non-null
   * @return the normalised label
   * @throws IllegalArgumentException when the normalised label is blank, longer than
   *                                  {@value #MAX_LABEL_LENGTH} characters or contains a control
   *                                  character
   */
  public static String normalizeLabel(String label) {
    Objects.requireNonNull(label, "label must not be null");
    String normalized = Normalizer.normalize(label, Normalizer.Form.NFKC).strip();
    if (normalized.isEmpty()
        || normalized.codePointCount(0, normalized.length()) > MAX_LABEL_LENGTH) {
      throw new IllegalArgumentException("label must have 1 to " + MAX_LABEL_LENGTH
          + " characters");
    }
    if (normalized.codePoints().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("label must not contain control characters");
    }
    return normalized;
  }

  /**
   * Checks an RP ID: non-blank, at most {@value #MAX_RP_ID_LENGTH} characters, no whitespace.
   *
   * @param rpId the RP ID; non-null
   * @return {@code rpId}
   */
  static String requireRpId(String rpId) {
    Objects.requireNonNull(rpId, "rpId must not be null");
    if (rpId.isBlank() || rpId.length() > MAX_RP_ID_LENGTH
        || rpId.chars().anyMatch(Character::isWhitespace)) {
      throw new IllegalArgumentException("rpId must have 1 to " + MAX_RP_ID_LENGTH
          + " characters without whitespace");
    }
    return rpId;
  }

  @Override
  public byte[] cosePublicKey() {
    return cosePublicKey.clone();
  }

  /**
   * The copy after a successful assertion: the counter and backup state the authenticator
   * reported, and the time of use.
   *
   * @param newSignCount   the counter the authenticator reported; not below {@link #signCount()}
   * @param newBackupState the BS flag the authenticator reported
   * @param usedAt         the time of the assertion; non-null
   * @return the copy, version increased by one
   * @throws IllegalArgumentException when the counter would go backwards; a regression is
   *                                  recorded with {@link #withStatus} instead
   */
  public WebAuthnCredentialRecord afterAssertion(long newSignCount, boolean newBackupState,
                                                 Instant usedAt) {
    Objects.requireNonNull(usedAt, "usedAt must not be null");
    if (newSignCount < signCount) {
      throw new IllegalArgumentException("the signature counter never goes backwards in the store");
    }
    return new WebAuthnCredentialRecord(tenant, subject, rpId, credentialId, userHandle,
        cosePublicKey, newSignCount, aaguid, transports, attestationFormat, attestationTrust,
        discoverable, userVerifiedAtRegistration, backupEligible, newBackupState, label, status,
        createdAt, Optional.of(usedAt), version + 1);
  }

  /**
   * The copy with a new label.
   *
   * @param newLabel the label as entered; normalised like the constructor does
   * @return the copy, version increased by one
   */
  public WebAuthnCredentialRecord withLabel(String newLabel) {
    return new WebAuthnCredentialRecord(tenant, subject, rpId, credentialId, userHandle,
        cosePublicKey, signCount, aaguid, transports, attestationFormat, attestationTrust,
        discoverable, userVerifiedAtRegistration, backupEligible, backupState, newLabel, status,
        createdAt, lastUsedAt, version + 1);
  }

  /**
   * The copy with a new status.
   *
   * @param newStatus the status; non-null
   * @return the copy, version increased by one
   * @throws IllegalStateException when the key is {@link KeyStatus#REVOKED} and
   *                               {@code newStatus} is another status
   */
  public WebAuthnCredentialRecord withStatus(KeyStatus newStatus) {
    Objects.requireNonNull(newStatus, "newStatus must not be null");
    if (status == KeyStatus.REVOKED && newStatus != KeyStatus.REVOKED) {
      throw new IllegalStateException("a revoked key stays revoked");
    }
    return new WebAuthnCredentialRecord(tenant, subject, rpId, credentialId, userHandle,
        cosePublicKey, signCount, aaguid, transports, attestationFormat, attestationTrust,
        discoverable, userVerifiedAtRegistration, backupEligible, backupState, label, newStatus,
        createdAt, lastUsedAt, version + 1);
  }

  /** @return {@code true} when the key may sign in ({@link KeyStatus#ACTIVE}) */
  public boolean usable() {
    return status.usable();
  }

  /** @return {@code true} when the key cannot leave its device (BE = 0) */
  public boolean deviceBound() {
    return !backupEligible;
  }

  /** @return the reference of the credential id for logs and the audit trail */
  public String keyRef() {
    return SecurityKeyRef.of(credentialId.bytes());
  }

  /**
   * Whether {@code other} is the same key of the same owner, registered with the same facts:
   * every component except counter, backup state, label, status, last use and version.
   *
   * @param other the record to compare with; non-null
   * @return {@code true} when the identity is the same
   */
  public boolean sameIdentity(WebAuthnCredentialRecord other) {
    Objects.requireNonNull(other, "other must not be null");
    return tenant.equals(other.tenant)
        && subject.equals(other.subject)
        && rpId.equals(other.rpId)
        && credentialId.equals(other.credentialId)
        && userHandle.equals(other.userHandle)
        && Arrays.equals(cosePublicKey, other.cosePublicKey)
        && aaguid.equals(other.aaguid)
        && transports.equals(other.transports)
        && attestationFormat.equals(other.attestationFormat)
        && attestationTrust == other.attestationTrust
        && discoverable.equals(other.discoverable)
        && userVerifiedAtRegistration == other.userVerifiedAtRegistration
        && backupEligible == other.backupEligible
        && createdAt.equals(other.createdAt);
  }

  /**
   * The check every {@link WebAuthnCredentialStore} applies to a compare-and-set, so that the
   * in-memory and the persistent stores refuse the same changes: same identity, version
   * increased by exactly one, counter not lower, and no way out of {@link KeyStatus#REVOKED}.
   *
   * @param expected the record the caller read; non-null
   * @param updated  the record the caller wants stored; non-null
   * @throws IllegalArgumentException when {@code updated} is no successor of {@code expected}
   */
  public static void requireSuccessor(WebAuthnCredentialRecord expected,
                                      WebAuthnCredentialRecord updated) {
    Objects.requireNonNull(expected, "expected must not be null");
    Objects.requireNonNull(updated, "updated must not be null");
    if (!expected.sameIdentity(updated)) {
      throw new IllegalArgumentException("an update must keep the identity of the key");
    }
    if (updated.version != expected.version + 1) {
      throw new IllegalArgumentException("an update must increase the version by exactly one");
    }
    if (updated.signCount < expected.signCount) {
      throw new IllegalArgumentException("the signature counter never goes backwards in the store");
    }
    if (expected.status == KeyStatus.REVOKED && updated.status != KeyStatus.REVOKED) {
      throw new IllegalArgumentException("a revoked key stays revoked");
    }
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof WebAuthnCredentialRecord that
        && sameIdentity(that)
        && signCount == that.signCount
        && backupState == that.backupState
        && label.equals(that.label)
        && status == that.status
        && lastUsedAt.equals(that.lastUsedAt)
        && version == that.version;
  }

  @Override
  public int hashCode() {
    return Objects.hash(tenant, subject, rpId, credentialId, signCount, status, version);
  }

  @Override
  public String toString() {
    return "WebAuthnCredentialRecord[tenant=" + tenant.value() + ", subject=" + subject.value()
        + ", rpId=" + rpId + ", key=" + keyRef() + ", signCount=" + signCount
        + ", aaguid=" + aaguid.map(UUID::toString).orElse("none")
        + ", attestationFormat=" + attestationFormat + ", attestationTrust=" + attestationTrust
        + ", backupEligible=" + backupEligible + ", status=" + status + ", version=" + version
        + "]";
  }
}
