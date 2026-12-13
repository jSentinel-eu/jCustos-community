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

import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * A {@link TotpCredentialRecord} as it is stored in {@code Tables.totpCredentials} (00.86.00,
 * T2). Plain components only - strings, numbers, instants and the sealed bytes - so that the
 * stored format does not depend on the shape of the core record, on {@link Optional} or on enum
 * constants: {@link #lastUsedAt} is {@code null} while no code was accepted after the activation.
 *
 * <p>A stored type: its name and its components are part of the stored format. The sealed bytes
 * are copied on the way in and out; {@link #toString()} never shows them (CWE-532). The plaintext
 * secret is never stored.</p>
 *
 * @param tenant           the tenant value
 * @param subject          the subject value
 * @param credentialId     the enrolment id
 * @param algorithm        the name of the {@link TotpAlgorithm} constant
 * @param digits           the code length
 * @param periodSeconds    the time step in seconds
 * @param keyId            the id of the sealing key
 * @param nonce            the nonce of the sealed secret
 * @param ciphertext       the ciphertext of the sealed secret with its tag
 * @param lastAcceptedStep the last accepted step, or -1
 * @param createdAt        the activation time
 * @param lastUsedAt       the time of the last accepted code, or {@code null}
 * @param version          the version for compare-and-set
 */
record StoredTotpCredential(String tenant, String subject, String credentialId, String algorithm,
                            int digits, long periodSeconds, String keyId, byte[] nonce,
                            byte[] ciphertext, long lastAcceptedStep, Instant createdAt,
                            Instant lastUsedAt, long version) {

  /** Copies the sealed bytes. */
  StoredTotpCredential {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(credentialId, "credentialId");
    Objects.requireNonNull(algorithm, "algorithm");
    Objects.requireNonNull(keyId, "keyId");
    nonce = Objects.requireNonNull(nonce, "nonce").clone();
    ciphertext = Objects.requireNonNull(ciphertext, "ciphertext").clone();
    Objects.requireNonNull(createdAt, "createdAt");
  }

  /**
   * The stored form of a record.
   *
   * @param record the record; non-null
   * @return the stored form
   */
  static StoredTotpCredential of(TotpCredentialRecord record) {
    EncryptedSecret sealed = record.sealed();
    return new StoredTotpCredential(record.tenant().value(), record.subject().value(),
        record.credentialId().value(), record.algorithm().name(), record.digits(),
        record.period().toSeconds(), sealed.keyId(), sealed.nonce(), sealed.ciphertext(),
        record.lastAcceptedStep(), record.createdAt(), record.lastUsedAt().orElse(null),
        record.version());
  }

  /**
   * The record of the store interface. The constructors of the core types validate the stored
   * values again, so a damaged entry fails loudly instead of being used.
   *
   * @return the record
   */
  TotpCredentialRecord toRecord() {
    return new TotpCredentialRecord(new TenantId(tenant), new SubjectId(subject),
        new TotpCredentialId(credentialId), TotpAlgorithm.valueOf(algorithm), digits,
        Duration.ofSeconds(periodSeconds), new EncryptedSecret(keyId, nonce, ciphertext),
        lastAcceptedStep, createdAt, Optional.ofNullable(lastUsedAt), version);
  }

  @Override
  public byte[] nonce() {
    return nonce.clone();
  }

  @Override
  public byte[] ciphertext() {
    return ciphertext.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof StoredTotpCredential that && toRecord().equals(that.toRecord());
  }

  @Override
  public int hashCode() {
    return toRecord().hashCode();
  }

  @Override
  public String toString() {
    return "StoredTotpCredential[tenant=" + tenant + ", subject=" + subject + ", credentialId="
        + credentialId + ", keyId=" + keyId + ", sealed=<redacted>, lastAcceptedStep="
        + lastAcceptedStep + ", version=" + version + "]";
  }
}
