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
package eu.jsentinel.jcustos.credential.webauthn.recovery;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenMaterial;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * The stored half of one recovery code (Architecture 3.2 of 00.86.00): its owner, the lookup
 * key derived from the code's selector, the KDF hash of the code, and the generation it belongs
 * to. Never the code itself.
 *
 * <p>The hash is an encoded {@code PasswordHashEnvelope} labelled
 * {@link eu.jsentinel.jcustos.credential.CredentialType#RECOVERY_CODE}; it travels as the
 * {@linkplain #verifierDigest() verifier digest} of the single-use token core (ER07-B), in UTF-8.
 * Such envelopes live only in the recovery-code store, never in the credential store, so a
 * reader older than 00.86.00 never meets one in a password record.</p>
 *
 * <p>Defensive copies of the hash on the way in and out; {@link #toString()} never shows it
 * (CWE-522, CWE-209).</p>
 *
 * @param purpose        always {@link TokenPurpose#RECOVERY_CODE}
 * @param owner          the account; its key is the subject id
 * @param lookupKey      digest of tenant, subject and selector ({@link RecoveryCodeFormat})
 * @param verifierDigest the encoded KDF envelope of the code, in UTF-8; non-empty
 * @param issuedAt       when the generation was issued
 * @param expiresAt      first instant at which the code no longer works; after {@code issuedAt}
 * @param state          lifecycle state
 * @param version        version, increased by every state change
 * @param generation     the generation of the code; at least one
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record RecoveryCodeRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                 byte[] verifierDigest, Instant issuedAt, Instant expiresAt,
                                 SingleUseState state, long version, long generation)
    implements SingleUseTokenRecord<RecoveryCodeRecord> {

  /**
   * Validates the components and copies the hash.
   *
   * @throws IllegalArgumentException for another purpose, a blank lookup key, an empty hash, an
   *                                  expiry not after the issue time or a generation below one
   */
  public RecoveryCodeRecord {
    Objects.requireNonNull(purpose, "purpose");
    if (!TokenPurpose.RECOVERY_CODE.equals(purpose)) {
      throw new IllegalArgumentException("a recovery code record has the purpose "
          + TokenPurpose.RECOVERY_CODE.name());
    }
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(lookupKey, "lookupKey");
    if (lookupKey.isBlank()) {
      throw new IllegalArgumentException("lookupKey must not be blank");
    }
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    if (verifierDigest.length == 0) {
      throw new IllegalArgumentException("a recovery code record carries the hash of its code");
    }
    verifierDigest = verifierDigest.clone();
    Objects.requireNonNull(issuedAt, "issuedAt");
    Objects.requireNonNull(expiresAt, "expiresAt");
    if (!expiresAt.isAfter(issuedAt)) {
      throw new IllegalArgumentException("expiresAt must be after issuedAt");
    }
    Objects.requireNonNull(state, "state");
    if (generation < 1) {
      throw new IllegalArgumentException("generation must be >= 1, was " + generation);
    }
  }

  /**
   * An open record, version 0, from what the single-use token core minted.
   *
   * @param material   the minted material; non-null, of {@link TokenPurpose#RECOVERY_CODE}
   * @param generation the generation; at least one
   * @return the record
   */
  public static RecoveryCodeRecord of(TokenMaterial material, long generation) {
    Objects.requireNonNull(material, "material");
    return new RecoveryCodeRecord(material.purpose(), material.owner(), material.lookupKey(),
        material.verifierDigest(), material.issuedAt(), material.expiresAt(),
        SingleUseState.OPEN, 0L, generation);
  }

  @Override
  public byte[] verifierDigest() {
    return verifierDigest.clone();
  }

  /**
   * The encoded KDF envelope of the code.
   *
   * @return the envelope string, labelled {@code RECOVERY_CODE}
   */
  public String encodedHash() {
    return new String(verifierDigest, StandardCharsets.UTF_8);
  }

  @Override
  public RecoveryCodeRecord withState(SingleUseState state, long version) {
    return new RecoveryCodeRecord(purpose, owner, lookupKey, verifierDigest, issuedAt,
        expiresAt, state, version, generation);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof RecoveryCodeRecord that
        && version == that.version
        && generation == that.generation
        && purpose.equals(that.purpose)
        && owner.equals(that.owner)
        && lookupKey.equals(that.lookupKey)
        && Arrays.equals(verifierDigest, that.verifierDigest)
        && issuedAt.equals(that.issuedAt)
        && expiresAt.equals(that.expiresAt)
        && state == that.state;
  }

  @Override
  public int hashCode() {
    return Objects.hash(purpose, owner, lookupKey, Arrays.hashCode(verifierDigest), issuedAt,
        expiresAt, state, version, generation);
  }

  @Override
  public String toString() {
    return "RecoveryCodeRecord[owner=" + owner + ", lookupKey=" + lookupKey
        + ", hash=<redacted>, issuedAt=" + issuedAt + ", expiresAt=" + expiresAt + ", state="
        + state + ", version=" + version + ", generation=" + generation + "]";
  }
}
