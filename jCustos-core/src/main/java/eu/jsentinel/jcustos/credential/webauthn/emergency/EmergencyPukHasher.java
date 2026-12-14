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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatException;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Hashes and checks the PUK of the emergency access with the password pipeline
 * (Architecture-WebAuthn 8.2 of 00.86.00): the PUK is stored only as a KDF hash.
 *
 * <p><strong>Hash.</strong> The canonical PUK ({@link EmergencyPukFormat#canonical}) is hashed
 * by the configured {@link PasswordHashingService} - PBKDF2 by default, Argon2id with
 * {@code jCustos-crypto-bc}, pepper, KDF limiter and verification cost floor included - and the
 * envelope is labelled {@link CredentialType#EMERGENCY_PUK}. The password pipeline accepts only
 * {@link CredentialType#PASSWORD} envelopes, so a PUK hash never verifies as a password, and
 * this class refuses every envelope that is not labelled {@code EMERGENCY_PUK}, a password or
 * recovery-code hash included.</p>
 *
 * <p><strong>Constant cost.</strong> Every check costs one KDF run: against the stored hash, or
 * - when there is none, or it is no PUK hash - the pipeline's dummy verification
 * ({@link PasswordHashingService#verifyAgainstNothing}), so that a wrong PUK is checked like a
 * password (Architecture 8.2, CWE-208). A verification the KDF limiter sheds is not a mismatch:
 * it throws {@link CredentialVerificationUnavailableException}.</p>
 *
 * <p>Immutable and thread-safe as far as the pipeline is.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class EmergencyPukHasher {

  private final PasswordHashingService hashing;
  private final PasswordHashCodec codec;

  /**
   * @param hashing the password hashing pipeline; non-null
   */
  public EmergencyPukHasher(PasswordHashingService hashing) {
    this.hashing = Objects.requireNonNull(hashing, "hashing must not be null");
    this.codec = PasswordHashCodec.DEFAULT;
  }

  /**
   * Hashes a canonical PUK.
   *
   * @param canonicalPuk the PUK as {@link EmergencyPukFormat#canonical} returns it; not
   *                     destroyed here; non-null
   * @return the encoded envelope, labelled {@link CredentialType#EMERGENCY_PUK}
   */
  public String hash(SecretValue canonicalPuk) {
    Objects.requireNonNull(canonicalPuk, "canonicalPuk must not be null");
    char[] puk = canonicalPuk.asChars();
    try {
      return relabel(hashing.hash(puk).encodedHash(), CredentialType.EMERGENCY_PUK);
    } finally {
      Arrays.fill(puk, '\0');
    }
  }

  /**
   * Checks a canonical PUK against the stored hash - exactly one KDF run.
   *
   * @param canonicalPuk the PUK as {@link EmergencyPukFormat#canonical} returns it; not
   *                     destroyed here; non-null
   * @param storedHash   the stored envelope, empty when no PUK is set up; non-null
   * @return {@code true} only when the PUK matches a stored {@code EMERGENCY_PUK} hash
   * @throws CredentialVerificationUnavailableException when the KDF limiter shed the run
   */
  public boolean matches(SecretValue canonicalPuk, Optional<String> storedHash) {
    Objects.requireNonNull(canonicalPuk, "canonicalPuk must not be null");
    Objects.requireNonNull(storedHash, "storedHash must not be null");
    Optional<String> asPassword = storedHash.flatMap(this::storedAsPassword);
    char[] puk = canonicalPuk.asChars();
    try {
      if (asPassword.isEmpty()) {
        CredentialVerificationUnavailableException.throwIfUnavailable(
            hashing.verifyAgainstNothing(puk));
        return false;
      }
      CredentialVerificationResult result = hashing.verify(puk, asPassword.get());
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      return result instanceof CredentialVerificationResult.Verified;
    } finally {
      Arrays.fill(puk, '\0');
    }
  }

  /**
   * @param encoded an encoded envelope; may be {@code null}
   * @return whether it is a readable envelope labelled {@link CredentialType#EMERGENCY_PUK}
   */
  public static boolean isPukHash(String encoded) {
    if (encoded == null || encoded.isBlank()) {
      return false;
    }
    try {
      return PasswordHashCodec.DEFAULT.decode(encoded).envelope().credentialType()
          == CredentialType.EMERGENCY_PUK;
    } catch (PasswordHashFormatException | IllegalArgumentException unreadable) {
      return false;
    }
  }

  /** The stored envelope relabelled for the pipeline, or empty when it is no PUK envelope. */
  private Optional<String> storedAsPassword(String stored) {
    if (!isPukHash(stored)) {
      return Optional.empty();
    }
    return Optional.of(relabel(stored, CredentialType.PASSWORD));
  }

  private String relabel(String encoded, CredentialType type) {
    PasswordHashEnvelope envelope = codec.decode(encoded).envelope();
    return codec.encode(new PasswordHashEnvelope(envelope.formatVersion(), type,
        envelope.algorithm(), envelope.providerId(), envelope.policyVersion(),
        envelope.pepperKeyId(), envelope.parameters(), envelope.innerHash()));
  }
}
