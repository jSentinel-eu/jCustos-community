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
import eu.jsentinel.jcustos.credential.InternalAuditEventType;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationResult;
import eu.jsentinel.jcustos.credential.password.CredentialVerificationUnavailableException;
import eu.jsentinel.jcustos.credential.password.PasswordHashingService;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatException;
import eu.jsentinel.jcustos.credential.secret.SecretValue;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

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
 * <p><strong>Three outcomes</strong> (SC003, since 00.87.00). The password pipeline answers a
 * stored hash it cannot verify - a pepper key removed after a rotation, parameters above a
 * lowered maximum, an algorithm, provider or policy version it does not know, an unreadable
 * envelope - like a wrong password, on purpose for passwords (CWE-203). For the PUK that turned
 * the right PUK into a failed attempt and a 24-hour lockout after a documented pepper rotation.
 * {@link #check} tells the cases apart: {@link PukCheck.Match}, {@link PukCheck.Mismatch} - a
 * wrong PUK, or none stored - and {@link PukCheck.Unverifiable} with the pipeline's reason,
 * which does not depend on the presented PUK and reveals nothing about it. Only the
 * classifications that describe the stored hash or the configuration are unverifiable
 * ({@link #UNVERIFIABLE_REASONS}); every other failure stays a mismatch (fail closed: a new
 * classification of the pipeline is counted until it is reviewed). The cost stays one KDF run
 * on every outcome. A PUK that is unverifiable stays unusable; the playbooks name the step that
 * prevents it (use the PUK once before the old pepper key or algorithm is retired).</p>
 *
 * <p>Immutable and thread-safe as far as the pipeline is.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class EmergencyPukHasher {

  /**
   * The failures of the password pipeline that describe the stored hash or the configuration
   * rather than the presented PUK (SC003); {@link #check} reports them as
   * {@link PukCheck.Unverifiable}.
   *
   * @since 00.87.00
   */
  public static final Set<InternalAuditEventType> UNVERIFIABLE_REASONS = Set.copyOf(EnumSet.of(
      InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR,
      InternalAuditEventType.VERIFICATION_FAILED_UNSUPPORTED_FORMAT_VERSION,
      InternalAuditEventType.VERIFICATION_FAILED_UNSUPPORTED_ALGORITHM,
      InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PROVIDER,
      InternalAuditEventType.VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY,
      InternalAuditEventType.VERIFICATION_FAILED_INVALID_PARAMETERS,
      InternalAuditEventType.VERIFICATION_FAILED_NEWER_POLICY_VERSION,
      InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_ERROR,
      // 00.87.00: refusals of the policy, which do not depend on the presented PUK
      InternalAuditEventType.VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED,
      InternalAuditEventType.VERIFICATION_FAILED_PEPPER_REQUIRED,
      InternalAuditEventType.VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED));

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
   * @deprecated since 00.87.00: cannot tell a wrong PUK from a stored hash the pipeline cannot
   *     verify (SC003); use {@link #check}
   */
  @Deprecated(since = "00.87.00")
  public boolean matches(SecretValue canonicalPuk, Optional<String> storedHash) {
    return check(canonicalPuk, storedHash) instanceof PukCheck.Match;
  }

  /**
   * Checks a canonical PUK against the stored hash - exactly one KDF run on every outcome
   * (SC003).
   *
   * @param canonicalPuk the PUK as {@link EmergencyPukFormat#canonical} returns it; not
   *                     destroyed here; non-null
   * @param storedHash   the stored envelope, empty when no PUK is set up; non-null
   * @return {@link PukCheck.Match} when the PUK matches a stored {@code EMERGENCY_PUK} hash;
   *     {@link PukCheck.Mismatch} when it does not or nothing is stored;
   *     {@link PukCheck.Unverifiable} when a stored value is no readable {@code EMERGENCY_PUK}
   *     envelope ({@code VERIFICATION_FAILED_DECODE_ERROR}) or the pipeline fails with one of
   *     {@link #UNVERIFIABLE_REASONS}
   * @throws CredentialVerificationUnavailableException when the KDF limiter shed the run, or when
   *     an active pepper source is unavailable - with or without a stored PUK (SC006)
   * @since 00.87.00
   */
  public PukCheck check(SecretValue canonicalPuk, Optional<String> storedHash) {
    Objects.requireNonNull(canonicalPuk, "canonicalPuk must not be null");
    Objects.requireNonNull(storedHash, "storedHash must not be null");
    Optional<String> asPassword = storedHash.flatMap(this::storedAsPassword);
    char[] puk = canonicalPuk.asChars();
    try {
      if (asPassword.isEmpty()) {
        CredentialVerificationUnavailableException.throwIfUnavailable(
            hashing.verifyAgainstNothing(puk));
        if (storedHash.isPresent()) {
          // a stored value that is no PUK envelope: no PUK can match it
          return new PukCheck.Unverifiable(InternalAuditEventType.VERIFICATION_FAILED_DECODE_ERROR,
              pepperKeyIdOf(storedHash.get()));
        }
        return new PukCheck.Mismatch();
      }
      CredentialVerificationResult result = hashing.verify(puk, asPassword.get());
      CredentialVerificationUnavailableException.throwIfUnavailable(result);
      return switch (result) {
        case CredentialVerificationResult.Verified verified -> new PukCheck.Match();
        case CredentialVerificationResult.Failed failed
            when UNVERIFIABLE_REASONS.contains(failed.internalAuditEventType()) ->
            new PukCheck.Unverifiable(failed.internalAuditEventType(),
                pepperKeyIdOf(storedHash.get()));
        default -> new PukCheck.Mismatch();
      };
    } finally {
      Arrays.fill(puk, '\0');
    }
  }

  /** The pepper key id of a readable envelope; empty otherwise. */
  private Optional<String> pepperKeyIdOf(String encoded) {
    if (encoded == null || encoded.isBlank()) {
      return Optional.empty();
    }
    try {
      return codec.decode(encoded).envelope().pepperKeyId();
    } catch (PasswordHashFormatException | IllegalArgumentException unreadable) {
      return Optional.empty();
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
