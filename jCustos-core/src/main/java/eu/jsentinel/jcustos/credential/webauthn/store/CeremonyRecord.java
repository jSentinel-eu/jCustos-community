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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * A pending WebAuthn ceremony as a single-use token (Architecture 3.5, 6.5 of 00.86.00; ER07-B
 * concept 3.1): the challenge and everything it is bound to. Kept in a
 * {@code SingleUseTokenStore<CeremonyRecord>} under the purpose
 * {@link TokenPurpose#WEBAUTHN_CEREMONY}, or since 00.87.00
 * {@link TokenPurpose#WEBAUTHN_PASSWORDLESS_CEREMONY} for a passwordless sign-in
 * ({@link WebAuthnCeremonyStore#purposeOf}); {@link WebAuthnCeremonyStore} issues and consumes
 * it. The record does not tie the purpose to the kind, so that a passwordless ceremony stored
 * under {@code WEBAUTHN_CEREMONY} before 00.87.00 can still be read; the store never accepts it
 * for another kind.
 *
 * <ul>
 *   <li>The {@linkplain #owner() owner} is the tenant and the hex SHA-256 of the binding
 *       ({@link eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding#digest()}), so the
 *       store bounds the pending ceremonies per session or transaction.</li>
 *   <li>The {@linkplain #lookupKey() lookup key} is the hex SHA-256 of the
 *       {@link eu.jsentinel.jcustos.credential.webauthn.CeremonyId}; the store never sees the
 *       handle the browser holds.</li>
 *   <li>{@link #toString()} shows neither the challenge nor the binding digest.</li>
 * </ul>
 *
 * <p>The record checks the combinations a ceremony can have: an account exactly when the kind
 * {@linkplain CeremonyKind#namesAccount() names one}, an accepted key class exactly for a
 * {@linkplain CeremonyKind#isRegistration() registration}, and for a passwordless sign-in
 * required user verification and no key list.</p>
 *
 * @param purpose          what the token is for, normally
 *                         {@link WebAuthnCeremonyStore#purposeOf} of {@code kind}
 * @param owner            tenant and binding digest
 * @param lookupKey        hex SHA-256 of the ceremony id
 * @param issuedAt         when the ceremony started
 * @param expiresAt        first instant at which it is refused; after {@code issuedAt}
 * @param state            lifecycle state
 * @param version          version, increased by every state change
 * @param kind             what the ceremony is for
 * @param rpId             the RP ID of the ceremony
 * @param challenge        the challenge, {@value #MIN_CHALLENGE_LENGTH} to
 *                         {@value #MAX_CHALLENGE_LENGTH} random bytes
 * @param subject          the account, for every kind but a passwordless sign-in
 * @param userHandle       the account's {@code user.id}, when the ceremony names it
 * @param userVerification the UV requirement
 * @param acceptedKeys     the accepted key class of a registration
 * @param credentialIds    the excluded keys (registration) or allowed keys (sign-in)
 * @param removalEpoch     for a registration, the {@link WebAuthnCredentialStore#removalEpoch()}
 *                         read when it started; the key is stored only while the epoch is
 *                         unchanged (SC048, since 00.87.00). {@code 0} for a sign-in, where it
 *                         has no meaning. A ceremony stored before 00.87.00 reads as {@code 0}
 *                         and is refused when it finishes.
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record CeremonyRecord(TokenPurpose purpose,
                             TokenOwner owner,
                             String lookupKey,
                             Instant issuedAt,
                             Instant expiresAt,
                             SingleUseState state,
                             long version,
                             CeremonyKind kind,
                             String rpId,
                             byte[] challenge,
                             Optional<SubjectId> subject,
                             Optional<UserHandle> userHandle,
                             UserVerification userVerification,
                             Optional<AcceptedKeyClass> acceptedKeys,
                             Set<CredentialId> credentialIds,
                             long removalEpoch)
    implements SingleUseTokenRecord<CeremonyRecord> {

  /** Lower bound on the challenge length (WebAuthn Level 3, 13.4.3: at least 16 bytes). */
  public static final int MIN_CHALLENGE_LENGTH = 16;
  /** Upper bound on the challenge length. */
  public static final int MAX_CHALLENGE_LENGTH = 64;

  /**
   * Validates the components and copies the challenge and the key list.
   *
   * @throws IllegalArgumentException for a combination a ceremony cannot have
   */
  public CeremonyRecord {
    Objects.requireNonNull(purpose, "purpose must not be null");
    Objects.requireNonNull(owner, "owner must not be null");
    Objects.requireNonNull(lookupKey, "lookupKey must not be null");
    if (lookupKey.isBlank()) {
      throw new IllegalArgumentException("lookupKey must not be blank");
    }
    Objects.requireNonNull(issuedAt, "issuedAt must not be null");
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    if (!expiresAt.isAfter(issuedAt)) {
      throw new IllegalArgumentException("expiresAt must be after issuedAt");
    }
    Objects.requireNonNull(state, "state must not be null");
    Objects.requireNonNull(kind, "kind must not be null");
    rpId = WebAuthnCredentialRecord.requireRpId(rpId);
    Objects.requireNonNull(challenge, "challenge must not be null");
    if (challenge.length < MIN_CHALLENGE_LENGTH || challenge.length > MAX_CHALLENGE_LENGTH) {
      throw new IllegalArgumentException("a challenge has " + MIN_CHALLENGE_LENGTH + " to "
          + MAX_CHALLENGE_LENGTH + " bytes");
    }
    challenge = challenge.clone();
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(userHandle, "userHandle must not be null");
    Objects.requireNonNull(userVerification, "userVerification must not be null");
    Objects.requireNonNull(acceptedKeys, "acceptedKeys must not be null");
    Objects.requireNonNull(credentialIds, "credentialIds must not be null");
    credentialIds = Set.copyOf(credentialIds);
    if (subject.isPresent() != kind.namesAccount()) {
      throw new IllegalArgumentException("a " + kind + " ceremony "
          + (kind.namesAccount() ? "needs" : "names no") + " account");
    }
    if (acceptedKeys.isPresent() != kind.isRegistration()) {
      throw new IllegalArgumentException("an accepted key class belongs to a registration only");
    }
    if (kind == CeremonyKind.PASSWORDLESS) {
      if (userHandle.isPresent() || !credentialIds.isEmpty()) {
        throw new IllegalArgumentException("a passwordless sign-in names no account and no keys");
      }
      if (userVerification != UserVerification.REQUIRED) {
        throw new IllegalArgumentException("a passwordless sign-in always requires user "
            + "verification");
      }
    }
  }

  /**
   * The record without a removal epoch - the shape before 00.87.00; a registration built this
   * way carries the epoch {@code 0} and is refused when it finishes, unless the store's epoch is
   * {@code 0} by chance.
   *
   * @throws IllegalArgumentException for a combination a ceremony cannot have
   */
  public CeremonyRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                        Instant issuedAt, Instant expiresAt, SingleUseState state, long version,
                        CeremonyKind kind, String rpId, byte[] challenge,
                        Optional<SubjectId> subject, Optional<UserHandle> userHandle,
                        UserVerification userVerification,
                        Optional<AcceptedKeyClass> acceptedKeys,
                        Set<CredentialId> credentialIds) {
    this(purpose, owner, lookupKey, issuedAt, expiresAt, state, version, kind, rpId, challenge,
        subject, userHandle, userVerification, acceptedKeys, credentialIds, 0L);
  }

  @Override
  public byte[] challenge() {
    return challenge.clone();
  }

  @Override
  public CeremonyRecord withState(SingleUseState newState, long newVersion) {
    return new CeremonyRecord(purpose, owner, lookupKey, issuedAt, expiresAt, newState,
        newVersion, kind, rpId, challenge, subject, userHandle, userVerification, acceptedKeys,
        credentialIds, removalEpoch);
  }

  /**
   * Whether the ceremony was issued for the binding with {@code bindingDigest}, compared in
   * constant time.
   *
   * @param bindingDigest the digest of the binding that presents the ceremony; non-null
   * @return {@code true} when the owner key is the hex form of {@code bindingDigest}
   */
  public boolean boundTo(byte[] bindingDigest) {
    Objects.requireNonNull(bindingDigest, "bindingDigest must not be null");
    byte[] presented = HexFormat.of().formatHex(bindingDigest).getBytes(StandardCharsets.US_ASCII);
    return MessageDigest.isEqual(owner.key().getBytes(StandardCharsets.US_ASCII), presented);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof CeremonyRecord that
        && version == that.version
        && purpose.equals(that.purpose)
        && owner.equals(that.owner)
        && lookupKey.equals(that.lookupKey)
        && issuedAt.equals(that.issuedAt)
        && expiresAt.equals(that.expiresAt)
        && state == that.state
        && kind == that.kind
        && rpId.equals(that.rpId)
        && Arrays.equals(challenge, that.challenge)
        && subject.equals(that.subject)
        && userHandle.equals(that.userHandle)
        && userVerification == that.userVerification
        && acceptedKeys.equals(that.acceptedKeys)
        && credentialIds.equals(that.credentialIds)
        && removalEpoch == that.removalEpoch;
  }

  @Override
  public int hashCode() {
    return Objects.hash(purpose, owner, lookupKey, state, version, kind);
  }

  @Override
  public String toString() {
    return "CeremonyRecord[purpose=" + purpose.name() + ", tenant=" + owner.tenant().value()
        + ", kind=" + kind + ", rpId=" + rpId + ", subject="
        + subject.map(SubjectId::value).orElse("none") + ", userVerification="
        + userVerification + ", keys=" + credentialIds.size() + ", issuedAt=" + issuedAt
        + ", expiresAt=" + expiresAt + ", state=" + state + ", version=" + version + "]";
  }
}
