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
import eu.jsentinel.jcustos.credential.token.single.TokenMaterial;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * A one-time enrolment link as a single-use token (Architecture 3.5, 5.8, 8 of 00.86.00; ER07-B
 * concept 3.1): the link lets its holder register new security keys for one account and
 * nothing else. Kept in a {@code SingleUseTokenStore<EnrolmentLinkRecord>} under the purpose
 * {@link TokenPurpose#ENROLMENT_LINK} with the selector as lookup key and the SHA-256 of the
 * verifier as digest; {@link EnrolmentLinkStore} issues and redeems it.
 *
 * <p>The owner key is the account's {@link SubjectId}. {@link #toString()} never shows the
 * verifier digest.</p>
 *
 * @param purpose        what the token is for, normally {@link TokenPurpose#ENROLMENT_LINK}
 * @param owner          tenant and subject id of the account
 * @param lookupKey      the selector
 * @param verifierDigest SHA-256 of the verifier
 * @param issuedAt       when the link was issued
 * @param expiresAt      first instant at which it no longer works; after {@code issuedAt}
 * @param state          lifecycle state
 * @param version        version, increased by every state change
 * @param reason         why the link was issued
 * @param rpId           the RP ID the link registers keys for
 * @param issuedBy       the administrator who issued it; required for
 *                       {@link EnrolmentLinkPurpose#ADMIN_RESET}, absent for
 *                       {@link EnrolmentLinkPurpose#EMERGENCY} (the host command runs outside any
 *                       session)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EnrolmentLinkRecord(TokenPurpose purpose,
                                  TokenOwner owner,
                                  String lookupKey,
                                  byte[] verifierDigest,
                                  Instant issuedAt,
                                  Instant expiresAt,
                                  SingleUseState state,
                                  long version,
                                  EnrolmentLinkPurpose reason,
                                  String rpId,
                                  Optional<SubjectId> issuedBy)
    implements SingleUseTokenRecord<EnrolmentLinkRecord> {

  /**
   * Validates the components and copies the digest.
   *
   * @throws IllegalArgumentException when the issuer does not fit the reason
   */
  public EnrolmentLinkRecord {
    Objects.requireNonNull(purpose, "purpose must not be null");
    Objects.requireNonNull(owner, "owner must not be null");
    Objects.requireNonNull(lookupKey, "lookupKey must not be null");
    if (lookupKey.isBlank()) {
      throw new IllegalArgumentException("lookupKey must not be blank");
    }
    Objects.requireNonNull(verifierDigest, "verifierDigest must not be null");
    verifierDigest = verifierDigest.clone();
    Objects.requireNonNull(issuedAt, "issuedAt must not be null");
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    if (!expiresAt.isAfter(issuedAt)) {
      throw new IllegalArgumentException("expiresAt must be after issuedAt");
    }
    Objects.requireNonNull(state, "state must not be null");
    Objects.requireNonNull(reason, "reason must not be null");
    rpId = WebAuthnCredentialRecord.requireRpId(rpId);
    Objects.requireNonNull(issuedBy, "issuedBy must not be null");
    if (reason == EnrolmentLinkPurpose.ADMIN_RESET && issuedBy.isEmpty()) {
      throw new IllegalArgumentException("an administrative reset names its administrator");
    }
    if (reason == EnrolmentLinkPurpose.EMERGENCY && issuedBy.isPresent()) {
      throw new IllegalArgumentException("an emergency link is issued on the host, by no account");
    }
  }

  /**
   * An open record, version 0, from what the single-use service minted.
   *
   * @param material the minted material; non-null
   * @param reason   why the link is issued; non-null
   * @param rpId     the RP ID; non-blank
   * @param issuedBy the administrator, for {@link EnrolmentLinkPurpose#ADMIN_RESET}
   * @return the record
   */
  public static EnrolmentLinkRecord of(TokenMaterial material, EnrolmentLinkPurpose reason,
                                       String rpId, Optional<SubjectId> issuedBy) {
    Objects.requireNonNull(material, "material must not be null");
    return new EnrolmentLinkRecord(material.purpose(), material.owner(), material.lookupKey(),
        material.verifierDigest(), material.issuedAt(), material.expiresAt(),
        SingleUseState.OPEN, 0L, reason, rpId, issuedBy);
  }

  /** @return the account the link registers keys for */
  public SubjectId subject() {
    return SubjectId.of(owner.key());
  }

  @Override
  public byte[] verifierDigest() {
    return verifierDigest.clone();
  }

  @Override
  public EnrolmentLinkRecord withState(SingleUseState newState, long newVersion) {
    return new EnrolmentLinkRecord(purpose, owner, lookupKey, verifierDigest, issuedAt,
        expiresAt, newState, newVersion, reason, rpId, issuedBy);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof EnrolmentLinkRecord that
        && version == that.version
        && purpose.equals(that.purpose)
        && owner.equals(that.owner)
        && lookupKey.equals(that.lookupKey)
        && Arrays.equals(verifierDigest, that.verifierDigest)
        && issuedAt.equals(that.issuedAt)
        && expiresAt.equals(that.expiresAt)
        && state == that.state
        && reason == that.reason
        && rpId.equals(that.rpId)
        && issuedBy.equals(that.issuedBy);
  }

  @Override
  public int hashCode() {
    return Objects.hash(purpose, owner, lookupKey, state, version, reason);
  }

  @Override
  public String toString() {
    return "EnrolmentLinkRecord[purpose=" + purpose.name() + ", owner=" + owner
        + ", lookupKey=" + lookupKey + ", verifierDigest=<redacted>, issuedAt=" + issuedAt
        + ", expiresAt=" + expiresAt + ", state=" + state + ", version=" + version
        + ", reason=" + reason + ", rpId=" + rpId + ", issuedBy="
        + issuedBy.map(SubjectId::value).orElse("host") + "]";
  }
}
