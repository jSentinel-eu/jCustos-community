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
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenMaterial;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * The pending state of a TOTP enrolment (TOTP concept A.4 of 00.86.00; ER07-B concept 3.1): a
 * single-use token of {@link TokenPurpose#TOTP_ENROLMENT} that carries the new, not yet active
 * secret until the first code from the authenticator app confirms it.
 *
 * <p>The secret is held only sealed, bound to the associated data of the credential it will
 * become ({@link eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord#associatedData(
 * eu.jsentinel.jcustos.authorization.api.tenant.TenantId, eu.jsentinel.jcustos.logout.SubjectId,
 * TotpCredentialId)}), so the activation stores it as it is. The token is an opaque hash token:
 * the store holds the hash of the enrolment token as the lookup key and nothing else of it.</p>
 *
 * <p>Persistent single-use token stores keep the record as a value; {@link #toString()} names the
 * owner, the enrolment and the key id of the sealed secret, never its bytes (CWE-532).</p>
 *
 * @param purpose      always {@link TokenPurpose#TOTP_ENROLMENT}
 * @param owner        the account; its key is the subject id
 * @param lookupKey    the hash of the enrolment token; non-blank
 * @param issuedAt     when the enrolment started; non-null
 * @param expiresAt    first instant at which the enrolment can no longer be confirmed; after
 *                     {@code issuedAt}
 * @param state        lifecycle state; non-null
 * @param version      version, increased by every state change; at least 0
 * @param credentialId the id the credential will carry once activated; non-null
 * @param algorithm    the HMAC function of the new credential; non-null
 * @param digits       the code length of the new credential, as {@link TotpParameters} allows
 * @param period       the time step of the new credential, as {@link TotpParameters} allows;
 *                     non-null
 * @param sealed       the new secret, sealed for the credential; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpEnrolmentRecord(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                  Instant issuedAt, Instant expiresAt, SingleUseState state,
                                  long version, TotpCredentialId credentialId,
                                  TotpAlgorithm algorithm, int digits, Duration period,
                                  EncryptedSecret sealed)
    implements SingleUseTokenRecord<TotpEnrolmentRecord> {

  /**
   * Validates the components.
   *
   * @throws IllegalArgumentException for another purpose, a blank lookup key, an expiry not after
   *                                  the issue time, a negative version, or parameters
   *                                  {@link TotpParameters} refuses
   */
  public TotpEnrolmentRecord {
    Objects.requireNonNull(purpose, "purpose");
    if (!TokenPurpose.TOTP_ENROLMENT.equals(purpose)) {
      throw new IllegalArgumentException("a TOTP enrolment record has the purpose "
          + TokenPurpose.TOTP_ENROLMENT.name());
    }
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(lookupKey, "lookupKey");
    if (lookupKey.isBlank()) {
      throw new IllegalArgumentException("lookupKey must not be blank");
    }
    Objects.requireNonNull(issuedAt, "issuedAt");
    Objects.requireNonNull(expiresAt, "expiresAt");
    if (!expiresAt.isAfter(issuedAt)) {
      throw new IllegalArgumentException("expiresAt must be after issuedAt");
    }
    Objects.requireNonNull(state, "state");
    if (version < 0) {
      throw new IllegalArgumentException("version must be >= 0, was " + version);
    }
    Objects.requireNonNull(credentialId, "credentialId");
    Objects.requireNonNull(sealed, "sealed");
    new TotpParameters(algorithm, digits, period, 0); // validates algorithm, digits and period
  }

  /**
   * An open record, version 0, from what the single-use token core minted.
   *
   * @param material     the minted material; non-null, of {@link TokenPurpose#TOTP_ENROLMENT}
   * @param credentialId the id of the credential to be; non-null
   * @param parameters   the parameters of the new credential (the window is not stored);
   *                     non-null
   * @param sealed       the new secret, sealed for the credential; non-null
   * @return the record
   */
  public static TotpEnrolmentRecord of(TokenMaterial material, TotpCredentialId credentialId,
                                       TotpParameters parameters, EncryptedSecret sealed) {
    Objects.requireNonNull(material, "material");
    Objects.requireNonNull(parameters, "parameters");
    return new TotpEnrolmentRecord(material.purpose(), material.owner(), material.lookupKey(),
        material.issuedAt(), material.expiresAt(), SingleUseState.OPEN, 0L, credentialId,
        parameters.algorithm(), parameters.digits(), parameters.period(), sealed);
  }

  /**
   * The parameters of a check of the pending secret.
   *
   * @param window the tolerance window: 0 or {@value TotpParameters#MAX_WINDOW}
   * @return the parameters
   */
  public TotpParameters parameters(int window) {
    return new TotpParameters(algorithm, digits, period, window);
  }

  @Override
  public TotpEnrolmentRecord withState(SingleUseState state, long version) {
    return new TotpEnrolmentRecord(purpose, owner, lookupKey, issuedAt, expiresAt, state, version,
        credentialId, algorithm, digits, period, sealed);
  }

  @Override
  public String toString() {
    return "TotpEnrolmentRecord[owner=" + owner + ", lookupKey=<hash>, issuedAt=" + issuedAt
        + ", expiresAt=" + expiresAt + ", state=" + state + ", version=" + version
        + ", credentialId=" + credentialId.value() + ", algorithm=" + algorithm + ", digits="
        + digits + ", period=" + period + ", sealed=<keyId " + sealed.keyId() + ">]";
  }
}
