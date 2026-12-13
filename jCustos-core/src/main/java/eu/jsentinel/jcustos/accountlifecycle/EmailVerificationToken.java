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
package eu.jsentinel.jcustos.accountlifecycle;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.token.single.SingleUseState;
import eu.jsentinel.jcustos.credential.token.single.SingleUseTokenRecord;
import eu.jsentinel.jcustos.credential.token.single.TokenMaterial;
import eu.jsentinel.jcustos.credential.token.single.TokenOwner;
import eu.jsentinel.jcustos.credential.token.single.TokenPurpose;

import java.time.Instant;
import java.util.Objects;

/**
 * The stored half of an e-mail verification link on the single-use token core (ER07-B): the
 * common components of a {@link SingleUseTokenRecord} plus the address the link confirms. The
 * owner's key is the subject id; the lookup key is the deterministic hash of the opaque token,
 * so the record keeps no verifier digest.
 *
 * @param purpose   what the token is for, normally {@link TokenPurpose#EMAIL_VERIFICATION}
 * @param owner     the subject, as tenant and subject id
 * @param lookupKey hash of the token
 * @param email     the address the link confirms; non-blank
 * @param issuedAt  when it was issued
 * @param expiresAt first instant at which it no longer works; after {@code issuedAt}
 * @param state     lifecycle state
 * @param version   version, increased by every state change
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmailVerificationToken(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                     String email, Instant issuedAt, Instant expiresAt,
                                     SingleUseState state, long version)
    implements SingleUseTokenRecord<EmailVerificationToken> {

  /** Validates the components. */
  public EmailVerificationToken {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(lookupKey, "lookupKey");
    if (lookupKey.isBlank()) {
      throw new IllegalArgumentException("lookupKey must not be blank");
    }
    if (email == null || email.isBlank()) {
      throw new IllegalArgumentException("email must not be blank");
    }
    Objects.requireNonNull(issuedAt, "issuedAt");
    Objects.requireNonNull(expiresAt, "expiresAt");
    if (!expiresAt.isAfter(issuedAt)) {
      throw new IllegalArgumentException("expiresAt must be after issuedAt");
    }
    Objects.requireNonNull(state, "state");
  }

  /**
   * An open record, version 0, from what the single-use service minted.
   *
   * @param material the minted material; non-null, without a verifier digest
   * @param email    the address the link confirms; non-blank
   * @return the record
   */
  public static EmailVerificationToken of(TokenMaterial material, String email) {
    Objects.requireNonNull(material, "material");
    if (material.verifierDigest().length != 0) {
      throw new IllegalArgumentException("an e-mail verification link keeps no verifier digest");
    }
    return new EmailVerificationToken(material.purpose(), material.owner(),
        material.lookupKey(), email, material.issuedAt(), material.expiresAt(),
        SingleUseState.OPEN, 0L);
  }

  @Override
  public EmailVerificationToken withState(SingleUseState state, long version) {
    return new EmailVerificationToken(purpose, owner, lookupKey, email, issuedAt, expiresAt,
        state, version);
  }
}
