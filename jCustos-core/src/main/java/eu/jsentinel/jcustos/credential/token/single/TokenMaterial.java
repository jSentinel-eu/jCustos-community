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
package eu.jsentinel.jcustos.credential.token.single;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * What {@link SingleUseTokenService#issue} hands the record factory of the purpose (ER07-B): the
 * common components of the new record, without the secret. The factory builds an
 * {@link SingleUseState#OPEN} record from them and adds the fields of its purpose.
 *
 * @param purpose        what the token is for
 * @param owner          whom it belongs to
 * @param lookupKey      the key the store finds it by
 * @param verifierDigest digest of the verifier, or an empty array
 * @param issuedAt       the issue time
 * @param expiresAt      the expiry
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TokenMaterial(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                            byte[] verifierDigest, Instant issuedAt, Instant expiresAt) {

  /** Validates the components and copies the digest. */
  public TokenMaterial {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(lookupKey, "lookupKey");
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    verifierDigest = verifierDigest.clone();
    Objects.requireNonNull(issuedAt, "issuedAt");
    Objects.requireNonNull(expiresAt, "expiresAt");
  }

  @Override
  public byte[] verifierDigest() {
    return verifierDigest.clone();
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof TokenMaterial that
        && purpose.equals(that.purpose)
        && owner.equals(that.owner)
        && lookupKey.equals(that.lookupKey)
        && Arrays.equals(verifierDigest, that.verifierDigest)
        && issuedAt.equals(that.issuedAt)
        && expiresAt.equals(that.expiresAt);
  }

  @Override
  public int hashCode() {
    return Objects.hash(purpose, owner, lookupKey, Arrays.hashCode(verifierDigest), issuedAt,
        expiresAt);
  }

  @Override
  public String toString() {
    return "TokenMaterial[purpose=" + purpose.name() + ", owner=" + owner + ", lookupKey="
        + lookupKey + ", verifierDigest=<redacted>, issuedAt=" + issuedAt + ", expiresAt="
        + expiresAt + "]";
  }
}
