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
 * A {@link SingleUseTokenRecord} without fields of its own (ER07-B), for purposes whose records
 * need nothing beyond the common components, and for tests of stores.
 *
 * <p>Defensive copies of the verifier digest on the way in and out; {@link #toString()} never
 * shows it (CWE-522, CWE-209).</p>
 *
 * @param purpose        what the token is for
 * @param owner          whom it belongs to
 * @param lookupKey      the key the store finds it by
 * @param verifierDigest digest of the verifier, or an empty array
 * @param issuedAt       when it was issued
 * @param expiresAt      first instant at which it no longer works; after {@code issuedAt}
 * @param state          lifecycle state
 * @param version        version, increased by every state change
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record BasicSingleUseToken(TokenPurpose purpose, TokenOwner owner, String lookupKey,
                                  byte[] verifierDigest, Instant issuedAt, Instant expiresAt,
                                  SingleUseState state, long version)
    implements SingleUseTokenRecord<BasicSingleUseToken> {

  /** Validates the components and copies the digest. */
  public BasicSingleUseToken {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(owner, "owner");
    Objects.requireNonNull(lookupKey, "lookupKey");
    if (lookupKey.isBlank()) {
      throw new IllegalArgumentException("lookupKey must not be blank");
    }
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    verifierDigest = verifierDigest.clone();
    Objects.requireNonNull(issuedAt, "issuedAt");
    Objects.requireNonNull(expiresAt, "expiresAt");
    if (!expiresAt.isAfter(issuedAt)) {
      throw new IllegalArgumentException("expiresAt must be after issuedAt");
    }
    Objects.requireNonNull(state, "state");
  }

  /**
   * An open record, version 0, from what {@link SingleUseTokenService} minted.
   *
   * @param material the minted material; non-null
   * @return the record
   */
  public static BasicSingleUseToken of(TokenMaterial material) {
    Objects.requireNonNull(material, "material");
    return new BasicSingleUseToken(material.purpose(), material.owner(), material.lookupKey(),
        material.verifierDigest(), material.issuedAt(), material.expiresAt(),
        SingleUseState.OPEN, 0L);
  }

  @Override
  public byte[] verifierDigest() {
    return verifierDigest.clone();
  }

  @Override
  public BasicSingleUseToken withState(SingleUseState state, long version) {
    return new BasicSingleUseToken(purpose, owner, lookupKey, verifierDigest, issuedAt,
        expiresAt, state, version);
  }

  @Override
  public boolean equals(Object other) {
    return other instanceof BasicSingleUseToken that
        && version == that.version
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
        expiresAt, state, version);
  }

  @Override
  public String toString() {
    return "BasicSingleUseToken[purpose=" + purpose.name() + ", owner=" + owner
        + ", lookupKey=" + lookupKey + ", verifierDigest=<redacted>, issuedAt=" + issuedAt
        + ", expiresAt=" + expiresAt + ", state=" + state + ", version=" + version + "]";
  }
}
