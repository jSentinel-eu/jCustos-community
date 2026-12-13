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
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.TokenHasher;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * How a {@link SingleUseTokenService} mints a token and finds it again (ER07-B): what the holder
 * gets, what the store keeps, and how a presented token is checked.
 *
 * <p>Two formats ship with jCustos:</p>
 * <ul>
 *   <li>{@link #selectorVerifier()} - a non-secret selector as lookup key and the SHA-256 digest
 *       of a 32-byte verifier, compared in constant time ({@link TokenDigestService}). Used by
 *       the reset of the credential store and by enrolment links.</li>
 *   <li>{@link #opaqueHash(TokenHasher)} - 32 random bytes whose deterministic hash is the lookup
 *       key. Used by the account lifecycle and by ceremony challenges.</li>
 * </ul>
 * <p>Formats for low-entropy codes (a selector plus a salted KDF) implement
 * {@link #absorbUnknown(PresentedToken)} so that an unknown selector costs as much as a known
 * one. A format whose lookup key is only unique per owner overrides
 * {@link #mint(TokenOwner)} and {@link #read(TokenOwner, SecretValue)}; the recovery codes of
 * {@code eu.jsentinel.jcustos.credential.webauthn.recovery} are such a format.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public interface TokenFormat {

  /**
   * Mints a fresh token.
   *
   * @return the token for the holder and what the store keeps
   */
  MintedToken mint();

  /**
   * Mints a fresh token for {@code owner}. A format whose lookup key depends on the owner - the
   * recovery codes, whose short selector is unique per account only - overrides it; the default
   * ignores the owner and calls {@link #mint()}. {@link SingleUseTokenService} always mints
   * through this method.
   *
   * @param owner whom the token will belong to; non-null
   * @return the token for the holder and what the store keeps
   * @since 00.86.00
   */
  default MintedToken mint(TokenOwner owner) {
    Objects.requireNonNull(owner, "owner");
    return mint();
  }

  /**
   * Reads a presented token.
   *
   * @param presented the token as the holder presented it; non-null
   * @return the lookup key and the part to check, or empty for malformed input
   */
  Optional<PresentedToken> read(SecretValue presented);

  /**
   * Reads a token that {@code owner} presented - the counterpart of {@link #mint(TokenOwner)}
   * for formats whose lookup key depends on the owner. The default ignores the owner and calls
   * {@link #read(SecretValue)}. {@link SingleUseTokenService#redeemFor} reads through this
   * method.
   *
   * @param owner     who presents the token; non-null
   * @param presented the token as the holder presented it; non-null
   * @return the lookup key and the part to check, or empty for malformed input
   * @since 00.86.00
   */
  default Optional<PresentedToken> read(TokenOwner owner, SecretValue presented) {
    Objects.requireNonNull(owner, "owner");
    return read(presented);
  }

  /**
   * Checks a presented token against the digest the store keeps, in constant time where a
   * comparison takes place.
   *
   * @param presented      the token read by {@link #read(SecretValue)}; non-null
   * @param verifierDigest the record's {@link SingleUseTokenRecord#verifierDigest()}; non-null
   * @return {@code true} when the token matches
   */
  boolean matches(PresentedToken presented, byte[] verifierDigest);

  /**
   * Called when no record of the purpose has the presented lookup key, so that a format whose
   * check is expensive can spend the same effort on an unknown token (CWE-208). Does nothing by
   * default.
   *
   * @param presented the token read by {@link #read(SecretValue)}
   */
  default void absorbUnknown(PresentedToken presented) {
    // Cheap formats need no equalisation.
  }

  /**
   * Selector/verifier tokens over a fresh {@link TokenDigestService}.
   *
   * @return the format
   */
  static TokenFormat selectorVerifier() {
    return new SelectorVerifierTokenFormat(new TokenDigestService());
  }

  /**
   * Opaque 32-byte tokens looked up by their hash.
   *
   * @param hasher the deterministic hasher; non-null
   * @return the format
   */
  static TokenFormat opaqueHash(TokenHasher hasher) {
    return new OpaqueHashTokenFormat(hasher, new SecureRandom());
  }

  /**
   * A freshly minted token.
   *
   * @param token          what the holder gets, exactly once
   * @param lookupKey      the key the store finds the record by
   * @param verifierDigest what the store keeps for the check, or an empty array
   */
  record MintedToken(SecretValue token, String lookupKey, byte[] verifierDigest) {

    /** Validates the components and copies the digest. */
    public MintedToken {
      Objects.requireNonNull(token, "token");
      Objects.requireNonNull(lookupKey, "lookupKey");
      if (lookupKey.isBlank()) {
        throw new IllegalArgumentException("lookupKey must not be blank");
      }
      Objects.requireNonNull(verifierDigest, "verifierDigest");
      verifierDigest = verifierDigest.clone();
    }

    @Override
    public byte[] verifierDigest() {
      return verifierDigest.clone();
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof MintedToken that
          && token.equals(that.token)
          && lookupKey.equals(that.lookupKey)
          && Arrays.equals(verifierDigest, that.verifierDigest);
    }

    @Override
    public int hashCode() {
      return Objects.hash(token, lookupKey, Arrays.hashCode(verifierDigest));
    }

    @Override
    public String toString() {
      return "MintedToken[token=***, lookupKey=" + lookupKey + ", verifierDigest=<redacted>]";
    }
  }

  /**
   * A presented token, read.
   *
   * @param lookupKey the key to look the record up by
   * @param secret    the part to check against the stored digest
   */
  record PresentedToken(String lookupKey, SecretValue secret) {

    /** Validates the components. */
    public PresentedToken {
      Objects.requireNonNull(lookupKey, "lookupKey");
      if (lookupKey.isBlank()) {
        throw new IllegalArgumentException("lookupKey must not be blank");
      }
      Objects.requireNonNull(secret, "secret");
    }

    @Override
    public String toString() {
      return "PresentedToken[lookupKey=" + lookupKey + ", secret=***]";
    }
  }
}
