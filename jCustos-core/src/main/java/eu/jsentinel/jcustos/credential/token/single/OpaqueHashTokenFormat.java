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
import eu.jsentinel.jcustos.credential.token.TokenHasher;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link TokenFormat} of opaque tokens (ER07-B): {@value #TOKEN_BYTES} bytes from
 * {@link SecureRandom}, Base64url without padding; the deterministic hash of the token is the
 * lookup key, so a stored record is found only by whoever holds the token (CWE-640). Nothing
 * else is kept, and a record found by the hash matches.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class OpaqueHashTokenFormat implements TokenFormat {

  /** Entropy of a token in bytes (256 bits, CWE-330). */
  public static final int TOKEN_BYTES = 32;

  private final TokenHasher hasher;
  private final SecureRandom random;

  /**
   * @param hasher the deterministic hasher; non-null
   * @param random the source of the tokens; non-null
   */
  public OpaqueHashTokenFormat(TokenHasher hasher, SecureRandom random) {
    this.hasher = Objects.requireNonNull(hasher, "hasher");
    this.random = Objects.requireNonNull(random, "random");
  }

  @Override
  public MintedToken mint() {
    byte[] bytes = new byte[TOKEN_BYTES];
    random.nextBytes(bytes);
    byte[] encoded = Base64.getUrlEncoder().withoutPadding().encode(bytes);
    char[] chars = new String(encoded, StandardCharsets.US_ASCII).toCharArray();
    try {
      return new MintedToken(SecretValue.ofChars(chars), hasher.hash(chars.clone()), new byte[0]);
    } finally {
      Arrays.fill(bytes, (byte) 0);
      Arrays.fill(encoded, (byte) 0);
      Arrays.fill(chars, '\0');
    }
  }

  @Override
  public Optional<PresentedToken> read(SecretValue presented) {
    Objects.requireNonNull(presented, "presented");
    char[] chars = presented.asChars();
    try {
      if (chars.length == 0 || new String(chars).isBlank()) {
        return Optional.empty();
      }
      return Optional.of(new PresentedToken(hasher.hash(chars.clone()), presented));
    } finally {
      Arrays.fill(chars, '\0');
    }
  }

  /**
   * {@inheritDoc}
   *
   * <p>The lookup by the hash is the check: a record found under the hash of the presented token
   * belongs to that token. Records that carry a verifier digest were minted by another format and
   * never match.</p>
   */
  @Override
  public boolean matches(PresentedToken presented, byte[] verifierDigest) {
    Objects.requireNonNull(presented, "presented");
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    return verifierDigest.length == 0;
  }
}
