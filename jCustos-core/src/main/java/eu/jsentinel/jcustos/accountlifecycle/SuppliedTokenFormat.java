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

import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.TokenHasher;
import eu.jsentinel.jcustos.credential.token.single.TokenFormat;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * {@link TokenFormat} of the account-lifecycle links (ER07-B): an opaque token from the
 * service's token source, looked up by its deterministic hash. Like
 * {@link eu.jsentinel.jcustos.credential.token.single.OpaqueHashTokenFormat}, but the token
 * comes from the supplier the services have always accepted, so a service keeps its tokens when
 * it moves onto the single-use core.
 */
final class SuppliedTokenFormat implements TokenFormat {

  /** Entropy of a token of {@link #secureSource()} in bytes (256 bits, CWE-330). */
  static final int TOKEN_BYTES = 32;

  private final TokenHasher hasher;
  private final Supplier<String> tokenSource;

  SuppliedTokenFormat(TokenHasher hasher, Supplier<String> tokenSource) {
    this.hasher = Objects.requireNonNull(hasher, "hasher must not be null");
    this.tokenSource = Objects.requireNonNull(tokenSource, "tokenSource must not be null");
  }

  /** @return a source of {@value #TOKEN_BYTES} random bytes, Base64url without padding */
  static Supplier<String> secureSource() {
    SecureRandom random = new SecureRandom();
    return () -> {
      byte[] bytes = new byte[TOKEN_BYTES];
      random.nextBytes(bytes);
      try {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
      } finally {
        Arrays.fill(bytes, (byte) 0);
      }
    };
  }

  @Override
  public MintedToken mint() {
    String plain = tokenSource.get();
    if (plain == null || plain.isBlank()) {
      throw new IllegalStateException("tokenSource produced a blank token");
    }
    char[] chars = plain.toCharArray();
    try {
      return new MintedToken(SecretValue.ofString(plain), hasher.hash(chars.clone()),
          new byte[0]);
    } finally {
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
   * <p>The lookup by the hash is the check; a record that carries a verifier digest was minted
   * by another format and never matches.</p>
   */
  @Override
  public boolean matches(PresentedToken presented, byte[] verifierDigest) {
    Objects.requireNonNull(presented, "presented");
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    return verifierDigest.length == 0;
  }
}
