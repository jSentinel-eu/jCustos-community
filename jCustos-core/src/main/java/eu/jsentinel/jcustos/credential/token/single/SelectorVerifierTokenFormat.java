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
import eu.jsentinel.jcustos.credential.token.SelectorVerifierToken;
import eu.jsentinel.jcustos.credential.token.TokenDigestRecord;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import eu.jsentinel.jcustos.credential.token.TokenVerificationResult;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link TokenFormat} of selector/verifier tokens (ER07-B): the wire form is
 * {@code selector.verifier}, the selector is the lookup key, and the store keeps the SHA-256
 * digest of the verifier, which {@link TokenDigestService#verifyVerifier} compares in constant
 * time (CWE-208).
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class SelectorVerifierTokenFormat implements TokenFormat {

  private final TokenDigestService digests;

  /**
   * @param digests the digest service; non-null
   */
  public SelectorVerifierTokenFormat(TokenDigestService digests) {
    this.digests = Objects.requireNonNull(digests, "digests");
  }

  @Override
  public MintedToken mint() {
    SelectorVerifierToken token = digests.generate();
    TokenDigestRecord digest = digests.digest(token);
    byte[] verifierDigest = digest.copyVerifierDigest();
    try {
      return new MintedToken(SecretValue.ofString(token.encode()), token.selector(),
          verifierDigest);
    } finally {
      token.verifier().destroy();
      Arrays.fill(verifierDigest, (byte) 0);
    }
  }

  @Override
  public Optional<PresentedToken> read(SecretValue presented) {
    Objects.requireNonNull(presented, "presented");
    char[] chars = presented.asChars();
    try {
      return digests.parse(new String(chars))
          .map(token -> new PresentedToken(token.selector(), token.verifier()));
    } finally {
      Arrays.fill(chars, '\0');
    }
  }

  @Override
  public boolean matches(PresentedToken presented, byte[] verifierDigest) {
    Objects.requireNonNull(presented, "presented");
    Objects.requireNonNull(verifierDigest, "verifierDigest");
    if (verifierDigest.length == 0) {
      // A record without a digest was not minted by this format; it never matches.
      return false;
    }
    TokenVerificationResult result = digests.verifyVerifier(
        new SelectorVerifierToken(presented.lookupKey(), presented.secret()),
        new TokenDigestRecord(presented.lookupKey(), verifierDigest));
    return result instanceof TokenVerificationResult.Verified;
  }
}
