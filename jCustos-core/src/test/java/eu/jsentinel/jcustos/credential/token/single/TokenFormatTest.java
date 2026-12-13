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

import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.credential.token.TokenDigestService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The shipped {@link TokenFormat}s (ER07-B.1). */
@DisplayName("ER07-B.1 - token formats")
class TokenFormatTest {

  @Test
  @DisplayName("selector/verifier: minted token reads back to its selector and matches its digest")
  void selectorVerifierRoundTrip() {
    TokenFormat format = TokenFormat.selectorVerifier();
    assertInstanceOf(SelectorVerifierTokenFormat.class, format);

    TokenFormat.MintedToken minted = format.mint();
    String wire = new String(minted.token().asChars());
    TokenFormat.PresentedToken presented = format.read(minted.token()).orElseThrow();

    assertEquals(wire.substring(0, wire.indexOf('.')), minted.lookupKey());
    assertEquals(minted.lookupKey(), presented.lookupKey());
    assertEquals(32, minted.verifierDigest().length);
    assertTrue(format.matches(presented, minted.verifierDigest()));
    byte[] tampered = minted.verifierDigest();
    tampered[0] ^= 1;
    assertFalse(format.matches(presented, tampered));
    assertFalse(format.matches(presented, new byte[0]), "a record without digest never matches");
    assertFalse(minted.token().isDestroyed());
  }

  @Test
  @DisplayName("selector/verifier: malformed input reads as empty")
  void selectorVerifierRejectsMalformedInput() {
    TokenFormat format = new SelectorVerifierTokenFormat(new TokenDigestService());
    for (String wire : List.of("", "nodot", ".verifier", "selector.", " . ")) {
      assertTrue(format.read(SecretValue.ofString(wire)).isEmpty(), wire);
    }
    assertThrows(NullPointerException.class, () -> format.read(null));
    assertThrows(NullPointerException.class, () -> new SelectorVerifierTokenFormat(null));
  }

  @Test
  @DisplayName("opaque hash: the lookup key is the hash of the token; a found record matches")
  void opaqueHashRoundTrip() {
    TokenFormat format = TokenFormat.opaqueHash(new Sha256TokenHasher());
    assertInstanceOf(OpaqueHashTokenFormat.class, format);

    TokenFormat.MintedToken minted = format.mint();
    char[] token = minted.token().asChars();

    assertEquals(43, token.length, "32 bytes, Base64url without padding");
    assertEquals(new Sha256TokenHasher().hash(token.clone()), minted.lookupKey());
    assertEquals(0, minted.verifierDigest().length);
    TokenFormat.PresentedToken presented = format.read(minted.token()).orElseThrow();
    assertEquals(minted.lookupKey(), presented.lookupKey());
    assertTrue(format.matches(presented, new byte[0]));
    assertFalse(format.matches(presented, new byte[] {1}),
        "a record minted by another format never matches");
  }

  @Test
  @DisplayName("opaque hash: blank input reads as empty; tokens do not repeat")
  void opaqueHashRejectsBlankInput() {
    OpaqueHashTokenFormat format = new OpaqueHashTokenFormat(new Sha256TokenHasher(),
        new SecureRandom());
    assertTrue(format.read(SecretValue.ofString("")).isEmpty());
    assertTrue(format.read(SecretValue.ofString("   ")).isEmpty());
    Set<String> keys = new HashSet<>();
    for (int i = 0; i < 100; i++) {
      assertTrue(keys.add(format.mint().lookupKey()));
    }
    assertThrows(NullPointerException.class, () -> new OpaqueHashTokenFormat(null,
        new SecureRandom()));
    assertThrows(NullPointerException.class,
        () -> new OpaqueHashTokenFormat(new Sha256TokenHasher(), null));
  }

  @Test
  @DisplayName("absorbUnknown does nothing by default")
  void absorbUnknownIsANoOp() {
    TokenFormat format = TokenFormat.selectorVerifier();
    SecretValue secret = SecretValue.ofString("v");
    format.absorbUnknown(new TokenFormat.PresentedToken("s", secret));
    assertFalse(secret.isDestroyed());
  }

  @Test
  @DisplayName("minted and presented tokens mask the secret and copy the digest")
  void valueTypesMaskAndCopy() {
    byte[] digest = {1, 2, 3};
    TokenFormat.MintedToken minted =
        new TokenFormat.MintedToken(SecretValue.ofString("plain-secret"), "key", digest);
    digest[0] = 9;
    assertArrayEquals(new byte[] {1, 2, 3}, minted.verifierDigest());
    minted.verifierDigest()[1] = 9;
    assertArrayEquals(new byte[] {1, 2, 3}, minted.verifierDigest());
    assertFalse(minted.toString().contains("plain-secret"));
    assertTrue(minted.toString().contains("lookupKey=key"));
    assertNotEquals(minted.hashCode(),
        new TokenFormat.MintedToken(minted.token(), "other", new byte[] {1, 2, 3}).hashCode());
    assertFalse(minted.toString().contains(Arrays.toString(new byte[] {1, 2, 3})));
    assertEquals(minted, new TokenFormat.MintedToken(minted.token(), "key", new byte[] {1, 2, 3}));
    assertEquals(minted.hashCode(),
        new TokenFormat.MintedToken(minted.token(), "key", new byte[] {1, 2, 3}).hashCode());
    assertNotEquals(minted, new TokenFormat.MintedToken(minted.token(), "key", new byte[] {1}));
    assertNotEquals(minted, new TokenFormat.MintedToken(minted.token(), "other",
        new byte[] {1, 2, 3}));
    assertNotEquals(minted, new TokenFormat.MintedToken(SecretValue.ofString("x"), "key",
        new byte[] {1, 2, 3}));
    assertNotEquals(minted, "key");

    TokenFormat.PresentedToken presented =
        new TokenFormat.PresentedToken("key", SecretValue.ofString("plain-secret"));
    assertFalse(presented.toString().contains("plain-secret"));
    assertTrue(presented.toString().contains("key"));

    assertThrows(IllegalArgumentException.class,
        () -> new TokenFormat.MintedToken(SecretValue.ofString("x"), " ", new byte[0]));
    assertThrows(NullPointerException.class,
        () -> new TokenFormat.MintedToken(null, "k", new byte[0]));
    assertThrows(NullPointerException.class,
        () -> new TokenFormat.MintedToken(SecretValue.ofString("x"), null, new byte[0]));
    assertThrows(NullPointerException.class,
        () -> new TokenFormat.MintedToken(SecretValue.ofString("x"), "k", null));
    assertThrows(IllegalArgumentException.class,
        () -> new TokenFormat.PresentedToken("", SecretValue.ofString("x")));
    assertThrows(NullPointerException.class,
        () -> new TokenFormat.PresentedToken(null, SecretValue.ofString("x")));
    assertThrows(NullPointerException.class, () -> new TokenFormat.PresentedToken("k", null));
  }
}
