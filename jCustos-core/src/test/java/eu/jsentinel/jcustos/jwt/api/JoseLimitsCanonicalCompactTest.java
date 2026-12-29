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
package eu.jsentinel.jcustos.jwt.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * SL189 (CWE-347, CWE-20): {@link JoseLimits#isCanonicalCompact(String, int)} accepts one spelling
 * of a compact JWS / JWE — base64url characters and dots, the right number of segments, no empty
 * segment except the JWE encrypted key, and (RF02) every segment in canonical base64url: no length
 * of 1 modulo 4 and no set unused bit in the last character (RFC 4648 §3.5).
 */
@DisplayName("JoseLimits.isCanonicalCompact — one spelling per JOSE value (SL189)")
class JoseLimitsCanonicalCompactTest {

  private static final String JWS = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnLV9fLQ";

  @Test
  @DisplayName("a base64url JWS with three non-empty segments is canonical")
  void canonicalJws() {
    assertTrue(JoseLimits.isCanonicalCompact(JWS, 3));
    assertTrue(JoseLimits.isCanonicalCompact("AA.bQ.9w", 3));
    assertTrue(JoseLimits.isCanonicalCompact("-_-_.-_-_.-_-_", 3));
  }

  @ParameterizedTest(name = "JWS [{0}] is not canonical")
  @ValueSource(strings = {
      JWS + "=", JWS + "!", JWS + "~~~", JWS + "ä", " " + JWS, JWS + "\t", JWS + "\n",
      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln*LV9fLQ",
      "eyJh+GciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnLV9fLQ",
      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIi/2JhbGljZSJ9.c2lnLV9fLQ",
      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.",
      ".eyJzdWIiOiJhbGljZSJ9.c2lnLV9fLQ",
      "eyJhbGciOiJSUzI1NiJ9..c2lnLV9fLQ",
      "a.b", "a.b.c.d", "a.b.c.d.e", "..", "", "a..b"
  })
  void nonCanonicalJws(String value) {
    assertFalse(JoseLimits.isCanonicalCompact(value, 3));
  }

  @Test
  @DisplayName("a JWE may leave only its encrypted-key segment empty (dir, ECDH-ES)")
  void jweEncryptedKeyMayBeEmpty() {
    assertTrue(JoseLimits.isCanonicalCompact("aGVhZGVy.a2V5.aXY.Y3Q.dGFn", 5));
    assertTrue(JoseLimits.isCanonicalCompact("aGVhZGVy..aXY.Y3Q.dGFn", 5));
    assertFalse(JoseLimits.isCanonicalCompact(".a2V5.aXY.Y3Q.dGFn", 5));
    assertFalse(JoseLimits.isCanonicalCompact("aGVhZGVy.a2V5..Y3Q.dGFn", 5));
    assertFalse(JoseLimits.isCanonicalCompact("aGVhZGVy.a2V5.aXY..dGFn", 5));
    assertFalse(JoseLimits.isCanonicalCompact("aGVhZGVy.a2V5.aXY.Y3Q.", 5));
    assertFalse(JoseLimits.isCanonicalCompact("....", 5));
    assertFalse(JoseLimits.isCanonicalCompact("aGVhZGVy.a2V5.aXY.Y3Q.dGFn=", 5));
    assertFalse(JoseLimits.isCanonicalCompact("aGVhZGVy.a2V5.aXY.Y3Q", 5));
    assertFalse(JoseLimits.isCanonicalCompact("aGVhZGVy.a2V5.aXY.Y3Q.dGFn.eA", 5));
  }

  // ---- RF02: canonical base64url per segment (RFC 4648 §3.5) -----------------------------------

  private static final String ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  @ParameterizedTest(name = "JWS [{0}] has a segment of length 1 modulo 4")
  @ValueSource(strings = {
      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnLV9fL",
      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.A",
      "eyJhbGciOiJSUzI1NiJ9A.eyJzdWIiOiJhbGljZSJ9.c2lnLV9fLQ",
      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9A.c2lnLV9fLQ",
      "A.A.A"
  })
  @DisplayName("RF02: a segment whose length is 1 modulo 4 carries no whole byte and is not canonical")
  void lengthOneModuloFourIsNotCanonical(String value) {
    assertFalse(JoseLimits.isCanonicalCompact(value, 3));
  }

  @Test
  @DisplayName("RF02: a 2-modulo-4 segment is canonical only when the four unused bits are zero")
  void twoModuloFourNeedsFourZeroBits() {
    String prefix = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnLV9fL";
    StringBuilder canonical = new StringBuilder();
    for (char c : ALPHABET.toCharArray()) {
      if (JoseLimits.isCanonicalCompact(prefix + c, 3)) {
        canonical.append(c);
      }
    }
    assertEquals("AQgw", canonical.toString(), "only indices with (index & 0x0F) == 0");
    // the original signature ends in Q (16); every other value of its low four bits is refused
    for (int bits = 1; bits <= 0x0F; bits++) {
      String variant = prefix + ALPHABET.charAt(16 | bits);
      assertFalse(JoseLimits.isCanonicalCompact(variant, 3), variant);
    }
  }

  @Test
  @DisplayName("RF02: a 3-modulo-4 segment is canonical only when the two unused bits are zero")
  void threeModuloFourNeedsTwoZeroBits() {
    String prefix = "aGVhZGVy.a2V5.aX";
    String suffix = ".Y3Q.dGFn";
    int canonical = 0;
    for (char c : ALPHABET.toCharArray()) {
      boolean accepted = JoseLimits.isCanonicalCompact(prefix + c + suffix, 5);
      assertEquals((ALPHABET.indexOf(c) & 0x03) == 0, accepted, "last character " + c);
      if (accepted) {
        canonical++;
      }
    }
    assertEquals(16, canonical);
    // the original IV ends in Y (24): Z, a and b decode to the same bytes and are refused
    for (char c : new char[] {'Z', 'a', 'b'}) {
      assertFalse(JoseLimits.isCanonicalCompact(prefix + c + suffix, 5), String.valueOf(c));
    }
  }

  @Test
  @DisplayName("RF02: a 22-character JWE tag with a set unused bit is not canonical; the empty encrypted key still is")
  void jweTagBits() {
    String tag = "AAAAAAAAAAAAAAAAAAAAAA";
    String jwe = "aGVhZGVy..AAAAAAAAAAAAAAAA.AAAA.";
    assertTrue(JoseLimits.isCanonicalCompact(jwe + tag, 5));
    for (int bits = 1; bits <= 0x0F; bits++) {
      String variant = jwe + tag.substring(0, 21) + ALPHABET.charAt(bits);
      assertFalse(JoseLimits.isCanonicalCompact(variant, 5), variant);
    }
  }

  @Test
  @DisplayName("RF02: isBase64UrlCompact keeps the SL189 shape check and ignores the unused bits")
  void base64UrlCompactShape() {
    assertTrue(JoseLimits.isBase64UrlCompact(JWS, 3));
    assertTrue(JoseLimits.isBase64UrlCompact("v4.local.cGF5bG9hZA", 3), "PASETO-shaped, not canonical");
    assertFalse(JoseLimits.isCanonicalCompact("v4.local.cGF5bG9hZA", 3));
    assertTrue(JoseLimits.isBase64UrlCompact(JWS.substring(0, JWS.length() - 1) + "R", 3));
    assertTrue(JoseLimits.isBase64UrlCompact("aGVhZGVy..aXY.Y3Q.dGFn", 5));
    assertFalse(JoseLimits.isBase64UrlCompact(JWS + "=", 3));
    assertFalse(JoseLimits.isBase64UrlCompact(JWS + "!", 3));
    assertFalse(JoseLimits.isBase64UrlCompact("a..b", 3));
    assertFalse(JoseLimits.isBase64UrlCompact("a.b", 3));
    assertFalse(JoseLimits.isBase64UrlCompact(null, 3));
    assertThrows(IllegalArgumentException.class, () -> JoseLimits.isBase64UrlCompact(JWS, 4));
  }

  @Test
  @DisplayName("null is not canonical; a segment count other than 3 or 5 is a programming error")
  void nullAndBadCount() {
    assertFalse(JoseLimits.isCanonicalCompact(null, 3));
    assertThrows(IllegalArgumentException.class, () -> JoseLimits.isCanonicalCompact(JWS, 4));
  }
}
