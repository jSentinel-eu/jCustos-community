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
 * segment except the JWE encrypted key.
 */
@DisplayName("JoseLimits.isCanonicalCompact — one spelling per JOSE value (SL189)")
class JoseLimitsCanonicalCompactTest {

  private static final String JWS = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnLV9fLQ";

  @Test
  @DisplayName("a base64url JWS with three non-empty segments is canonical")
  void canonicalJws() {
    assertTrue(JoseLimits.isCanonicalCompact(JWS, 3));
    assertTrue(JoseLimits.isCanonicalCompact("A.b.9", 3));
    assertTrue(JoseLimits.isCanonicalCompact("-_.-_.-_", 3));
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

  @Test
  @DisplayName("null is not canonical; a segment count other than 3 or 5 is a programming error")
  void nullAndBadCount() {
    assertFalse(JoseLimits.isCanonicalCompact(null, 3));
    assertThrows(IllegalArgumentException.class, () -> JoseLimits.isCanonicalCompact(JWS, 4));
  }
}
