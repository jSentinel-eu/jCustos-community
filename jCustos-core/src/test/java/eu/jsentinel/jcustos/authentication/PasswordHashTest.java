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
package eu.jsentinel.jcustos.authentication;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordHashTest {

  @Test
  @DisplayName("constructor rejects null algorithm / encoded / parameters")
  void rejectsNulls() {
    assertThrows(NullPointerException.class,
        () -> new PasswordHash(null, "AAAA", Map.of()));
    assertThrows(NullPointerException.class,
        () -> new PasswordHash("pbkdf2", null, Map.of()));
    assertThrows(NullPointerException.class,
        () -> new PasswordHash("pbkdf2", "AAAA", null));
  }

  @Test
  @DisplayName("constructor rejects blank algorithm / encoded")
  void rejectsBlank() {
    assertThrows(IllegalArgumentException.class,
        () -> new PasswordHash(" ", "AAAA", Map.of()));
    assertThrows(IllegalArgumentException.class,
        () -> new PasswordHash("pbkdf2", "  ", Map.of()));
  }

  @Test
  @DisplayName("parameters are defensively copied — caller mutations do not leak")
  void parametersAreCopied() {
    Map<String, String> caller = new HashMap<>();
    caller.put("k", "v");
    PasswordHash hash = new PasswordHash("pbkdf2", "AAAA", caller);

    caller.put("evil", "x");

    assertEquals(1, hash.parameters().size());
    assertEquals("v", hash.parameters().get("k"));
    assertThrows(UnsupportedOperationException.class,
        () -> hash.parameters().put("k", "x"));
  }

  @Test
  @DisplayName("intParameter parses the value or returns the default")
  void intParameter() {
    PasswordHash hash = new PasswordHash("pbkdf2", "AAAA",
        Map.of("iterations", "120000"));

    assertEquals(120_000, hash.intParameter("iterations", -1));
    assertEquals(-1, hash.intParameter("missing", -1));
  }

  @Test
  @DisplayName("intParameter returns the default when the value is unparseable")
  void intParameterUnparseable() {
    PasswordHash hash = new PasswordHash("pbkdf2", "AAAA",
        Map.of("iterations", "not-a-number"));

    assertEquals(0, hash.intParameter("iterations", 0));
  }

  // ── SL013 (CWE-532, CWE-916): toString never prints the hash or the salt ──

  private static final char[] SYNTHETIC_PASSWORD = "synthetic-pw".toCharArray();

  @Test
  @DisplayName("SL013: toString of a fresh hash shows algorithm and iterations, never hash or salt")
  void toStringRedactsHashAndSalt() {
    PasswordHash hash = new Pbkdf2PasswordHasher(1_000, new SecureRandom())
        .hashTo(SYNTHETIC_PASSWORD.clone());

    assertRedacted(hash, hash.toString());
    assertRedacted(hash, String.valueOf(hash));
    assertRedacted(hash, new IllegalStateException("x " + hash).getMessage());
  }

  @Test
  @DisplayName("SL013: a parsed wire string is redacted as well and still round-trips")
  void parsedHashIsRedactedAndRoundTrips() {
    Pbkdf2PasswordHasher hasher = new Pbkdf2PasswordHasher(1_000, new SecureRandom());
    String wire = hasher.hash(SYNTHETIC_PASSWORD.clone());
    PasswordHash parsed = hasher.parse(wire);

    assertRedacted(parsed, parsed.toString());
    assertTrue(hasher.verify(SYNTHETIC_PASSWORD.clone(), parsed));
    assertEquals(wire, hasher.serialize(hasher.parse(wire)));
  }

  @Test
  @DisplayName("SL013: a parameter that is not on the allow-list is masked by name")
  void unknownParametersAreMasked() {
    PasswordHash hash = new PasswordHash("future-kdf", "SYNTHETICHASH",
        Map.of("iterations", "1000", "pepperKeyId", "SYNTHPEPPER", "memory", "65536"));

    String text = hash.toString();

    assertEquals("PasswordHash[algorithm=future-kdf, encoded=<redacted>, parameters="
        + "{iterations=1000, memory=<redacted>, pepperKeyId=<redacted>}]", text);
    assertFalse(text.contains("SYNTHETICHASH"));
    assertFalse(text.contains("SYNTHPEPPER"));
  }

  private static void assertRedacted(PasswordHash hash, String text) {
    assertFalse(text.contains(hash.encoded()), "the hash leaked: " + text);
    assertFalse(text.contains(hash.parameters().get(Pbkdf2PasswordHasher.PARAM_SALT)),
        "the salt leaked: " + text);
    assertTrue(text.contains(Pbkdf2PasswordHasher.ALGORITHM_ID), text);
    assertTrue(text.contains("iterations=1000"), text);
    assertTrue(text.contains("<redacted>"), text);
  }
}
