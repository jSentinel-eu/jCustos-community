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
package eu.jsentinel.jcustos.demo.skill.vaadin.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * NB05 (CWE-674, CWE-400): {@link RestBackendClient#parseFlat(String)} reads the backend's
 * answers character by character. Until 00.84.30 a regular expression with a recursive
 * alternation read the strings, and a value of some 4 000 characters threw
 * {@code StackOverflowError} in the UI thread. Real parsing, no mocks.
 */
@DisplayName("NB05 — RestBackendClient.parseFlat reads long values without a stack overflow")
class RestBackendClientParseFlatTest {

  @Test
  @DisplayName("a 10 000-character token is read")
  void longValueIsRead() {
    String token = "t".repeat(10_000);
    assertEquals(token, RestBackendClient.parseFlat("{\"token\":\"" + token + "\"}").get("token"));
  }

  @Test
  @DisplayName("the whoami answer: string members are read, lists are skipped")
  void whoamiAnswerIsRead() {
    assertEquals(Map.of("id", "7", "displayName", "Ada \"A\" Lé"), RestBackendClient.parseFlat(
        "{\"id\":\"7\",\"displayName\":\"Ada \\\"A\\\" L\\u00e9\",\"roles\":[\"ADMIN\",\"USER\"],"
            + "\"permissions\":[],\"active\":true}"));
  }

  @Test
  @DisplayName("the whoami answer of a user whose display name holds control characters is read")
  void whoamiWithControlCharactersIsRead() {
    // exactly what the backend's Json.encode writes for such a user since NB05
    assertEquals(Map.of("id", "7", "displayName", "A\u0001B\bC\fD\tE"), RestBackendClient.parseFlat(
        "{\"id\":\"7\",\"displayName\":\"A\\u0001B\\u0008C\\u000cD\\tE\",\"roles\":[\"USER\"]}"));
  }

  @Test
  @DisplayName("a body that is not one JSON object gives an empty map")
  void malformedBodyIsEmpty() {
    assertTrue(RestBackendClient.parseFlat("{\"token\":\"a\"").isEmpty());
    assertTrue(RestBackendClient.parseFlat("{\"token\":\"a\",\"token\":\"b\"}").isEmpty());
    assertTrue(RestBackendClient.parseFlat("<html>").isEmpty());
    assertTrue(RestBackendClient.parseFlat(null).isEmpty());
    String deep = "[".repeat(30_000) + "]".repeat(30_000);
    assertEquals(Map.of("token", "x"),
        RestBackendClient.parseFlat("{\"a\":" + deep + ",\"token\":\"x\"}"));
  }

  @Test
  @DisplayName("RF11: a unicode escape takes ASCII hex digits only, as RFC 8259 demands")
  void unicodeEscapeTakesAsciiHexDigitsOnly() {
    // backslash-u and ARABIC-INDIC DIGIT ZERO, ZERO, SIX, ONE: Character.digit read it as "a"
    assertTrue(RestBackendClient.parseFlat("{\"v\":\"\\u\u0660\u0660\u0666\u0661\"}").isEmpty(),
        "arabic-indic digits");
    assertTrue(RestBackendClient.parseFlat(
            "{\"username\":\"ad\\u\u0660\u0660\u0666\u0661\",\"password\":\"x\"}").isEmpty(),
        "no 'ada' that a reader following the RFC never sees");
    // backslash-u and FULLWIDTH DIGIT ZERO, ZERO, FOUR, ONE: Character.digit read "Admin"
    assertTrue(RestBackendClient.parseFlat("{\"v\":\"\\u\uFF10\uFF10\uFF14\uFF11dmin\"}").isEmpty(),
        "fullwidth digits");
    // FULLWIDTH LATIN SMALL LETTER A as the last digit: Character.digit read "J"
    assertTrue(RestBackendClient.parseFlat("{\"v\":\"\\u\uFF10\uFF10\uFF14\uFF41\"}").isEmpty(),
        "fullwidth letter");
    assertEquals(Map.of("v", "\u00e9"), RestBackendClient.parseFlat("{\"v\":\"\\u00e9\"}"));
    assertEquals(Map.of("v", "\u00e9A"), RestBackendClient.parseFlat("{\"v\":\"\\u00E9\\u0041\"}"));
  }
}
