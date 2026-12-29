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
package eu.jsentinel.jcustos.demo.rest.shared;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SL079 (CWE-674, CWE-755, CWE-20): the demo JSON decoder is bounded in depth and length and
 * refuses trailing data and repeated keys - every failure an {@link IllegalArgumentException}.
 */
class DemoJsonTest {

  @Test
  @DisplayName("10 000 nested arrays are refused with IllegalArgumentException, not StackOverflowError")
  void deepNestingIsRefused() {
    String nested = "{\"a\":" + "[".repeat(10_000);
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject(nested));
  }

  @Test
  @DisplayName("60 000 opening brackets on a virtual thread - the body demo-rest used to die on")
  void deepNestingOnVirtualThread() throws InterruptedException {
    String nested = "[".repeat(60_000);
    AtomicReference<Throwable> thrown = new AtomicReference<>();
    Thread thread = Thread.ofVirtual().start(() -> {
      try {
        DemoJson.decodeObject(nested);
      } catch (Throwable t) {
        thrown.set(t);
      }
    });
    thread.join();
    assertInstanceOf(IllegalArgumentException.class, thrown.get());
  }

  @Test
  @DisplayName("nesting up to MAX_DEPTH is accepted, one level more is refused")
  void depthBoundary() {
    // the top-level object is level 1, so MAX_DEPTH - 1 arrays inside it reach the limit
    int arrays = DemoJson.MAX_DEPTH - 1;
    String atLimit = "{\"a\":" + "[".repeat(arrays) + "]".repeat(arrays) + "}";
    Map<String, Object> decoded = DemoJson.decodeObject(atLimit);
    Object value = decoded.get("a");
    for (int level = 1; level < arrays; level++) {
      value = ((List<?>) value).getFirst();
    }
    assertEquals(List.of(), value);

    String beyond = "{\"a\":" + "[".repeat(arrays + 1) + "]".repeat(arrays + 1) + "}";
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject(beyond));
  }

  @Test
  @DisplayName("trailing data after the object is refused")
  void trailingDataIsRefused() {
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject("{\"a\":1}x"));
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject("{\"a\":1}{}"));
  }

  @Test
  @DisplayName("trailing white space is accepted")
  void trailingWhiteSpaceIsAccepted() {
    assertEquals(Map.of("a", 1L), DemoJson.decodeObject("{\"a\":1}  \n"));
  }

  @Test
  @DisplayName("a repeated key is refused")
  void duplicateKeyIsRefused() {
    assertThrows(IllegalArgumentException.class,
        () -> DemoJson.decodeObject("{\"a\":1,\"a\":2}"));
    assertThrows(IllegalArgumentException.class,
        () -> DemoJson.decodeObject("{\"role\":\"ROLE_VIEWER\",\"x\":{},\"role\":\"ROLE_ADMIN\"}"));
  }

  @Test
  @DisplayName("the same key in different objects is fine")
  void sameKeyInNestedObjects() {
    Map<String, Object> decoded = DemoJson.decodeObject("{\"a\":{\"a\":1}}");
    assertEquals(Map.of("a", Map.of("a", 1L)), decoded);
  }

  @Test
  @DisplayName("input longer than MAX_INPUT_LENGTH is refused before it is parsed")
  void overlongInputIsRefused() {
    String padded = "{\"a\":\"" + "x".repeat(DemoJson.MAX_INPUT_LENGTH) + "\"}";
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject(padded));
  }

  @ParameterizedTest
  @ValueSource(strings = {"{\"a\":\"\\", "{\"a\":\"\\u12", "", "   ", "[1]", "{\"a\":1,}"})
  @DisplayName("malformed input is an IllegalArgumentException")
  void malformedInputIsIllegalArgument(String json) {
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject(json));
  }

  @ParameterizedTest
  @ValueSource(strings = {"\\u+061", "\\u-001", "\\u\u0660\u0660\u0666\u0661",
      "\\u\uFF10\uFF10\uFF16\uFF11", "\\u00g1", "\\u 061"})
  @DisplayName("SC107: a unicode escape takes four ASCII hex digits - no sign, no other digits")
  void unicodeEscapeTakesAsciiHexDigitsOnly(String escape) {
    String json = "{\"username\":\"" + escape + "dmin\"}";
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> DemoJson.decodeObject(json), "up to 00.86.00 this read as a name like admin");
    assertFalse(refused.getMessage().contains(escape.substring(2)),
        "the message does not repeat the value");
  }

  @Test
  @DisplayName("SC107: a truncated escape and a trailing backslash are IllegalArgumentException")
  void truncatedEscapes() {
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject("{\"v\":\"\\u00"));
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject("{\"v\":\"abc\\"));
  }

  @Test
  @DisplayName("SC107: ASCII hex digits of either case decode")
  void asciiHexDigitsDecode() {
    assertEquals(Map.of("v", "\u00e9\u00c9A"),
        DemoJson.decodeObject("{\"v\":\"\\u00e9\\u00C9\\u0041\"}"));
  }

  @Test
  @DisplayName("null input is an IllegalArgumentException")
  void nullInput() {
    assertThrows(IllegalArgumentException.class, () -> DemoJson.decodeObject(null));
  }

  @Test
  @DisplayName("what the encoder writes decodes to the same object")
  void roundTrip() {
    Map<String, Object> value = Map.of("users", List.of(Map.of("username", "ops.1",
        "role", "ROLE_ADMIN")));
    assertEquals(value, DemoJson.decodeObject(DemoJson.encode(value)));
  }
}
