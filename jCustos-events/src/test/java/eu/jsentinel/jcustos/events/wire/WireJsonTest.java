package eu.jsentinel.jcustos.events.wire;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

@DisplayName("WireJson — malformed input is contained (H4)")
class WireJsonTest {

  /**
   * Fixed, deterministic corpus of broken inputs (no randomness — Memory
   * discipline). Each must yield {@link EventWireException} or a clean parse;
   * never a raw JDK runtime exception leaking out of the parser.
   */
  private static final List<String> MALFORMED = List.of(
      "",                       // empty
      "{",                      // just an opening brace
      "{\"a\"",                 // key, no colon/value
      "{\"a\" \"b\"}",          // missing colon
      "{\"a\":\"b\"",           // missing closing brace
      "{\"a\":\"b\"}trailing",  // trailing garbage
      "{\"a\":\"x",             // unterminated string
      "{\"a\":\"\\",            // lone backslash at end (truncated escape)
      "{\"a\":\"\\u12\"}",      // truncated \\u (fewer than 4 hex digits)
      "{\"a\":\"\\uZZZZ\"}",    // non-hex \\u
      "{\"a\":\"\\q\"}",        // invalid escape
      "{\"a\":99999999999999999999}", // number overflow (> Long.MAX_VALUE)
      "{\"a\":-}",              // minus with no digits
      "{\"a\":{\"b\":\"c\"}}",  // nested object (engine is flat-object only)
      "{\"a\":}",               // missing value
      "{,}",                    // junk
      "{\"a\":\"b\",}"          // dangling comma
  );

  @Test
  @DisplayName("every malformed input throws EventWireException, never a raw JDK exception")
  void malformedInputsAreContained() {
    for (String bad : MALFORMED) {
      try {
        WireJson.parseObject(bad);
        // a clean parse is an acceptable outcome too — the contract is only
        // "no raw JDK runtime exception escapes".
      } catch (EventWireException expected) {
        // contained — good
      } catch (RuntimeException leaked) {
        fail("input " + quote(bad) + " leaked a non-EventWireException: "
            + leaked.getClass().getName() + ": " + leaked.getMessage());
      }
    }
  }

  @Test
  @DisplayName("a well-formed flat object still round-trips")
  void wellFormedStillParses() {
    Map<String, Object> parsed =
        WireJson.parseObject("{\"name\":\"alice\",\"sequence\":42}");
    assertEquals("alice", parsed.get("name"));
    assertEquals(42L, parsed.get("sequence"));
  }

  // SL169 (since 00.87.00): the overflow used to carry the JDK cause, whose
  // message repeated the digits; it now names the position only.
  @Test
  @DisplayName("SL169: a number overflow is an EventWireException with its position, no digits and no cause")
  void numberOverflowNamesThePositionOnly() {
    EventWireException ex = catchWire("{\"a\":99999999999999999999}");
    assertEquals("number out of range at 5", ex.getMessage());
    assertNull(ex.getCause(), "the JDK cause would quote the digits");
  }

  @Test
  @DisplayName("SL169: an invalid escape is named by its position, not by the escaped character")
  void invalidEscapeNamesThePositionOnly() {
    assertEquals("invalid escape at 6", catchWire("{\"a\":\"\\q\"}").getMessage());
  }

  // ---- SL168: strict JSON grammar -------------------------------------------

  /** Inputs RFC 8259 does not allow and that this parser read up to 00.86.00. */
  private static final List<String> NOT_JSON = List.of(
      "{\"tenantId\":\"globex\",\"tenantId\":\"acme\"}",   // duplicate key, last won
      "{\"sequence\":" + (char) 0x0661 + (char) 0x0662 + "}",    // Arabic-Indic digits, read as 12
      "{\"sequence\":0007}",                                   // leading zeros, read as 7
      "{\"sequence\":-07}",                                    // leading zero after the sign
      "{\"k\":\"\\u+061\"}",                                  // signed escape, read as 'a'
      "{\"k\":\"\\u-001\"}",                                  // negative escape, read as U+FFFF
      "{\"k\":\"\\u" + (char) 0x0660 + (char) 0x0660 + "61\"}", // non-ASCII hex digits
      "{\"k\":" + (char) 0x2003 + "\"v\"}",                     // EM SPACE between tokens
      "{" + (char) 0x001F + "\"k\":\"v\"}",                       // UNIT SEPARATOR between tokens
      "{\"k\":\"v\"" + (char) 0x000B + "}",                       // VERTICAL TAB between tokens
      (char) 0x3000 + "{\"k\":\"v\"}",                            // IDEOGRAPHIC SPACE before the object
      "{\"k\":\"acme\tglobex\"}",                               // raw TAB inside a string
      "{\"k\":\"acme" + (char) 0x0001 + "globex\"}",               // raw U+0001 inside a string
      "{\"k\":\"acme\nglobex\"}",                               // raw LINE FEED inside a string
      "{\"k\":\"acme" + (char) 0x0000 + "\"}",                    // raw NUL inside a string
      "{\"acme\tglobex\":\"v\"}");                               // raw TAB inside a key

  @Test
  @DisplayName("SL168: input outside the JSON grammar is refused, and the message quotes no value")
  void inputOutsideTheGrammarIsRefused() {
    for (String bad : NOT_JSON) {
      EventWireException ex = catchWire(bad);
      String message = ex.getMessage();
      for (String value : List.of("globex", "acme", "+061", "-001", "0007",
          String.valueOf((char) 0x0661))) {
        assertFalse(message.contains(value), quote(bad) + " -> " + message);
      }
    }
    assertTrue(catchWire(NOT_JSON.getFirst()).getMessage().contains("duplicate field"));
  }

  @Test
  @DisplayName("SL168: a raw control character inside a string is refused with its position; escaped it still parses")
  void rawControlCharacterInStringIsRefused() {
    assertEquals("unescaped control character in string at 10",
        catchWire("{\"k\":\"acme\tglobex\"}").getMessage());
    for (char c = 0; c < 0x20; c++) {
      String raw = "{\"k\":\"a" + c + "b\"}";
      assertTrue(catchWire(raw).getMessage().startsWith("unescaped control character"),
          "U+" + Integer.toHexString(c));
    }
    Map<String, Object> escaped = WireJson.parseObject(
        "{\"k\":\"a\\tb\\u0001c\\u001fd\\n\"}");
    assertEquals("a\tb\u0001c\u001fd\n", escaped.get("k"));
    String written = WireJson.writeObject(Map.of("k", "x\u0000\t\u001f\u007fy"));
    for (int i = 0; i < written.length(); i++) {
      assertTrue(written.charAt(i) >= 0x20, "the writer escapes every control character");
    }
    assertEquals("x\u0000\t\u001f\u007fy", WireJson.parseObject(written).get("k"));
  }

  @Test
  @DisplayName("SL168: the four JSON white-space characters, a single zero and escapes still parse")
  void validJsonStillParses() {
    Map<String, Object> parsed = WireJson.parseObject(
        " \t\r\n{ \"k\" :\t\"\\u0041\\u00e9\" ,\r\n\"zero\": 0 , \"neg\" : -0, \"n\":-12 }\n");
    assertEquals("A\u00e9", parsed.get("k"));
    assertEquals(0L, parsed.get("zero"));
    assertEquals(0L, parsed.get("neg"));
    assertEquals(-12L, parsed.get("n"));
  }

  // ---- SL169: bounded number errors -----------------------------------------

  @Test
  @DisplayName("SL169: a number too long for any long names only its length and carries no cause")
  void numberTooLongNamesOnlyTheLength() {
    EventWireException ex = catchWire("{\"sequence\":" + "9".repeat(1_000_000) + "}");
    assertEquals("number out of range: 1000000 characters", ex.getMessage());
    assertNull(ex.getCause(), "the JDK cause would carry the digits a second time");
    assertEquals("number out of range: 21 characters",
        catchWire("{\"a\":" + "1".repeat(21) + "}").getMessage());
    assertEquals("number out of range: 21 characters",
        catchWire("{\"a\":-" + "1".repeat(20) + "}").getMessage());
    assertEquals(Long.MIN_VALUE, WireJson.parseObject("{\"a\":" + Long.MIN_VALUE + "}").get("a"),
        "the longest valid token, sign and 19 digits, is still read");
  }

  private static EventWireException catchWire(String json) {
    try {
      WireJson.parseObject(json);
      return fail("expected EventWireException for " + quote(json));
    } catch (EventWireException e) {
      return e;
    }
  }

  private static String quote(String s) {
    return "<<" + s + ">>";
  }
}
