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

import eu.jsentinel.jcustos.events.api.WellFormedText;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Minimal flat-object JSON engine for the wire codec (no Jackson). Handles a
 * single JSON object whose values are strings or non-negative integers — all
 * the envelope's wire fields are strings (byte arrays base64-encoded) plus the
 * numeric sequence.
 *
 * <p>Strict reading (SL168, CWE-436, since 00.87.00): the parser accepts the
 * JSON grammar of RFC 8259 and nothing beyond it, so that every other reader
 * of the same raw text sees the values jCustos verified. A key named twice is
 * refused (other parsers let the first occurrence win, this one let the last),
 * white space is the four JSON characters only, a string carries no raw
 * control character U+0000 to U+001F, a {@code &#92;u} escape takes four ASCII
 * hex digits and no sign, and a number consists of ASCII digits without
 * leading zeros. Up to 00.86.00 duplicate keys, raw control characters in
 * strings, Unicode white space and digits, signed escapes and leading zeros
 * were read. The writer never produced any of them: it escapes every
 * character below U+0020.
 *
 * <p>Error messages name positions and lengths, never a part of a value
 * (SL168, SL169).
 */
final class WireJson {

  private WireJson() {
  }

  static String writeObject(Map<String, Object> fields) {
    StringBuilder out = new StringBuilder();
    out.append('{');
    boolean first = true;
    for (Map.Entry<String, Object> e : fields.entrySet()) {
      if (!first) {
        out.append(',');
      }
      first = false;
      writeString(out, e.getKey());
      out.append(':');
      Object value = e.getValue();
      if (value instanceof Number n) {
        out.append(n.longValue());
      } else {
        writeString(out, String.valueOf(value));
      }
    }
    out.append('}');
    return out.toString();
  }

  private static void writeString(StringBuilder out, String s) {
    out.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> out.append("\\\"");
        case '\\' -> out.append("\\\\");
        case '\n' -> out.append("\\n");
        case '\r' -> out.append("\\r");
        case '\t' -> out.append("\\t");
        default -> {
          if (mustEscape(c)) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
        }
      }
    }
    out.append('"');
  }

  // JS-SEC-110 (CWE-93): besides the C0 controls JSON requires to be escaped,
  // DEL, the C1 controls (U+0085 NEXT LINE among them) and the Unicode line and
  // paragraph separators are written as six-character Unicode escapes. JSON
  // allows them raw, but a line-oriented consumer that splits on Unicode line
  // terminators would cut one record into several. The escape is plain JSON —
  // every decoder, including earlier versions of this one, reads the same
  // value.
  private static boolean mustEscape(char c) {
    return c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0x2028 || c == 0x2029;
  }

  /**
   * Longest number token that is parsed at all (SL169): the 19 digits of
   * {@link Long#MAX_VALUE} and a sign. A longer token is out of range whatever
   * its digits, and is refused without copying it.
   */
  static final int MAX_NUMBER_TOKEN_LENGTH = 20;

  static Map<String, Object> parseObject(String json) {
    Parser p = new Parser(json);
    p.ws();
    Map<String, Object> map = p.object();
    p.ws();
    if (!p.end()) {
      throw new EventWireException("trailing content in JSON at " + p.pos);
    }
    return map;
  }

  private static final class Parser {
    private final String s;
    private int pos;

    Parser(String s) {
      this.s = s;
    }

    boolean end() {
      return pos >= s.length();
    }

    // SL168: JSON white space is space, tab, line feed and carriage return;
    // Character.isWhitespace also admitted U+000B, U+001C-U+001F and Unicode spaces.
    void ws() {
      while (pos < s.length() && isJsonWhitespace(s.charAt(pos))) {
        pos++;
      }
    }

    private static boolean isJsonWhitespace(char c) {
      return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    Map<String, Object> object() {
      expect('{');
      Map<String, Object> map = new LinkedHashMap<>();
      ws();
      if (peek() == '}') {
        pos++;
        return map;
      }
      while (true) {
        ws();
        int keyStart = pos;
        String key = string();
        // SL168 (CWE-436): one name, one value. A duplicate is read differently
        // by different parsers (last wins here, first wins in others), so it is
        // malformed rather than silently resolved, as in CanonicalJson.
        if (map.containsKey(key)) {
          throw new EventWireException("duplicate field in wire JSON at " + keyStart);
        }
        ws();
        expect(':');
        ws();
        map.put(key, value());
        ws();
        if (end()) {
          throw new EventWireException("expected ',' or '}' but reached end of JSON");
        }
        char c = s.charAt(pos++);
        if (c == ',') {
          continue;
        }
        if (c == '}') {
          return map;
        }
        throw new EventWireException("expected ',' or '}' at " + (pos - 1));
      }
    }

    Object value() {
      char c = peek();
      if (c == '"') {
        return string();
      }
      return number();
    }

    String string() {
      expect('"');
      StringBuilder sb = new StringBuilder();
      while (true) {
        if (end()) {
          throw new EventWireException("unterminated string");
        }
        char c = s.charAt(pos++);
        if (c == '"') {
          return wellFormed(sb);
        }
        // SL168 (CWE-436): RFC 8259 section 7 requires U+0000 to U+001F to be
        // escaped inside a string; a strict reader in front of the bridge
        // refuses them raw, so this one does too. The message names the
        // position, never the character or the value around it.
        if (c < 0x20) {
          throw new EventWireException("unescaped control character in string at " + (pos - 1));
        }
        if (c == '\\') {
          if (end()) {
            throw new EventWireException("unterminated escape sequence");
          }
          char esc = s.charAt(pos++);
          switch (esc) {
            case '"' -> sb.append('"');
            case '\\' -> sb.append('\\');
            case '/' -> sb.append('/');
            case 'n' -> sb.append('\n');
            case 'r' -> sb.append('\r');
            case 't' -> sb.append('\t');
            case 'b' -> sb.append('\b');
            case 'f' -> sb.append('\f');
            case 'u' -> {
              if (pos + 4 > s.length()) {
                throw new EventWireException("truncated \\u escape");
              }
              // SL168: four ASCII hex digits; Integer.parseInt also took a sign
              // ("+061", "-001") and non-ASCII digits.
              int code = 0;
              for (int i = 0; i < 4; i++) {
                int digit = asciiHexDigit(s.charAt(pos + i));
                if (digit < 0) {
                  throw new EventWireException("invalid \\u escape at " + (pos - 2));
                }
                code = (code << 4) | digit;
              }
              sb.append((char) code);
              pos += 4;
            }
            // SL169: the position only, not the escaped character.
            default -> throw new EventWireException("invalid escape at " + (pos - 2));
          }
        } else {
          sb.append(c);
        }
      }
    }

    // JS-SEC-111 (CWE-176): a lone surrogate — written raw or as a single
    // Unicode escape such as U+D800 — has no UTF-8 encoding and would enter
    // the signature base as '?'. Reject it here so the caller gets a decode
    // error.
    private static String wellFormed(StringBuilder sb) {
      if (!WellFormedText.isWellFormed(sb)) {
        throw new EventWireException("string contains an unpaired surrogate");
      }
      return sb.toString();
    }

    private static int asciiHexDigit(char c) {
      if (c >= '0' && c <= '9') {
        return c - '0';
      }
      if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
      }
      if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
      }
      return -1;
    }

    private static boolean isAsciiDigit(char c) {
      return c >= '0' && c <= '9';
    }

    // SL168: ASCII digits only (Character.isDigit also took U+0661 and other
    // Unicode digits) and no leading zero. The sign stays syntactic; the value
    // range is EventSequence's to check.
    Long number() {
      int start = pos;
      if (peek() == '-') {
        pos++;
      }
      int digitsStart = pos;
      while (pos < s.length() && isAsciiDigit(s.charAt(pos))) {
        pos++;
      }
      if (pos == digitsStart) {
        throw new EventWireException("expected value at " + start);
      }
      if (s.charAt(digitsStart) == '0' && pos - digitsStart > 1) {
        throw new EventWireException("number with a leading zero at " + start);
      }
      int length = pos - start;
      // SL169 (CWE-779): a token longer than any long is refused before it is
      // copied, and the message names its length only - it used to carry the
      // whole digit run, twice with the cause, as long as the request body.
      if (length > MAX_NUMBER_TOKEN_LENGTH) {
        throw new EventWireException("number out of range: " + length + " characters");
      }
      try {
        return Long.parseLong(s, start, pos, 10);
      } catch (NumberFormatException e) {
        // SL169: a shorter token that still overflows is named by its
        // position; neither the message nor a cause carries its digits.
        throw new EventWireException("number out of range at " + start);
      }
    }

    char peek() {
      if (end()) {
        throw new EventWireException("unexpected end of JSON");
      }
      return s.charAt(pos);
    }

    void expect(char c) {
      if (end() || s.charAt(pos) != c) {
        throw new EventWireException("expected '" + c + "' at " + pos);
      }
      pos++;
    }
  }
}
