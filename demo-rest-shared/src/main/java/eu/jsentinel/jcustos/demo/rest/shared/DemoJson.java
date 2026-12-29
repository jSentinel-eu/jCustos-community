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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Tiny demo JSON encoder/decoder using only JDK APIs. Demo-only — not a
 * production JSON implementation.
 * <p>
 * SL079 (CWE-674, CWE-755, CWE-20), since 00.87.00: the decoder is bounded and strict. It
 * refuses, with an {@link IllegalArgumentException},
 * <ul>
 *   <li>objects and arrays nested deeper than {@link #MAX_DEPTH} levels - until 00.86.00 the
 *       recursive parser had no limit, and some 60 000 opening brackets, well below the
 *       64 KiB body limit of {@code demo-rest}, ended in a {@link StackOverflowError} that no
 *       {@code catch (RuntimeException)} of a caller saw;</li>
 *   <li>input longer than {@link #MAX_INPUT_LENGTH} characters, so the CLI and the Vaadin REST
 *       client, which read answers without the server's body limit, are bounded as well;</li>
 *   <li>anything but white space after the top-level value - trailing data used to be
 *       dropped silently;</li>
 *   <li>a key that occurs twice in one object - the last one used to win, which a proxy or
 *       validator with the rule "first one wins" reads differently;</li>
 *   <li>a truncated escape sequence, with the same exception as every other malformed
 *       input.</li>
 * </ul>
 * Every failure of {@link #decodeObject(String)} is an {@link IllegalArgumentException}; no
 * {@link Error} leaves the parser for any input within the limits.
 */
public final class DemoJson {

  /**
   * Deepest nesting of objects and arrays {@link #decodeObject(String)} accepts (SL079): {@value}
   * levels; the top-level object is the first. The demo's own documents need three.
   *
   * @since 00.87.00
   */
  public static final int MAX_DEPTH = 32;

  /**
   * Longest input {@link #decodeObject(String)} accepts (SL079): {@value} characters (4 Mi).
   * The server reads at most 64 KiB of a request body; the bound covers the clients, which
   * decode answers of any size the server sends.
   *
   * @since 00.87.00
   */
  public static final int MAX_INPUT_LENGTH = 4 * 1024 * 1024;

  private DemoJson() {
  }

  public static String encode(Object value) {
    StringBuilder sb = new StringBuilder();
    write(sb, value);
    return sb.toString();
  }

  /**
   * Decodes a JSON object.
   *
   * @param json the document; non-null
   * @return the object's members in document order
   * @throws IllegalArgumentException when {@code json} is no JSON object, is longer than
   *                                  {@link #MAX_INPUT_LENGTH}, nests deeper than
   *                                  {@link #MAX_DEPTH}, repeats a key within an object or
   *                                  carries anything but white space after the object (SL079)
   */
  public static Map<String, Object> decodeObject(String json) {
    if (json == null) {
      throw new IllegalArgumentException("No JSON input");
    }
    if (json.length() > MAX_INPUT_LENGTH) {
      throw new IllegalArgumentException("JSON input longer than " + MAX_INPUT_LENGTH);
    }
    Parser parser = new Parser(json);
    Object value = parser.readValue();
    // SL079: the document ends with its value - trailing data is no longer dropped silently
    parser.expectEnd();
    if (!(value instanceof Map<?, ?> raw)) {
      throw new IllegalArgumentException("Expected JSON object");
    }
    @SuppressWarnings("unchecked")
    Map<String, Object> result = (Map<String, Object>) raw;
    return result;
  }

  private static void write(StringBuilder sb, Object v) {
    switch (v) {
      case null -> sb.append("null");
      case String s -> writeString(sb, s);
      case Boolean b -> sb.append(b);
      case Number n -> sb.append(n);
      case Map<?, ?> m -> {
        sb.append('{');
        boolean first = true;
        for (Map.Entry<?, ?> e : m.entrySet()) {
          if (!first) sb.append(',');
          writeString(sb, String.valueOf(e.getKey()));
          sb.append(':');
          write(sb, e.getValue());
          first = false;
        }
        sb.append('}');
      }
      case Iterable<?> it -> {
        sb.append('[');
        boolean first = true;
        for (Object x : it) {
          if (!first) sb.append(',');
          write(sb, x);
          first = false;
        }
        sb.append(']');
      }
      default -> writeString(sb, v.toString());
    }
  }

  private static void writeString(StringBuilder sb, String s) {
    sb.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> sb.append("\\\"");
        case '\\' -> sb.append("\\\\");
        case '\n' -> sb.append("\\n");
        case '\r' -> sb.append("\\r");
        case '\t' -> sb.append("\\t");
        default -> {
          if (c < 0x20) {
            sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
          } else {
            sb.append(c);
          }
        }
      }
    }
    sb.append('"');
  }

  private static final class Parser {
    private final String s;
    private int i;
    /** Objects and arrays open around the current position (SL079). */
    private int depth;

    Parser(String s) {
      this.s = s;
    }

    Object readValue() {
      skipWs();
      if (i >= s.length()) throw new IllegalArgumentException("Unexpected end of JSON");
      char c = s.charAt(i);
      return switch (c) {
        case '{' -> readObject();
        case '[' -> readArray();
        case '"' -> readString();
        case 't', 'f' -> readBool();
        case 'n' -> readNull();
        default -> readNumber();
      };
    }

    private Map<String, Object> readObject() {
      expect('{');
      enter();
      Map<String, Object> map = new LinkedHashMap<>();
      skipWs();
      if (peek() == '}') {
        i++;
        depth--;
        return map;
      }
      while (true) {
        skipWs();
        String key = readString();
        skipWs();
        expect(':');
        Object value = readValue();
        // SL079: a repeated key is refused - the last one used to win
        if (map.containsKey(key)) {
          throw new IllegalArgumentException("Duplicate key in object");
        }
        map.put(key, value);
        skipWs();
        char c = peek();
        if (c == ',') {
          i++;
          continue;
        }
        if (c == '}') {
          i++;
          depth--;
          return map;
        }
        throw new IllegalArgumentException("Expected , or } in object");
      }
    }

    private List<Object> readArray() {
      expect('[');
      enter();
      List<Object> list = new ArrayList<>();
      skipWs();
      if (peek() == ']') {
        i++;
        depth--;
        return list;
      }
      while (true) {
        list.add(readValue());
        skipWs();
        char c = peek();
        if (c == ',') {
          i++;
          continue;
        }
        if (c == ']') {
          i++;
          depth--;
          return list;
        }
        throw new IllegalArgumentException("Expected , or ] in array");
      }
    }

    /**
     * Reads a JSON string. A {@code u} escape takes exactly four ASCII hex digits (RFC 8259
     * {@code HEXDIG}, SC107, the sibling of RF11 and RF26): {@code Integer.parseInt(hex, 16)},
     * used up to 00.86.00, also took a sign and every Unicode decimal digit, so that
     * {@code "u+061dmin"} after a backslash read as {@code admin} here while a conforming
     * reader in front of the demo saw something else. Keep the rule when copying this reader.
     * The messages never repeat the value read.
     */
    private String readString() {
      expect('"');
      StringBuilder sb = new StringBuilder();
      while (i < s.length()) {
        char c = s.charAt(i++);
        if (c == '"') return sb.toString();
        if (c == '\\') {
          if (i >= s.length()) throw new IllegalArgumentException("Unterminated string");
          char e = s.charAt(i++);
          switch (e) {
            case '"' -> sb.append('"');
            case '\\' -> sb.append('\\');
            case '/' -> sb.append('/');
            case 'n' -> sb.append('\n');
            case 'r' -> sb.append('\r');
            case 't' -> sb.append('\t');
            case 'b' -> sb.append('\b');
            case 'f' -> sb.append('\f');
            case 'u' -> {
              if (i + 4 > s.length()) throw new IllegalArgumentException("Truncated unicode escape");
              int code = 0;
              for (int k = 0; k < 4; k++) {
                int digit = hexDigit(s.charAt(i + k));
                if (digit < 0) throw new IllegalArgumentException("Bad unicode escape");
                code = (code << 4) | digit;
              }
              sb.append((char) code);
              i += 4;
            }
            default -> throw new IllegalArgumentException("Bad escape: \\" + e);
          }
        } else {
          sb.append(c);
        }
      }
      throw new IllegalArgumentException("Unterminated string");
    }

    /** @return the value of an ASCII hex digit, or -1 for any other character (SC107) */
    private static int hexDigit(char c) {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    }

    private Boolean readBool() {
      if (s.startsWith("true", i)) {
        i += 4;
        return Boolean.TRUE;
      }
      if (s.startsWith("false", i)) {
        i += 5;
        return Boolean.FALSE;
      }
      throw new IllegalArgumentException("Expected boolean");
    }

    private Object readNull() {
      if (s.startsWith("null", i)) {
        i += 4;
        return null;
      }
      throw new IllegalArgumentException("Expected null");
    }

    private Number readNumber() {
      int start = i;
      if (peek() == '-') i++;
      while (i < s.length()) {
        char c = s.charAt(i);
        if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
          i++;
        } else {
          break;
        }
      }
      String n = s.substring(start, i);
      if (n.contains(".") || n.contains("e") || n.contains("E")) {
        return Double.parseDouble(n);
      }
      return Long.parseLong(n);
    }

    /**
     * SL079 (CWE-674): one more object or array is open; beyond {@link #MAX_DEPTH} the input
     * is refused before the parser descends - the stack stays bounded for any input.
     */
    private void enter() {
      if (++depth > MAX_DEPTH) {
        throw new IllegalArgumentException("JSON nested deeper than " + MAX_DEPTH);
      }
    }

    /** SL079: nothing but white space may follow the top-level value. */
    void expectEnd() {
      skipWs();
      if (i < s.length()) {
        throw new IllegalArgumentException("Unexpected data after JSON value");
      }
    }

    private char peek() {
      return i < s.length() ? s.charAt(i) : '\0';
    }

    private void skipWs() {
      while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
    }

    private void expect(char c) {
      skipWs();
      if (i >= s.length() || s.charAt(i) != c) {
        throw new IllegalArgumentException("Expected '" + c + "'");
      }
      i++;
    }
  }
}
