package eu.jsentinel.jcustos.demo.skill.rest;

import com.svenruppert.functional.result.Result;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Minimal JSON helper — encode primitive Java values to JSON and
 * parse flat {@code {"k":"v"}} objects.
 *
 * <p>Demo-grade. Production swaps for Jackson / Gson / native-image
 * JSON. The skill avoids a Jackson dependency in the minimum stack so
 * the consumer can pick one later without two on the classpath.
 *
 * <p>NB05 (CWE-674, CWE-400, CWE-770), since 00.85.00: {@link #parseFlat}
 * reads the body character by character, and the handlers bound the user
 * name and the display name to {@link #MAX_FIELD_LENGTH} characters. Until
 * 00.84.30 a regular expression with a recursive alternation read the
 * strings; a value of some 4 000 characters overflowed the stack of the
 * request thread, and the connection closed without an answer.
 */
public final class Json {

  /**
   * Longest user name or display name the handlers accept (NB05, like
   * SB74 in {@code demo-rest}): {@value} characters. A longer value is a
   * {@code 400} before it reaches the login-attempt policy, an audit event,
   * a log line or the user directory.
   *
   * @since 00.85.00
   */
  public static final int MAX_FIELD_LENGTH = 256;

  private Json() {
  }

  /** Encodes a Java value to JSON. Supports null, String, Number, Boolean, List, Map. */
  public static String encode(Object value) {
    if (value == null) return "null";
    if (value instanceof String s) return "\"" + escape(s) + "\"";
    if (value instanceof Boolean b) return b.toString();
    if (value instanceof Number n) return n.toString();
    if (value instanceof Map<?, ?> m) {
      StringBuilder sb = new StringBuilder("{");
      boolean first = true;
      for (Map.Entry<?, ?> e : m.entrySet()) {
        if (!first) sb.append(",");
        first = false;
        sb.append("\"").append(escape(String.valueOf(e.getKey()))).append("\":")
            .append(encode(e.getValue()));
      }
      return sb.append("}").toString();
    }
    if (value instanceof List<?> list) {
      StringBuilder sb = new StringBuilder("[");
      boolean first = true;
      for (Object item : list) {
        if (!first) sb.append(",");
        first = false;
        sb.append(encode(item));
      }
      return sb.append("]").toString();
    }
    return "\"" + escape(value.toString()) + "\"";
  }

  /**
   * Parses a flat {@code {"k":"v","k2":"v2"}} JSON object into a
   * {@code Map<String,String>}. Tolerates surrounding whitespace.
   * Returns an empty map on parse failure — demo only.
   *
   * <p>Members whose value is a number, {@code true}, {@code false},
   * {@code null}, an object or an array are skipped; their content is not
   * read into the map. A body that is not one JSON object, a key that
   * occurs twice, a raw control character inside a string, an unknown
   * escape or a <code>&#92;uXXXX</code> escape whose four digits are not ASCII hex
   * digits ({@code 0-9}, {@code a-f}, {@code A-F}, RFC 8259; RF11 since
   * 00.85.00) is a parse failure.
   *
   * <p>NB05 (CWE-674, CWE-400), since 00.85.00: a plain reader that walks
   * the body once, character by character, without recursion - a value of
   * any length up to the body limit of the {@code Router} is read, never a
   * {@code StackOverflowError}. Lengths are bounded by the handlers
   * ({@link #MAX_FIELD_LENGTH}).
   */
  public static Map<String, String> parseFlat(String body) {
    if (body == null) return new LinkedHashMap<>();
    return readFlatObject(body).fold(members -> members, malformed -> new LinkedHashMap<>());
  }

  /**
   * A user name the handlers pass on (NB05, CWE-770, CWE-117): at most
   * {@link #MAX_FIELD_LENGTH} characters, no control character.
   *
   * @since 00.85.00
   */
  public static boolean boundedName(String name) {
    return name.length() <= MAX_FIELD_LENGTH && name.chars().noneMatch(Character::isISOControl);
  }

  /**
   * An optional field the handlers pass on (NB05, CWE-770): absent, or at
   * most {@link #MAX_FIELD_LENGTH} characters.
   *
   * @since 00.85.00
   */
  public static boolean boundedField(String value) {
    return value == null || value.length() <= MAX_FIELD_LENGTH;
  }

  private static Result<Map<String, String>, String> readFlatObject(String body) {
    try {
      return Result.success(new FlatObjectReader(body).read());
    } catch (MalformedJsonException malformed) {
      return Result.failure(malformed.getMessage());
    }
  }

  private static String escape(String s) {
    StringBuilder sb = new StringBuilder(s.length() + 8);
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
            // every other control character as a six-character unicode escape: the
            // readers refuse raw control characters (NB05)
            sb.append("\\u00").append(HEX[c >> 4]).append(HEX[c & 0xF]);
          } else {
            sb.append(c);
          }
        }
      }
    }
    return sb.toString();
  }

  private static final char[] HEX = "0123456789abcdef".toCharArray();

  /**
   * Reads one flat JSON object in a single pass (NB05). Nested objects and
   * arrays are skipped with an explicit stack of closing brackets, so the
   * depth of the input never reaches the call stack.
   */
  private static final class FlatObjectReader {
    private final String text;
    private int pos;

    FlatObjectReader(String text) {
      this.text = text;
    }

    Map<String, String> read() {
      Map<String, String> members = new LinkedHashMap<>();
      Set<String> keys = new HashSet<>();
      skipWhitespace();
      expect('{');
      skipWhitespace();
      if (peek() == '}') {
        pos++;
      } else {
        while (true) {
          skipWhitespace();
          String key = readString();
          if (!keys.add(key)) {
            throw new MalformedJsonException("duplicate key");
          }
          skipWhitespace();
          expect(':');
          skipWhitespace();
          if (peek() == '"') {
            members.put(key, readString());
          } else {
            skipValue();
          }
          skipWhitespace();
          char next = next();
          if (next == '}') {
            break;
          }
          if (next != ',') {
            throw new MalformedJsonException("expected ',' or '}'");
          }
        }
      }
      skipWhitespace();
      if (pos != text.length()) {
        throw new MalformedJsonException("content after the object");
      }
      return members;
    }

    private String readString() {
      expect('"');
      StringBuilder value = new StringBuilder();
      while (true) {
        char c = next();
        if (c == '"') {
          return value.toString();
        }
        if (c == '\\') {
          value.append(readEscape());
        } else if (c < 0x20) {
          throw new MalformedJsonException("control character in a string");
        } else {
          value.append(c);
        }
      }
    }

    private char readEscape() {
      char c = next();
      return switch (c) {
        case '"', '\\', '/' -> c;
        case 'b' -> '\b';
        case 'f' -> '\f';
        case 'n' -> '\n';
        case 'r' -> '\r';
        case 't' -> '\t';
        case 'u' -> {
          int code = 0;
          for (int i = 0; i < 4; i++) {
            int digit = hexDigit(next());
            if (digit < 0) {
              throw new MalformedJsonException("bad unicode escape");
            }
            code = code * 16 + digit;
          }
          yield (char) code;
        }
        default -> throw new MalformedJsonException("unknown escape");
      };
    }

    /**
     * The value of an RFC 8259 {@code HEXDIG}: ASCII {@code 0-9}, {@code a-f},
     * {@code A-F}. RF11, since 00.85.00: the first NB05 reader used
     * {@code Character.digit(c, 16)}, which also accepts the fullwidth and the
     * other Unicode decimal digits that parsers following the RFC refuse, so a
     * gateway or proxy on the same path read a different string (CWE-436).
     *
     * @return the value, or {@code -1} for any other character
     */
    private static int hexDigit(char c) {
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

    /** Skips a number, {@code true}, {@code false}, {@code null}, an object or an array. */
    private void skipValue() {
      char first = peek();
      if (first == '{' || first == '[') {
        skipNested();
        return;
      }
      int start = pos;
      while (pos < text.length() && isScalarChar(text.charAt(pos))) {
        pos++;
      }
      String token = text.substring(start, pos);
      if (token.isEmpty()) {
        throw new MalformedJsonException("missing value");
      }
      if (!token.equals("true") && !token.equals("false") && !token.equals("null")
          && !isNumber(token)) {
        throw new MalformedJsonException("bad value");
      }
    }

    private void skipNested() {
      StringBuilder closers = new StringBuilder();
      do {
        char c = peek();
        switch (c) {
          case '"' -> readString();
          case '{' -> {
            pos++;
            closers.append('}');
          }
          case '[' -> {
            pos++;
            closers.append(']');
          }
          case '}', ']' -> {
            pos++;
            if (closers.charAt(closers.length() - 1) != c) {
              throw new MalformedJsonException("mismatched bracket");
            }
            closers.setLength(closers.length() - 1);
          }
          default -> pos++;
        }
      } while (!closers.isEmpty());
    }

    private static boolean isScalarChar(char c) {
      return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
          || c == '-' || c == '+' || c == '.' || c == 'E';
    }

    /** A JSON number: {@code -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)?}. */
    private static boolean isNumber(String token) {
      int i = token.startsWith("-") ? 1 : 0;
      int digits = skipDigits(token, i);
      if (digits == i || (token.charAt(i) == '0' && digits > i + 1)) {
        return false;
      }
      i = digits;
      if (i < token.length() && token.charAt(i) == '.') {
        digits = skipDigits(token, i + 1);
        if (digits == i + 1) {
          return false;
        }
        i = digits;
      }
      if (i < token.length() && (token.charAt(i) == 'e' || token.charAt(i) == 'E')) {
        i++;
        if (i < token.length() && (token.charAt(i) == '+' || token.charAt(i) == '-')) {
          i++;
        }
        digits = skipDigits(token, i);
        if (digits == i) {
          return false;
        }
        i = digits;
      }
      return i == token.length();
    }

    private static int skipDigits(String token, int from) {
      int i = from;
      while (i < token.length() && token.charAt(i) >= '0' && token.charAt(i) <= '9') {
        i++;
      }
      return i;
    }

    private void skipWhitespace() {
      while (pos < text.length()) {
        char c = text.charAt(pos);
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
          return;
        }
        pos++;
      }
    }

    private void expect(char expected) {
      if (next() != expected) {
        throw new MalformedJsonException("expected '" + expected + "'");
      }
    }

    private char peek() {
      if (pos >= text.length()) {
        throw new MalformedJsonException("unexpected end");
      }
      return text.charAt(pos);
    }

    private char next() {
      char c = peek();
      pos++;
      return c;
    }
  }

  /** A body {@link FlatObjectReader} cannot read; no stack trace, it never leaves this class. */
  private static final class MalformedJsonException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    MalformedJsonException(String reason) {
      super(reason, null, false, false);
    }
  }
}
