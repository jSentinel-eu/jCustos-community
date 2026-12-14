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
package eu.jsentinel.jcustos.webauthn.rest;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The JSON writing of the WebAuthn endpoints: response objects, and the client's
 * {@code PublicKeyCredential} written back as text after {@code BoundedJson} parsed the request.
 *
 * <p>The values are those {@code BoundedJson} produces - {@link Map}, {@link List},
 * {@link String}, {@link Long}, {@link Double}, {@link Boolean} and {@code null} - so a parsed
 * value written again means the same JSON (RFC 8259). Strings escape quotes, backslashes, control
 * characters, the markup characters and the two JavaScript line separators, as the lockout
 * handler of {@code jCustos-rest} does.</p>
 */
final class JsonText {

  private JsonText() {
    throw new AssertionError("no instances");
  }

  /**
   * Writes a value {@code BoundedJson} produced.
   *
   * @param value the value
   * @return its JSON text
   * @throws IllegalArgumentException for a value of another type or a non-finite number
   */
  static String write(Object value) {
    StringBuilder json = new StringBuilder();
    append(json, value);
    return json.toString();
  }

  static void append(StringBuilder json, Object value) {
    switch (value) {
      case null -> json.append("null");
      case String text -> string(json, text);
      case Boolean flag -> json.append(flag.booleanValue());
      case Long number -> json.append(number.longValue());
      case Integer number -> json.append(number.intValue());
      case Double number -> {
        if (number.isNaN() || number.isInfinite()) {
          throw new IllegalArgumentException("a JSON number is finite");
        }
        json.append(number.doubleValue());
      }
      case Map<?, ?> object -> {
        json.append('{');
        boolean first = true;
        for (Map.Entry<?, ?> member : object.entrySet()) {
          if (!(member.getKey() instanceof String name)) {
            throw new IllegalArgumentException("a JSON member name is a string");
          }
          json.append(first ? "" : ",");
          first = false;
          string(json, name);
          json.append(':');
          append(json, member.getValue());
        }
        json.append('}');
      }
      case List<?> array -> {
        json.append('[');
        boolean first = true;
        for (Object element : array) {
          json.append(first ? "" : ",");
          first = false;
          append(json, element);
        }
        json.append(']');
      }
      default -> throw new IllegalArgumentException("not a JSON value: "
          + value.getClass().getName());
    }
  }

  /** Writes a quoted, escaped JSON string. */
  static void string(StringBuilder json, String value) {
    json.append('"');
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"' -> json.append("\\\"");
        case '\\' -> json.append("\\\\");
        case '\n' -> json.append("\\n");
        case '\r' -> json.append("\\r");
        case '\t' -> json.append("\\t");
        default -> {
          if (c < 0x20 || c == '<' || c == '>' || c == '&' || c == '\'' || c == '\u2028'
              || c == '\u2029') {
            json.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
          } else {
            json.append(c);
          }
        }
      }
    }
    json.append('"');
  }
}
