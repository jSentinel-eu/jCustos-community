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
package eu.jsentinel.jcustos.net;

import java.net.InetAddress;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Strict IP-literal parsing without name resolution. Accepts the textual
 * forms that appear in peer addresses and {@code X-Forwarded-For} entries:
 * {@code 203.0.113.5}, {@code 203.0.113.5:4711}, {@code 2001:db8::1},
 * {@code [2001:db8::1]} and {@code [2001:db8::1]:4711}. Anything that is not
 * such a literal, hostnames in particular, parses to empty.
 *
 * <p><strong>IPv4 is four decimal parts (SL060, CWE-1286).</strong> Each part is
 * 0 to 255 without a leading zero, also where an IPv6 literal embeds IPv4. Until
 * 00.87.00 the text went to {@link InetAddress#ofLiteral(String)} unchecked, which
 * also takes the {@code inet_aton} short forms: {@code 172.16} became
 * {@code 172.0.0.16}, {@code 10} became {@code 0.0.0.10} and {@code 010.0.0.1}
 * became {@code 10.0.0.1}. A port is one to five digits.</p>
 */
final class IpLiterals {

  /** One part of a dotted quad: 0 to 255, no leading zero. */
  private static final String OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
  private static final Pattern DOTTED_QUAD =
      Pattern.compile(OCTET + "(?:\\." + OCTET + "){3}");
  private static final Pattern PORT = Pattern.compile("[0-9]{1,5}");

  private IpLiterals() {
  }

  /**
   * Parses an IP literal, optionally with a port or in brackets.
   *
   * @param text candidate, may be {@code null}
   * @return the address, or empty when {@code text} is not an IP literal
   */
  static Optional<InetAddress> parse(String text) {
    if (text == null) {
      return Optional.empty();
    }
    String literal = stripPort(text.trim());
    return literal == null ? Optional.empty() : parseAddress(literal);
  }

  /**
   * Parses a bare IP literal: no port, no brackets.
   *
   * @param literal candidate, may be {@code null}
   * @return the address, or empty when {@code literal} is not a bare IP literal
   */
  static Optional<InetAddress> parseAddress(String literal) {
    if (literal == null || literal.isEmpty() || !hasStrictIpv4(literal)) {
      return Optional.empty();
    }
    try {
      return Optional.of(InetAddress.ofLiteral(literal));
    } catch (IllegalArgumentException notALiteral) {
      return Optional.empty();
    }
  }

  /**
   * SL060: an IPv4 literal, or the IPv4 tail of an IPv6 literal, must be a full dotted quad.
   * A text without a dot holds no IPv4 part, except a bare number, which is refused.
   */
  private static boolean hasStrictIpv4(String literal) {
    int lastColon = literal.lastIndexOf(':');
    if (lastColon < 0) {
      return DOTTED_QUAD.matcher(literal).matches();
    }
    String tail = literal.substring(lastColon + 1);
    return tail.indexOf('.') < 0 || DOTTED_QUAD.matcher(tail).matches();
  }

  /** The literal without port and brackets, or {@code null} for a malformed suffix. */
  private static String stripPort(String text) {
    if (text.startsWith("[")) {
      int close = text.indexOf(']');
      if (close < 0) {
        return null;
      }
      String suffix = text.substring(close + 1);
      if (!suffix.isEmpty() && !(suffix.startsWith(":") && isPort(suffix.substring(1)))) {
        return null;
      }
      return text.substring(1, close);
    }
    int firstColon = text.indexOf(':');
    if (firstColon >= 0 && firstColon == text.lastIndexOf(':')) {
      // exactly one colon: IPv4 with a port suffix
      return isPort(text.substring(firstColon + 1)) ? text.substring(0, firstColon) : null;
    }
    return text;
  }

  private static boolean isPort(String text) {
    return PORT.matcher(text).matches();
  }
}
