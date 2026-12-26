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

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * An IP address or CIDR range used to describe trusted proxies, for example
 * {@code 127.0.0.1}, {@code 10.0.0.0/8}, {@code ::1} or {@code fd00::/8}.
 * IPv4 and IPv6 ranges never match addresses of the other family; an
 * IPv4-mapped IPv6 address is treated as IPv4.
 *
 * <p><strong>Only the canonical notation is accepted (SL060, CWE-348, CWE-1286).</strong>
 * IPv4 is four decimal parts without leading zeros, there is no port (an IPv6 address may
 * stand in brackets, {@code [::1]}), the prefix length is 1 to 32 (IPv4) or 1 to 128 (IPv6),
 * and no bit beyond the prefix is set.
 * Until 00.87.00 the short notation of pf, {@code ip} or Apache passed: {@code 172.16/12}
 * became the public range {@code 172.0.0.0/12} instead of the private {@code 172.16.0.0/12},
 * {@code 10.0.0.7/8} silently trusted {@code 10.0.0.0/8}, and {@code /0} trusted every peer.
 * {@link #toString()} prints the range in force, {@code 172.16.0.0/12}, not the text it was
 * parsed from.</p>
 */
final class AddressRange {

  private static final Pattern PREFIX = Pattern.compile("[0-9]{1,3}");
  /** A run of decimal parts, for the hint at the canonical form of a short notation. */
  private static final Pattern SHORT_IPV4 = Pattern.compile("[0-9]{1,3}(?:\\.[0-9]{1,3}){0,3}");
  private static final int IPV4_PARTS = 4;

  private final byte[] base;
  private final int prefixLength;

  private AddressRange(byte[] base, int prefixLength) {
    this.base = base;
    this.prefixLength = prefixLength;
  }

  /**
   * Parses an address or CIDR range in canonical notation.
   *
   * @param text address literal, optionally followed by {@code /prefix}
   * @return the range
   * @throws IllegalArgumentException when the text is not an IP literal in canonical notation,
   *                                  the prefix is malformed, 0 or out of range, or a host bit
   *                                  beyond the prefix is set; the message names the expected
   *                                  form where it can
   */
  static AddressRange parse(String text) {
    Objects.requireNonNull(text, "text");
    String trimmed = text.trim();
    int slash = trimmed.indexOf('/');
    String addressPart = slash < 0 ? trimmed : trimmed.substring(0, slash);
    InetAddress address = IpLiterals.parseAddress(unbracketed(addressPart.trim()))
        .orElseThrow(() -> new IllegalArgumentException(
            "trusted proxy '" + trimmed + "' is not an IP address or CIDR range in canonical"
                + " notation" + canonicalHint(addressPart, slash < 0 ? "" : trimmed.substring(slash))));
    byte[] bytes = address.getAddress();
    int bits = bytes.length * 8;
    int prefix = bits;
    if (slash >= 0) {
      String prefixPart = trimmed.substring(slash + 1).trim();
      if (!PREFIX.matcher(prefixPart).matches()) {
        throw new IllegalArgumentException(
            "trusted proxy '" + trimmed + "' has a malformed prefix length");
      }
      prefix = Integer.parseInt(prefixPart);
      if (prefix == 0) {
        throw new IllegalArgumentException("trusted proxy '" + trimmed + "' has the prefix length"
            + " 0, which trusts every peer to set X-Forwarded-For; list the proxies' own"
            + " addresses or ranges");
      }
      if (prefix > bits) {
        throw new IllegalArgumentException(
            "trusted proxy '" + trimmed + "' has a prefix length outside 1.." + bits);
      }
    }
    byte[] network = masked(bytes, prefix);
    if (!Arrays.equals(network, bytes)) {
      throw new IllegalArgumentException("trusted proxy '" + trimmed + "' has bits set beyond"
          + " its prefix length; use " + format(network, prefix) + " for the range, or "
          + format(bytes, bits) + " for the single address");
    }
    return new AddressRange(bytes, prefix);
  }

  /** {@code [2001:db8::1]} without its brackets; anything else unchanged. */
  private static String unbracketed(String addressPart) {
    if (addressPart.length() > 2 && addressPart.startsWith("[") && addressPart.endsWith("]")) {
      String inner = addressPart.substring(1, addressPart.length() - 1);
      // brackets belong to IPv6 only, and nothing may follow them - no port
      return inner.indexOf(':') >= 0 ? inner : addressPart;
    }
    return addressPart;
  }

  /**
   * @param address candidate
   * @return {@code true} when the first {@code prefixLength} bits match
   */
  boolean contains(InetAddress address) {
    byte[] candidate = address.getAddress();
    if (candidate.length != base.length) {
      return false;
    }
    int fullBytes = prefixLength / 8;
    for (int i = 0; i < fullBytes; i++) {
      if (candidate[i] != base[i]) {
        return false;
      }
    }
    int remainingBits = prefixLength % 8;
    if (remainingBits == 0) {
      return true;
    }
    int mask = 0xFF << (8 - remainingBits);
    return (candidate[fullBytes] & mask) == (base[fullBytes] & mask);
  }

  /**
   * The range in force, in canonical notation: {@code 172.16.0.0/12}, {@code fd00::/8}, or the
   * address with its full prefix, {@code 127.0.0.1/32} (SL060).
   *
   * @return the normalised range
   */
  @Override
  public String toString() {
    return format(base, prefixLength);
  }

  private static byte[] masked(byte[] bytes, int prefix) {
    byte[] network = bytes.clone();
    for (int i = 0; i < network.length; i++) {
      int bitsKept = Math.clamp(prefix - i * 8L, 0, 8);
      network[i] = (byte) (network[i] & (0xFF << (8 - bitsKept)));
    }
    return network;
  }

  private static String format(byte[] bytes, int prefix) {
    String address;
    try {
      InetAddress parsed = InetAddress.getByAddress(bytes);
      address = parsed instanceof Inet4Address
          ? parsed.getHostAddress()
          : AddressBucket.canonicalIpv6(bytes);
    } catch (UnknownHostException impossible) {
      throw new IllegalStateException("an address of " + bytes.length + " bytes", impossible);
    }
    return address + "/" + prefix;
  }

  /**
   * "; use 172.16.0.0/12" for a short IPv4 notation such as {@code 172.16/12}, otherwise a
   * description of the canonical form.
   */
  private static String canonicalHint(String addressPart, String prefixSuffix) {
    String candidate = addressPart.trim();
    if (SHORT_IPV4.matcher(candidate).matches()) {
      String[] parts = candidate.split("\\.");
      StringBuilder canonical = new StringBuilder();
      for (int i = 0; i < IPV4_PARTS; i++) {
        int value = i < parts.length ? Integer.parseInt(parts[i]) : 0;
        if (value > 255) {
          return "; write IPv4 as four decimal parts from 0 to 255";
        }
        if (i > 0) {
          canonical.append('.');
        }
        canonical.append(value);
      }
      return "; write IPv4 as four decimal parts without leading zeros, for example "
          + canonical + prefixSuffix.trim();
    }
    return "; write IPv4 as four decimal parts without leading zeros, without a port";
  }
}
