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
package eu.jsentinel.jcustos.jwt.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Duration;

/**
 * The single home of the size and key-strength bounds every JOSE parser and verifier of
 * jCustos applies (CWE-770, CWE-326).
 *
 * <p>JS-SEC-053 introduced the compact-size ceiling inside {@code jCustos-jwt}; the DPoP proof
 * parser of {@code jCustos-dpop} lived in another module and therefore never saw it (JS-SEC-148).
 * JS-SEC-029 introduced the RSA modulus floor for DPoP proof keys only; keys loaded from a JWKS
 * were never checked (JS-SEC-149). The constants live here, in the core API, so that every module
 * shares one value instead of a copy that drifts.
 *
 * @since 00.84.00
 */
@ExperimentalJCustosApi
public final class JoseLimits {

  /**
   * Maximum accepted length of a JOSE compact serialisation (JWS, JWE or DPoP proof). A signed
   * or encrypted JWT is at most a few tens of kilobytes; 100 kB sits far above any legitimate
   * token.
   */
  public static final int MAX_COMPACT_BYTES = 100_000;

  /** Smallest RSA modulus, in bits, accepted for signature verification (NIST SP 800-131A). */
  public static final int MIN_RSA_MODULUS_BITS = 2048;

  /**
   * Largest RSA modulus, in bits, accepted from an unauthenticated party (a DPoP proof key). A
   * larger modulus only amplifies the verification cost.
   */
  public static final int MAX_RSA_MODULUS_BITS = 8192;

  /** Maximum accepted length of a {@code jti} that is recorded for replay protection. */
  public static final int MAX_JTI_CHARS = 128;

  /**
   * Largest clock-skew leeway applied to {@code exp} and {@code nbf} of a JWT or ID token (SL184,
   * CWE-613, CWE-1284): 5 minutes. A larger leeway keeps an expired token valid for that long;
   * a drifting clock is fixed with time synchronisation (NTP), not with a wider window.
   *
   * @since 00.87.00
   */
  public static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(5);

  /**
   * Largest accepted age of a DPoP proof, measured from its {@code iat} (SL184, RFC 9449 §11.1):
   * 5 minutes. The proof's {@code jti} is retained for this long, which a store bounded by its
   * number of entries cannot promise for long windows.
   *
   * @since 00.87.00
   */
  public static final Duration MAX_DPOP_PROOF_AGE = Duration.ofMinutes(5);

  /**
   * Largest accepted distance of a DPoP proof's {@code iat} into the future (SL184): 60 seconds.
   *
   * @since 00.87.00
   */
  public static final Duration MAX_DPOP_FUTURE_SKEW = Duration.ofSeconds(60);

  /**
   * Number of segments of a compact JWS (RFC 7515 §7.1): header, payload, signature. The
   * {@code expectedSegments} argument of {@link #isCanonicalCompact(String, int)} for a signed
   * token or a DPoP proof.
   *
   * @since 00.87.00
   */
  public static final int JWS_SEGMENTS = 3;

  /**
   * Number of segments of a compact JWE (RFC 7516 §7.1): header, encrypted key, initialisation
   * vector, ciphertext, authentication tag. The {@code expectedSegments} argument of
   * {@link #isCanonicalCompact(String, int)} for an encrypted token.
   *
   * @since 00.87.00
   */
  public static final int JWE_SEGMENTS = 5;

  /** Index of the JWE encrypted-key segment, the only one RFC 7516 allows to be empty. */
  private static final int JWE_ENCRYPTED_KEY_SEGMENT = 1;

  /**
   * Unused low-order bits of the last character of a segment whose length is 2 modulo 4: two
   * characters carry 12 bits for one byte, the last four bits are padding (RFC 4648 §3.5).
   */
  private static final int UNUSED_BITS_TWO_REMAINING = 0x0F;

  /**
   * Unused low-order bits of the last character of a segment whose length is 3 modulo 4: three
   * characters carry 18 bits for two bytes, the last two bits are padding (RFC 4648 §3.5).
   */
  private static final int UNUSED_BITS_THREE_REMAINING = 0x03;

  private JoseLimits() {
  }

  /**
   * Counts the dot-separated segments of a JOSE compact serialisation without splitting it: three
   * for a JWS, five for a JWE (RFC 7515 §7.1, RFC 7516 §7.1). The parsers check the count before
   * they hand the value to the JOSE library, so a value of the wrong shape is refused without
   * being parsed (JS-SEC-098, CWE-1041: the single copy of what three parsers counted for
   * themselves).
   *
   * <p>Call it after the {@link #MAX_COMPACT_BYTES} check; it reads the whole value.
   *
   * @param compact the compact serialisation, non-null
   * @return the number of segments, at least one
   * @since 00.84.00
   */
  public static int countSegments(String compact) {
    int dots = 0;
    for (int i = 0; i < compact.length(); i++) {
      if (compact.charAt(i) == '.') {
        dots++;
      }
    }
    return dots + 1;
  }

  /**
   * Whether {@code compact} is a JOSE compact serialisation in its single canonical spelling
   * (SL189, CWE-347, CWE-20): exactly {@code expectedSegments} dot-separated segments, every
   * character from the base64url alphabet {@code [A-Za-z0-9_-]} (RFC 7515 §2: no padding, no
   * line breaks, no whitespace, no other characters), no empty segment where the
   * specification requires content, and every segment in canonical base64url (RFC 4648 §3.5,
   * RF02): its length is not {@code 1} modulo 4, and the unused low-order bits of its last
   * character are zero — four bits when the length is {@code 2} modulo 4, two bits when it is
   * {@code 3} modulo 4.
   *
   * <p>The JOSE library skips characters outside the alphabet while decoding, trims
   * surrounding whitespace and ignores the unused bits of the last character, so without this
   * check one signed token is accepted in several spellings — and anything keyed on the raw
   * value (a token-exchange cache, a revocation list, a per-token throttle) no longer keys on
   * the token. For a JWS only the signature segment can be varied that way (header and payload
   * are signed in their ASCII form): up to 16 spellings for a 2-modulo-4 segment such as an
   * ES256 signature. The parsers call it after the {@link #MAX_COMPACT_BYTES} check and before
   * the value reaches the library.
   *
   * <p>Empty segments: a JWS ({@code expectedSegments == 3}) has none — jCustos accepts neither
   * the unsecured {@code alg:none} form with its empty signature nor a detached payload. A JWE
   * ({@code expectedSegments == 5}) may leave only its second segment, the encrypted key, empty,
   * as RFC 7516 §7.1 prescribes for direct key agreement and direct encryption ({@code dir},
   * {@code ECDH-ES}).
   *
   * @param compact          the compact serialisation; {@code null} is not canonical
   * @param expectedSegments the required number of segments: {@link #JWS_SEGMENTS} for a JWS,
   *                         {@link #JWE_SEGMENTS} for a JWE
   * @return {@code true} if the value is canonical
   * @throws IllegalArgumentException if {@code expectedSegments} is neither
   *                                  {@link #JWS_SEGMENTS} nor {@link #JWE_SEGMENTS}
   * @since 00.87.00
   */
  public static boolean isCanonicalCompact(String compact, int expectedSegments) {
    return checkCompact(compact, expectedSegments, true);
  }

  /**
   * Whether {@code compact} has the shape of a JOSE compact serialisation in base64url: the
   * checks of {@link #isCanonicalCompact(String, int)} without the per-segment base64url
   * canonicality of RF02 — exactly {@code expectedSegments} dot-separated segments, every
   * character from {@code [A-Za-z0-9_-]}, and no empty segment except the JWE encrypted key.
   *
   * <p>A value that passes this check but not {@link #isCanonicalCompact(String, int)} is either
   * a variant of a token with set unused bits or a value that only resembles one, such as an
   * opaque PASETO token {@code v4.local.…}. Code that has to tell the two apart (the REST
   * credential filter, decision RF02-D1) uses this check together with a look at the header;
   * a JOSE parser uses {@link #isCanonicalCompact(String, int)}.
   *
   * @param compact          the value; {@code null} does not pass
   * @param expectedSegments {@link #JWS_SEGMENTS} or {@link #JWE_SEGMENTS}
   * @return {@code true} if the value has the base64url compact shape
   * @throws IllegalArgumentException if {@code expectedSegments} is neither
   *                                  {@link #JWS_SEGMENTS} nor {@link #JWE_SEGMENTS}
   * @since 00.87.00
   */
  public static boolean isBase64UrlCompact(String compact, int expectedSegments) {
    return checkCompact(compact, expectedSegments, false);
  }

  private static boolean checkCompact(String compact, int expectedSegments, boolean canonicalBits) {
    if (expectedSegments != JWS_SEGMENTS && expectedSegments != JWE_SEGMENTS) {
      throw new IllegalArgumentException("expectedSegments must be 3 or 5, was " + expectedSegments);
    }
    if (compact == null || compact.isEmpty()) {
      return false;
    }
    int segment = 0;
    int segmentLength = 0;
    int lastValue = 0;
    for (int i = 0; i < compact.length(); i++) {
      char c = compact.charAt(i);
      if (c == '.') {
        if (!isAcceptedSegment(segment, segmentLength, lastValue, expectedSegments, canonicalBits)) {
          return false;
        }
        segment++;
        if (segment >= expectedSegments) {
          return false;
        }
        segmentLength = 0;
      } else {
        int value = base64UrlValue(c);
        if (value < 0) {
          return false;
        }
        lastValue = value;
        segmentLength++;
      }
    }
    return segment == expectedSegments - 1
        && isAcceptedSegment(segment, segmentLength, lastValue, expectedSegments, canonicalBits);
  }

  private static boolean isAcceptedSegment(int segment, int length, int lastValue,
                                           int expectedSegments, boolean canonicalBits) {
    if (length == 0) {
      return mayBeEmpty(segment, expectedSegments);
    }
    return !canonicalBits || isCanonicalSegment(length, lastValue);
  }

  /**
   * Whether one non-empty segment of {@code length} characters, ending in the character with
   * alphabet index {@code lastValue}, is canonical base64url without padding (RFC 4648 §3.5):
   * a length of {@code 1} modulo 4 carries no whole byte, and the bits of the last character
   * that do not reach a whole byte must be zero, or several spellings decode to the same bytes.
   */
  private static boolean isCanonicalSegment(int length, int lastValue) {
    return switch (length % 4) {
      case 1 -> false;
      case 2 -> (lastValue & UNUSED_BITS_TWO_REMAINING) == 0;
      case 3 -> (lastValue & UNUSED_BITS_THREE_REMAINING) == 0;
      default -> true;
    };
  }

  private static boolean mayBeEmpty(int segment, int expectedSegments) {
    return expectedSegments == JWE_SEGMENTS && segment == JWE_ENCRYPTED_KEY_SEGMENT;
  }

  /** The base64url alphabet index of {@code c} (RFC 4648 Table 2), or {@code -1} outside it. */
  private static int base64UrlValue(char c) {
    if (c >= 'A' && c <= 'Z') {
      return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
      return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
      return c - '0' + 52;
    }
    if (c == '-') {
      return 62;
    }
    if (c == '_') {
      return 63;
    }
    return -1;
  }
}
