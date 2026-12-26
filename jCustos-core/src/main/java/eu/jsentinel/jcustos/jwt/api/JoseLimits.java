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
   * line breaks, no whitespace, no other characters), and no empty segment where the
   * specification requires content.
   *
   * <p>The JOSE library skips characters outside the alphabet while decoding and trims
   * surrounding whitespace, so without this check one signed token is accepted in any number of
   * spellings — and anything keyed on the raw value (a token-exchange cache, a revocation list,
   * a per-token throttle) no longer keys on the token. The parsers call it after the
   * {@link #MAX_COMPACT_BYTES} check and before the value reaches the library.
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
    if (expectedSegments != JWS_SEGMENTS && expectedSegments != JWE_SEGMENTS) {
      throw new IllegalArgumentException("expectedSegments must be 3 or 5, was " + expectedSegments);
    }
    if (compact == null || compact.isEmpty()) {
      return false;
    }
    int segment = 0;
    int segmentLength = 0;
    for (int i = 0; i < compact.length(); i++) {
      char c = compact.charAt(i);
      if (c == '.') {
        if (segmentLength == 0 && !mayBeEmpty(segment, expectedSegments)) {
          return false;
        }
        segment++;
        if (segment >= expectedSegments) {
          return false;
        }
        segmentLength = 0;
      } else if (isBase64UrlCharacter(c)) {
        segmentLength++;
      } else {
        return false;
      }
    }
    return segment == expectedSegments - 1
        && (segmentLength > 0 || mayBeEmpty(segment, expectedSegments));
  }

  private static boolean mayBeEmpty(int segment, int expectedSegments) {
    return expectedSegments == JWE_SEGMENTS && segment == JWE_ENCRYPTED_KEY_SEGMENT;
  }

  private static boolean isBase64UrlCharacter(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
        || c == '-' || c == '_';
  }
}
