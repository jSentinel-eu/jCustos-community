package eu.jsentinel.jcustos.events.api;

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

import eu.jsentinel.jcustos.audit.LogFieldScrubber;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * The one home of the length bound for the textual fields of a signed
 * envelope (SB54, CWE-1284).
 *
 * <p>The {@link eu.jsentinel.jcustos.events.wire.EnvelopeWireCodec} refuses
 * every textual envelope field longer than its bound — on decode since
 * 00.84.00 (JS-SEC-104), on encode as well since 00.84.30. The
 * {@link eu.jsentinel.jcustos.events.bus.PublishPipeline} checks the same
 * bound <em>before</em> it reserves a sequence, so it never numbers and signs
 * an envelope that a consumer with the same bound cannot decode: such an
 * envelope would be a hole in the producer's sequence, and a strict consumer
 * rejects everything behind a hole.
 *
 * <p>Lengths are counted in UTF-16 code units ({@link String#length()}), the
 * unit both sides use. Producer and consumers must agree on the bound: an
 * installation whose identifiers are legitimately longer raises it on the
 * pipeline and on every codec alike.
 *
 * <p>A value taken from untrusted input — above all a subject name that was
 * typed in — is passed through {@link #boundOrHash(String, int)} before it
 * enters an event: a value within the bound stays as it is, a longer one is
 * replaced by a fixed-length SHA-256 key, so the event is still published
 * instead of being rejected.
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class EnvelopeFieldLimits {

  /**
   * Default upper bound, in UTF-16 code units, for every textual envelope
   * field. Identifiers are UUIDs, short names or timestamps; a subject taken
   * from untrusted input should be bounded or hashed before it enters an
   * event (see the package documentation).
   */
  public static final int DEFAULT_MAX_FIELD_LENGTH = 256;

  /**
   * Prefix of the key {@link #boundOrHash(String, int)} returns for a value
   * over the bound: the prefix followed by the lower-case hexadecimal SHA-256
   * of the value's UTF-8 bytes. It is the prefix
   * {@link SubjectKeyCanonicalizer#defaults()} uses for a name too long to
   * normalise, so a key produced by either is left unchanged by the other.
   */
  public static final String OVERLONG_VALUE_PREFIX = SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX;

  /**
   * Length, in UTF-16 code units, of the key {@link #boundOrHash(String, int)}
   * returns for a value over the bound: {@value}, the prefix plus 64
   * hexadecimal digits. A bound below this cannot hold the hashed form.
   */
  public static final int OVERLONG_VALUE_LENGTH = 80;

  private EnvelopeFieldLimits() {
  }

  /**
   * {@link #boundOrHash(String, int)} with {@link #DEFAULT_MAX_FIELD_LENGTH}.
   *
   * @param value the value to bound; never {@code null}
   * @return {@code value} if it fits the default bound, otherwise its
   *     fixed-length hashed form
   */
  public static String boundOrHash(String value) {
    return boundOrHash(value, DEFAULT_MAX_FIELD_LENGTH);
  }

  /**
   * Returns a form of {@code value} that fits {@code maxLength}: the value
   * itself if it fits, otherwise {@link #OVERLONG_VALUE_PREFIX} followed by
   * the SHA-256 of its UTF-8 bytes ({@value #OVERLONG_VALUE_LENGTH} code
   * units). The hashed form is the same for the same value and different for
   * different values, so a consumer can still count and correlate the
   * events of one over-long name, and it is a fixed point of this method.
   *
   * <p>Apply it <em>after</em> any normalisation, never before: Unicode NFKC
   * can expand one character to eighteen (U+FDFA), so a name of 256 code
   * units can come out more than four thousand code units long. Since
   * 00.84.30 {@link SubjectKeyCanonicalizer#defaults()} bounds its result at
   * {@link SubjectKeyCanonicalizer#MAX_KEY_LENGTH} (SB06); a canonicaliser of
   * an application's own, or a pipeline with a shorter bound, still needs this
   * step. Only the final string that goes into the event is guaranteed to
   * fit:
   *
   * <pre>{@code
   * String key = SubjectKeyCanonicalizer.defaults().canonicalize(typedName);
   * SubjectId subject = SubjectId.of(EnvelopeFieldLimits.boundOrHash(key));
   * }</pre>
   *
   * @param value     the value to bound; never {@code null}
   * @param maxLength the bound, in UTF-16 code units — the one the publish
   *     pipeline is configured with
   * @return {@code value} if it fits, otherwise its fixed-length hashed form
   * @throws IllegalArgumentException if {@code maxLength} is less than 1, or
   *     if {@code value} does not fit and {@code maxLength} is shorter than
   *     {@link #OVERLONG_VALUE_LENGTH}
   * @since 00.84.30
   */
  public static String boundOrHash(String value, int maxLength) {
    requireValidBound(maxLength);
    if (fits(value, maxLength)) {
      return value;
    }
    if (maxLength < OVERLONG_VALUE_LENGTH) {
      throw new IllegalArgumentException("a bound of " + maxLength
          + " cannot hold the hashed form of an over-long value ("
          + OVERLONG_VALUE_LENGTH + " characters)");
    }
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(value.getBytes(StandardCharsets.UTF_8));
      return OVERLONG_VALUE_PREFIX + HexFormat.of().formatHex(digest);
    } catch (NoSuchAlgorithmException missing) {
      // every Java platform must provide SHA-256
      throw new IllegalStateException("SHA-256 is not available", missing);
    }
  }

  /**
   * {@link #loggable(String, int)} with {@link #DEFAULT_MAX_FIELD_LENGTH}.
   *
   * @param value a field value that may be over-long
   * @return a log-safe form of {@code value}
   */
  public static String loggable(String value) {
    return loggable(value, DEFAULT_MAX_FIELD_LENGTH);
  }

  /**
   * A log-safe form of an envelope field value: the value, scrubbed of line
   * breaks and control characters ({@link LogFieldScrubber#scrub(String)}),
   * if it fits {@code maxLength}; otherwise only its length. An envelope that
   * a codec refuses may carry its over-long field in exactly the identifier a
   * log line would name, and thousands of characters of caller input do not
   * belong in a log.
   *
   * @param value     a field value that may be over-long; {@code null} is
   *     logged as {@code "null"}
   * @param maxLength the bound, in UTF-16 code units
   * @return the scrubbed value, or {@code "[over-long value, n characters]"}
   * @since 00.84.30
   */
  public static String loggable(String value, int maxLength) {
    if (value == null) {
      return "null";
    }
    return fits(value, maxLength)
        ? LogFieldScrubber.scrub(value)
        : "[over-long value, " + value.length() + " characters]";
  }

  /**
   * @param value     the field value
   * @param maxLength the bound, in UTF-16 code units
   * @return {@code true} if {@code value} is at most {@code maxLength} UTF-16
   *     code units long
   */
  public static boolean fits(String value, int maxLength) {
    return value.length() <= maxLength;
  }

  /**
   * @param maxLength the bound to check
   * @return {@code maxLength}
   * @throws IllegalArgumentException if {@code maxLength} is less than 1
   */
  public static int requireValidBound(int maxLength) {
    if (maxLength < 1) {
      throw new IllegalArgumentException("maxFieldLength must be >= 1, was " + maxLength);
    }
    return maxLength;
  }
}
