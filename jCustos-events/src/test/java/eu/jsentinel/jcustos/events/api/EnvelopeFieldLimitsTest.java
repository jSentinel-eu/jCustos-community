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

import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB54: the helpers that bound an untrusted value before it enters an event
 * and that keep an over-long value out of a log line. Plain functions over
 * real strings and the real SHA-256 — no mocks.
 */
public class EnvelopeFieldLimitsTest {

  private static final int LIMIT = EnvelopeFieldLimits.DEFAULT_MAX_FIELD_LENGTH;
  /** U+FDFA: one character that NFKC expands to eighteen. */
  private static final String EXPANDING = "ﷺ";

  @Test
  @DisplayName("SB54: a value within the bound is returned unchanged")
  void valueWithinBoundIsUnchanged() {
    String exact = "a".repeat(LIMIT);
    assertSame(exact, EnvelopeFieldLimits.boundOrHash(exact));
    assertEquals("alice", EnvelopeFieldLimits.boundOrHash("alice", 80));
  }

  @Test
  @DisplayName("SB54: an over-long value becomes the prefixed SHA-256 of its UTF-8 bytes")
  void overlongValueIsHashed() throws Exception {
    String overlong = "b".repeat(LIMIT + 1);
    String bounded = EnvelopeFieldLimits.boundOrHash(overlong);

    String expected = EnvelopeFieldLimits.OVERLONG_VALUE_PREFIX + HexFormat.of().formatHex(
        MessageDigest.getInstance("SHA-256").digest(overlong.getBytes(StandardCharsets.UTF_8)));
    assertEquals(expected, bounded);
    assertEquals(EnvelopeFieldLimits.OVERLONG_VALUE_LENGTH, bounded.length());
    assertEquals(SubjectKeyCanonicalizer.OVERLONG_KEY_PREFIX,
        EnvelopeFieldLimits.OVERLONG_VALUE_PREFIX, "one prefix for both hashed forms");
    assertEquals(bounded, EnvelopeFieldLimits.boundOrHash(overlong), "deterministic");
    assertEquals(bounded, EnvelopeFieldLimits.boundOrHash(bounded), "a fixed point");
    assertNotEquals(bounded, EnvelopeFieldLimits.boundOrHash("c".repeat(LIMIT + 1)));
  }

  @Test
  @DisplayName("SB54: canonicalising does not bound a name - NFKC expands, boundOrHash bounds")
  void canonicalisingThenBoundingFitsTheBound() {
    String typed = EXPANDING.repeat(LIMIT);
    // an application's own canonicaliser without a bound of its own
    SubjectKeyCanonicalizer nfkcOnly = raw -> Normalizer.normalize(raw, Normalizer.Form.NFKC);
    String canonical = nfkcOnly.canonicalize(typed);

    assertEquals(LIMIT * 18, canonical.length(), "NFKC grows the name eighteenfold");
    assertFalse(EnvelopeFieldLimits.fits(canonical, LIMIT));
    String bounded = EnvelopeFieldLimits.boundOrHash(canonical);
    assertTrue(EnvelopeFieldLimits.fits(bounded, LIMIT));
    assertEquals(bounded,
        EnvelopeFieldLimits.boundOrHash(SubjectKeyCanonicalizer.defaults().canonicalize(bounded)),
        "the bounded key survives another canonicalisation and bounding unchanged");
    // SB06: defaults() bounds its own result with the same digest construction
    assertEquals(bounded, SubjectKeyCanonicalizer.defaults().canonicalize(typed),
        "defaults() hashes the normalised form exactly as boundOrHash does");
  }

  @Test
  @DisplayName("SB54: a bound below 1, or too short for the hashed form of an over-long value, is refused")
  void boundTooSmall() {
    assertThrows(IllegalArgumentException.class, () -> EnvelopeFieldLimits.boundOrHash("x", 0));
    assertThrows(IllegalArgumentException.class,
        () -> EnvelopeFieldLimits.boundOrHash("x".repeat(80), 79));
    assertEquals("x".repeat(79), EnvelopeFieldLimits.boundOrHash("x".repeat(79), 79),
        "a value that fits is fine even under a small bound");
    assertEquals(80, EnvelopeFieldLimits.boundOrHash("x".repeat(81), 80).length());
  }

  @Test
  @DisplayName("SB54: loggable scrubs a value within the bound and logs only the length of a longer one")
  void loggableForm() {
    assertEquals("a?b", EnvelopeFieldLimits.loggable("a\nb"));
    String secret = "s".repeat(LIMIT + 1);
    String logged = EnvelopeFieldLimits.loggable(secret);
    assertEquals("[over-long value, " + (LIMIT + 1) + " characters]", logged);
    assertFalse(logged.contains(secret));
    assertEquals("[over-long value, 11 characters]",
        EnvelopeFieldLimits.loggable("x".repeat(11), 10));
    assertEquals("null", EnvelopeFieldLimits.loggable(null));
  }
}
