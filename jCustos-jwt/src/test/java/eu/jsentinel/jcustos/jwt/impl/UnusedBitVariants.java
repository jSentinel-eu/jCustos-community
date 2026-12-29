package eu.jsentinel.jcustos.jwt.impl;

/*-
 * #%L
 * jCustos JWT — standardized JWT validation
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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import com.nimbusds.jose.util.Base64URL;

import java.util.ArrayList;
import java.util.List;

/**
 * RF02 test helper: the other spellings of one segment of a compact JOSE value that a lenient
 * base64url decoder (Nimbus) maps to the same bytes — the original with the unused low-order bits
 * of the segment's last character set (RFC 4648 §3.5). Four unused bits for a segment of length
 * 2 modulo 4 (15 variants), two for 3 modulo 4 (3 variants), none for 0 modulo 4.
 */
final class UnusedBitVariants {

  private static final String ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  private UnusedBitVariants() {
  }

  /**
   * The variants of segment {@code segmentIndex} of {@code compact}; each is asserted to decode,
   * leniently, to the bytes of the original segment, so every variant is the same token.
   */
  static List<String> of(String compact, int segmentIndex) {
    String[] parts = compact.split("\\.", -1);
    String segment = parts[segmentIndex];
    int mask = switch (segment.length() % 4) {
      case 2 -> 0x0F;
      case 3 -> 0x03;
      default -> 0;
    };
    int last = ALPHABET.indexOf(segment.charAt(segment.length() - 1));
    byte[] original = new Base64URL(segment).decode();
    List<String> variants = new ArrayList<>();
    for (int bits = 1; bits <= mask; bits++) {
      String spelling = segment.substring(0, segment.length() - 1) + ALPHABET.charAt((last & ~mask) | bits);
      assertNotEquals(segment, spelling);
      assertArrayEquals(original, new Base64URL(spelling).decode(), "same bytes for " + spelling);
      parts[segmentIndex] = spelling;
      variants.add(String.join(".", parts));
    }
    return variants;
  }
}
