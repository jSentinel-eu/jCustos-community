/*-
 * #%L
 * Security Credentials — HIBP (HaveIBeenPwned) Opt-In
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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
package eu.jsentinel.jcustos.credential.compromised.hibp;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Builds a synthetic padded range response like the HaveIBeenPwned API sends with
 * {@code Add-Padding: true}: hundreds of {@code SUFFIX:0} padding entries, optionally with
 * extra lines. The padding suffixes are derived deterministically and never collide with the
 * suffix of a real candidate in the tests.
 */
final class PaddedRange {

  /** Padding entries in a default body - a real padded response has at least about 800. */
  static final int PADDING_ENTRIES = 900;

  private PaddedRange() {
  }

  /** A padded body of {@link #PADDING_ENTRIES} entries, {@code \r\n} line endings. */
  static String body(String... extraLines) {
    return body(PADDING_ENTRIES, "\r\n", extraLines);
  }

  /**
   * @param padding    number of padding entries with a count of 0
   * @param lineEnd    {@code "\r\n"} or {@code "\n"}
   * @param extraLines lines placed in the middle of the padding, as given
   */
  static String body(int padding, String lineEnd, String... extraLines) {
    StringBuilder body = new StringBuilder(padding * 40);
    int middle = padding / 2;
    for (int i = 0; i < padding; i++) {
      if (i == middle) {
        for (String extra : extraLines) {
          body.append(extra).append(lineEnd);
        }
      }
      body.append(paddingSuffix(i)).append(":0").append(lineEnd);
    }
    if (padding == 0) {
      for (String extra : extraLines) {
        body.append(extra).append(lineEnd);
      }
    }
    return body.toString();
  }

  /** The 35-char suffix of padding entry {@code i}: starts with {@code F0} plus a counter. */
  static String paddingSuffix(int i) {
    return String.format(Locale.ROOT, "F0%033X", i);
  }

  /** The upper-case 35-char SHA-1 suffix of {@code candidate}. */
  static String suffixOf(String candidate) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-1")
          .digest(candidate.getBytes(java.nio.charset.StandardCharsets.UTF_8));
      return HexFormat.of().withUpperCase().formatHex(digest).substring(5);
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException(impossible);
    }
  }
}
