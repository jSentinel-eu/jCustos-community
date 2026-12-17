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
package eu.jsentinel.jcustos.totp.vaadin;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.SplittableRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TOTP-2 a (00.86.00): the automatic mask choice of the QR encoder. For each text the eight
 * symbols with a forced mask are scored by an independent implementation of the penalty rules
 * N1 to N4 of ISO/IEC 18004, section 7.8.3, kept in this test; the encoder must pick the mask
 * with the lowest score, the first one on a tie. A text that leads the encoder to another mask
 * shows a fault in its own scoring.
 */
@DisplayName("TOTP-2 a - QR mask selection")
class QrCodeMaskSelectionTest {

  private static final QrCode.Ecc[] LEVELS = QrCode.Ecc.values();

  @Test
  @DisplayName("the chosen mask has the lowest penalty of all eight, over a wide range of texts")
  void chosenMaskHasLowestPenalty() {
    List<byte[]> texts = texts();
    int distinctMasks = 0;
    boolean[] seen = new boolean[8];
    for (byte[] text : texts) {
      for (QrCode.Ecc ecc : LEVELS) {
        QrCode chosen = QrCode.encode(text, ecc, -1).getOrThrow();
        int[] scores = new int[8];
        int expected = 0;
        for (int mask = 0; mask < 8; mask++) {
          QrCode forced = QrCode.encode(text, ecc, mask).getOrThrow();
          assertEquals(chosen.version(), forced.version());
          scores[mask] = penalty(forced);
          if (scores[mask] < scores[expected]) {
            expected = mask;
          }
        }
        int mask = chosen.mask();
        assertEquals(expected, mask, () -> "text of " + text.length + " bytes at " + ecc
            + ", penalties " + java.util.Arrays.toString(scores));
        assertTrue(sameModules(chosen, QrCode.encode(text, ecc, mask).getOrThrow()),
            "the auto-masked symbol equals the forced one");
        if (!seen[mask]) {
          seen[mask] = true;
          distinctMasks++;
        }
      }
    }
    // the texts are varied enough that the choice is not a constant
    assertTrue(distinctMasks >= 4, "masks chosen: " + distinctMasks);
  }

  @Test
  @DisplayName("the reference penalty scores known patterns as the standard prescribes")
  void referencePenalty() {
    // N1: a run of 7 scores 3 + 2
    assertEquals(5, runs(new boolean[] {true, true, true, true, true, true, true, false}));
    assertEquals(0, runs(new boolean[] {true, true, true, true, false, false, false, false}));
    // N3: the finder-like pattern with four light modules before and after counts twice
    boolean[] finder = bits("000010111010000");
    assertEquals(80, finderLike(finder));
    assertEquals(40, finderLike(bits("00001011101")));
    assertEquals(40, finderLike(bits("10111010000")));
    assertEquals(0, finderLike(bits("0001011101")));
  }

  @Test
  @DisplayName("the version-dependent tables refuse versions outside 1 to 40")
  void tablesCheckTheVersion() {
    assertThrows(IllegalArgumentException.class, () -> QrCode.blocks(0, QrCode.Ecc.LOW));
    assertThrows(IllegalArgumentException.class, () -> QrCode.blocks(41, QrCode.Ecc.LOW));
    assertThrows(IllegalArgumentException.class,
        () -> QrCode.eccCodewordsPerBlock(0, QrCode.Ecc.HIGH));
    assertThrows(IllegalArgumentException.class,
        () -> QrCode.eccCodewordsPerBlock(41, QrCode.Ecc.HIGH));
    assertThrows(IllegalArgumentException.class, () -> QrCode.dataCodewords(41, QrCode.Ecc.LOW));
  }

  @Test
  @DisplayName("the symbol reports its level; the three finder corners are dark, their separators light")
  void levelAndCorners() {
    for (QrCode.Ecc ecc : LEVELS) {
      QrCode code = QrCode.encode("otpauth://totp/a?secret=JBSWY3DP", ecc).getOrThrow();
      assertEquals(ecc, code.ecc());
      int last = code.size() - 1;
      assertTrue(code.isDark(0, 0));
      assertTrue(code.isDark(last, 0));
      assertTrue(code.isDark(0, last));
      assertFalse(code.isDark(7, 0), "separator of the top-left finder");
      assertFalse(code.isDark(last - 7, 0), "separator of the top-right finder");
      assertFalse(code.isDark(0, last - 7), "separator of the bottom-left finder");
      assertFalse(code.isDark(code.size(), 0));
      assertFalse(code.isDark(0, -1));
    }
  }

  @Test
  @DisplayName("the SVG path separates its runs with exactly one space and starts with a move")
  void svgPathSeparators() {
    QrCode code = QrCode.encode("otpauth://totp/a?secret=JBSWY3DP", QrCode.Ecc.MEDIUM)
        .getOrThrow();
    String svg = code.toSvg(QrCode.DEFAULT_BORDER);
    int start = svg.indexOf("<path d=\"") + "<path d=\"".length();
    String path = svg.substring(start, svg.indexOf('"', start));
    assertTrue(path.startsWith("M4,4h7v1h-7z "), path.substring(0, 20));
    assertFalse(path.endsWith(" "));
    assertFalse(path.contains("zM"));
    assertEquals(path.split("M", -1).length - 2, path.split(" ", -1).length - 1,
        "one space between two runs");
  }

  // ---------------------------------------------------------------------------------------
  // texts

  private static List<byte[]> texts() {
    List<byte[]> texts = new ArrayList<>();
    SplittableRandom random = new SplittableRandom(0x5EED_86L);
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    for (int i = 0; i < 24; i++) {
      StringBuilder secret = new StringBuilder();
      for (int j = 0; j < 16 + i % 4 * 8; j++) {
        secret.append(alphabet.charAt(random.nextInt(alphabet.length())));
      }
      texts.add(("otpauth://totp/jCustos:user" + i + "?secret=" + secret + "&issuer=jCustos")
          .getBytes(StandardCharsets.UTF_8));
    }
    for (int length : new int[] {0, 1, 5, 13, 30, 61, 120, 180}) {
      byte[] bytes = new byte[length];
      random.nextBytes(bytes);
      texts.add(bytes);
    }
    // texts whose choice is decided by the dark-module balance (N4) alone or by its exact
    // steps (3 to 436), and texts with two masks of the same lowest penalty, where the first
    // one wins (16 to 130): found by a search over seeds, regenerated here from the seed
    for (int seed : new int[] {3, 10, 12, 22, 293, 400, 436, 16, 37, 97, 130}) {
      SplittableRandom fromSeed = new SplittableRandom(seed);
      byte[] bytes = new byte[1 + fromSeed.nextInt(40)];
      fromSeed.nextBytes(bytes);
      texts.add(bytes);
    }
    return texts;
  }

  // ---------------------------------------------------------------------------------------
  // reference penalty, written against the text of the standard

  private static int penalty(QrCode code) {
    int size = code.size();
    boolean[][] rows = new boolean[size][size];
    boolean[][] columns = new boolean[size][size];
    int dark = 0;
    for (int y = 0; y < size; y++) {
      for (int x = 0; x < size; x++) {
        boolean value = code.isDark(x, y);
        rows[y][x] = value;
        columns[x][y] = value;
        if (value) {
          dark++;
        }
      }
    }
    int score = 0;
    for (int i = 0; i < size; i++) {
      score += runs(rows[i]) + runs(columns[i]) + finderLike(rows[i]) + finderLike(columns[i]);
    }
    for (int y = 0; y + 1 < size; y++) {
      for (int x = 0; x + 1 < size; x++) {
        boolean value = rows[y][x];
        if (rows[y][x + 1] == value && rows[y + 1][x] == value && rows[y + 1][x + 1] == value) {
          score += 3;
        }
      }
    }
    // N4: 10 points for every full 5 per cent the dark share deviates from 50 per cent
    int total = size * size;
    int deviationSteps = 0;
    while (Math.abs(dark * 100.0 / total - 50.0) > 5.0 * (deviationSteps + 1)) {
      deviationSteps++;
    }
    return score + 10 * deviationSteps;
  }

  /** N1: each run of five or more equal modules scores 3 plus its length beyond five. */
  private static int runs(boolean[] line) {
    int score = 0;
    int start = 0;
    for (int i = 1; i <= line.length; i++) {
      if (i == line.length || line[i] != line[start]) {
        int length = i - start;
        if (length >= 5) {
          score += 3 + length - 5;
        }
        start = i;
      }
    }
    return score;
  }

  /** N3: 1:1:3:1:1 preceded or followed by four light modules inside the symbol, 40 each. */
  private static int finderLike(boolean[] line) {
    StringBuilder text = new StringBuilder(line.length);
    for (boolean module : line) {
      text.append(module ? '1' : '0');
    }
    return 40 * (occurrences(text, "00001011101") + occurrences(text, "10111010000"));
  }

  private static int occurrences(CharSequence text, String pattern) {
    int count = 0;
    for (int from = text.toString().indexOf(pattern); from >= 0;
        from = text.toString().indexOf(pattern, from + 1)) {
      count++;
    }
    return count;
  }

  private static boolean[] bits(String pattern) {
    boolean[] result = new boolean[pattern.length()];
    for (int i = 0; i < result.length; i++) {
      result[i] = pattern.charAt(i) == '1';
    }
    return result;
  }

  private static boolean sameModules(QrCode first, QrCode second) {
    for (int y = 0; y < first.size(); y++) {
      for (int x = 0; x < first.size(); x++) {
        if (first.isDark(x, y) != second.isDark(x, y)) {
          return false;
        }
      }
    }
    return true;
  }
}
