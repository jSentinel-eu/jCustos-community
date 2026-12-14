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

import com.svenruppert.functional.result.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TOTP-2 a (00.86.00): the own QR encoder. Every symbol is read back by {@link QrTestDecoder},
 * which compares it with a reference matrix of the function patterns computed in the test and
 * decodes format, version, mask, codewords, Reed-Solomon blocks and the byte segment
 * independently. The capacity, block, alignment and BCH values are pinned against the
 * published tables of ISO/IEC 18004. No third-party library.
 */
@DisplayName("TOTP-2 a - QR encoder")
class QrCodeTest {

  private static final String OTPAUTH = "otpauth://totp/jCustos%20Demo:alice?"
      + "secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=jCustos%20Demo&algorithm=SHA1&digits=6"
      + "&period=30";

  /** ISO/IEC 18004, table 7: byte-mode capacity [L, M, Q, H] of selected versions. */
  private static final Map<Integer, int[]> BYTE_CAPACITY = Map.ofEntries(
      Map.entry(1, new int[] {17, 14, 11, 7}),
      Map.entry(2, new int[] {32, 26, 20, 14}),
      Map.entry(3, new int[] {53, 42, 32, 24}),
      Map.entry(4, new int[] {78, 62, 46, 34}),
      Map.entry(5, new int[] {106, 84, 60, 44}),
      Map.entry(6, new int[] {134, 106, 74, 58}),
      Map.entry(7, new int[] {154, 122, 86, 64}),
      Map.entry(8, new int[] {192, 152, 108, 84}),
      Map.entry(9, new int[] {230, 180, 130, 98}),
      Map.entry(10, new int[] {271, 213, 151, 119}),
      Map.entry(20, new int[] {858, 666, 482, 382}),
      Map.entry(40, new int[] {2953, 2331, 1663, 1273}));

  private static final QrCode.Ecc[] LEVELS = {QrCode.Ecc.LOW, QrCode.Ecc.MEDIUM,
      QrCode.Ecc.QUARTILE, QrCode.Ecc.HIGH};

  private static QrCode encode(String text, QrCode.Ecc ecc) {
    Result<QrCode, String> encoded = QrCode.encode(text, ecc);
    assertTrue(encoded.isSuccess(), () -> "not encoded: " + encoded);
    return encoded.getOrThrow();
  }

  /** The byte capacity a version offers, from the encoder's data codewords. */
  private static int byteCapacity(int version, QrCode.Ecc ecc) {
    return (QrCode.dataCodewords(version, ecc) * 8 - 4
        - QrCode.characterCountBits(version)) / 8;
  }

  private static String text(int length) {
    StringBuilder text = new StringBuilder(length);
    for (int i = 0; i < length; i++) {
      text.append((char) ('a' + (i * 7) % 26));
    }
    return text.toString();
  }

  @ParameterizedTest
  @EnumSource(QrCode.Ecc.class)
  @DisplayName("an otpauth URI decodes to itself at every level, in the smallest version")
  void otpauthRoundTrip(QrCode.Ecc ecc) {
    QrCode code = encode(OTPAUTH, ecc);

    QrTestDecoder.Decoded decoded = QrTestDecoder.decode(QrTestDecoder.matrixOf(code));

    assertEquals(OTPAUTH, decoded.text());
    assertEquals(code.version(), decoded.version());
    assertEquals(ecc.formatBits, decoded.levelBits());
    assertEquals(code.mask(), decoded.mask());
    int length = OTPAUTH.getBytes(StandardCharsets.US_ASCII).length;
    assertTrue(byteCapacity(code.version(), ecc) >= length);
    if (code.version() > 1) {
      assertTrue(byteCapacity(code.version() - 1, ecc) < length, "smallest version");
    }
    assertEquals(4 * code.version() + 17, code.size());
  }

  @Test
  @DisplayName("each of the eight masks is placed and removed correctly")
  void everyMask() {
    byte[] data = OTPAUTH.getBytes(StandardCharsets.UTF_8);
    for (int mask = 0; mask < 8; mask++) {
      QrCode code = QrCode.encode(data, QrCode.Ecc.MEDIUM, mask).getOrThrow();

      QrTestDecoder.Decoded decoded = QrTestDecoder.decode(QrTestDecoder.matrixOf(code));

      assertEquals(mask, decoded.mask());
      assertEquals(OTPAUTH, decoded.text(), "mask " + mask);
    }
  }

  @Test
  @DisplayName("all 40 versions at all four levels: a text of exactly the capacity fills its version and decodes")
  void everyVersionAndLevel() {
    for (QrCode.Ecc ecc : LEVELS) {
      for (int version = 1; version <= QrCode.MAX_VERSION; version++) {
        String text = text(byteCapacity(version, ecc));
        QrCode code = encode(text, ecc);

        assertEquals(version, code.version(), ecc + " capacity of version " + version);
        QrTestDecoder.Decoded decoded = QrTestDecoder.decode(QrTestDecoder.matrixOf(code));
        assertEquals(text, decoded.text(), ecc + " version " + version);
        if (version < QrCode.MAX_VERSION) {
          assertEquals(version + 1, encode(text + "x", ecc).version());
        }
      }
    }
  }

  @Test
  @DisplayName("the byte capacity matches the published table")
  void capacityTable() {
    BYTE_CAPACITY.forEach((version, capacities) -> {
      for (int level = 0; level < 4; level++) {
        assertEquals(capacities[level], byteCapacity(version, LEVELS[level]),
            "version " + version + " " + LEVELS[level]);
      }
    });
  }

  @Test
  @DisplayName("block structure of the standard: data codewords per block for selected symbols")
  void blockStructure() {
    // version, level, blocks, error correction codewords per block (ISO/IEC 18004, table 9)
    assertBlocks(1, QrCode.Ecc.MEDIUM, 1, 10);
    assertBlocks(5, QrCode.Ecc.QUARTILE, 4, 18);
    assertBlocks(5, QrCode.Ecc.HIGH, 4, 22);
    assertBlocks(7, QrCode.Ecc.MEDIUM, 4, 18);
    assertBlocks(10, QrCode.Ecc.LOW, 4, 18);
    assertBlocks(40, QrCode.Ecc.HIGH, 81, 30);
  }

  private static void assertBlocks(int version, QrCode.Ecc ecc, int blocks, int perBlock) {
    assertEquals(blocks, QrCode.blocks(version, ecc), "blocks of " + version + ecc);
    assertEquals(perBlock, QrCode.eccCodewordsPerBlock(version, ecc),
        "codewords per block of " + version + ecc);
  }

  @Test
  @DisplayName("the alignment positions follow Annex E for every version")
  void alignmentPositions() {
    for (int version = 1; version <= QrCode.MAX_VERSION; version++) {
      assertArrayEquals(QrTestDecoder.ALIGNMENT[version],
          QrCode.alignmentPatternPositions(version), "version " + version);
    }
  }

  @Test
  @DisplayName("the BCH codes of format and version information match the standard's examples")
  void bchCodes() {
    // ISO/IEC 18004, Annex C: level M, mask 101 -> 100000011001110
    assertEquals(0b100000011001110, QrCode.formatBits(QrCode.Ecc.MEDIUM, 5));
    assertEquals(0x5412, QrCode.formatBits(QrCode.Ecc.MEDIUM, 0));
    // Annex D: version 7 -> 000111110010010100
    assertEquals(0b000111110010010100, QrCode.versionBits(7));
  }

  @Test
  @DisplayName("UTF-8 text outside ASCII survives the round trip")
  void utf8() {
    String text = "otpauth://totp/B%C3%A4ckerei:j%C3%BCrgen?issuer=Bäckerei Müller ✓";

    QrCode code = encode(text, QrCode.Ecc.MEDIUM);

    assertEquals(text, QrTestDecoder.decode(QrTestDecoder.matrixOf(code)).text());
  }

  @Test
  @DisplayName("a char array encodes to the same symbol as the string and leaves the array as it was")
  void charArray() {
    String text = "otpauth://totp/B%C3%A4ckerei:j%C3%BCrgen?issuer=Bäckerei Müller ✓";
    char[] chars = text.toCharArray();

    QrCode fromChars = QrCode.encode(chars, QrCode.Ecc.MEDIUM).getOrThrow();
    QrCode fromString = encode(text, QrCode.Ecc.MEDIUM);

    assertEquals(fromString.version(), fromChars.version());
    assertEquals(fromString.mask(), fromChars.mask());
    assertArrayEquals(QrTestDecoder.matrixOf(fromString), QrTestDecoder.matrixOf(fromChars));
    assertEquals(text, QrTestDecoder.decode(QrTestDecoder.matrixOf(fromChars)).text());
    assertEquals(text, new String(chars), "the caller overwrites its array itself");
    assertEquals(QrCode.TOO_LONG,
        assertInstanceOf(Result.Failure.class, QrCode.encode(new char[3000], QrCode.Ecc.HIGH))
            .error());
  }

  @Test
  @DisplayName("an empty text is a valid version-1 symbol")
  void emptyText() {
    QrCode code = encode("", QrCode.Ecc.HIGH);

    assertEquals(1, code.version());
    assertEquals("", QrTestDecoder.decode(QrTestDecoder.matrixOf(code)).text());
  }

  @Test
  @DisplayName("text beyond version 40 is refused with qr/data-too-long")
  void tooLong() {
    assertEquals(40, encode(text(2953), QrCode.Ecc.LOW).version());

    Result<QrCode, String> refused = QrCode.encode(text(2954), QrCode.Ecc.LOW);

    assertTrue(refused.isFailure());
    assertEquals(QrCode.TOO_LONG, refused.fold(ignored -> "", failure -> failure));
    assertTrue(QrCode.encode(text(1664), QrCode.Ecc.QUARTILE).isFailure());
  }

  @Test
  @DisplayName("the SVG holds exactly the modules, with the quiet zone, and scales without a fixed size")
  void svg() {
    QrCode code = encode(OTPAUTH, QrCode.Ecc.MEDIUM);

    String svg = code.toSvg(QrCode.DEFAULT_BORDER);

    assertTrue(svg.startsWith("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    int extent = code.size() + 2 * QrCode.DEFAULT_BORDER;
    assertTrue(svg.contains("viewBox=\"0 0 " + extent + " " + extent + "\""));
    assertFalse(svg.contains("width=\"" + extent), "no fixed size");
    assertFalse(svg.contains("otpauth"), "the content appears only as modules");
    boolean[][] back = QrTestDecoder.matrixOfSvg(svg, QrCode.DEFAULT_BORDER);
    for (int row = 0; row < code.size(); row++) {
      for (int column = 0; column < code.size(); column++) {
        assertEquals(code.isDark(column, row), back[row][column]);
      }
    }
    assertEquals(OTPAUTH, QrTestDecoder.decode(back).text());
    assertEquals(OTPAUTH, QrTestDecoder.decode(QrTestDecoder.matrixOfSvg(code.toSvg(0), 0))
        .text());
    assertThrows(IllegalArgumentException.class, () -> code.toSvg(-1));
  }

  @Test
  @DisplayName("modules outside the symbol are light; toString shows no content")
  void outsideAndToString() {
    QrCode code = encode(OTPAUTH, QrCode.Ecc.MEDIUM);

    assertFalse(code.isDark(-1, 0));
    assertFalse(code.isDark(0, code.size()));
    assertTrue(code.isDark(0, 0), "corner of the finder pattern");
    assertEquals("QrCode[version=" + code.version() + ", ecc=MEDIUM, mask=" + code.mask() + "]",
        code.toString());
  }

  @Test
  @DisplayName("invalid arguments are refused")
  void arguments() {
    assertThrows(NullPointerException.class, () -> QrCode.encode((String) null, QrCode.Ecc.LOW));
    assertThrows(NullPointerException.class, () -> QrCode.encode("x", null));
    assertThrows(NullPointerException.class, () -> QrCode.encode((char[]) null, QrCode.Ecc.LOW));
    assertThrows(NullPointerException.class, () -> QrCode.encode(new char[0], null));
    assertThrows(IllegalArgumentException.class,
        () -> QrCode.encode(new byte[0], QrCode.Ecc.LOW, 8));
    assertThrows(IllegalArgumentException.class, () -> QrCode.rawDataModules(0));
    assertThrows(IllegalArgumentException.class, () -> QrCode.alignmentPatternPositions(41));
  }
}
