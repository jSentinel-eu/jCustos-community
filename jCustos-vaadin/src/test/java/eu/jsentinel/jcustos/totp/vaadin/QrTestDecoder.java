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

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A QR code reader of the tests, written independently of {@link QrCode} from ISO/IEC 18004: it
 * builds the reference matrix of the function patterns (finder, separator, timing, alignment
 * from the table of Annex E, dark module), compares every fixed module, checks both copies of the
 * format and version information against their BCH codes, removes the mask with its own mask
 * formulas, reads the codewords in the zigzag order, checks the number of remainder bits,
 * de-interleaves the blocks, verifies every block with Reed-Solomon syndromes over its own
 * GF(256) tables, and parses the byte-mode segment, its terminator and the pad codewords. Any
 * deviation throws {@link IllegalStateException}. No third-party library.
 *
 * <p>Only the number of blocks and error correction codewords per block is taken from
 * {@link QrCode}; {@code QrCodeTest} pins those against the published capacity table.</p>
 */
final class QrTestDecoder {

  /** What the symbol says. */
  record Decoded(String text, int version, int levelBits, int mask) {
  }

  /** Annex E: centre coordinates of the alignment patterns, versions 1 to 40. */
  static final int[][] ALIGNMENT = {
      {}, {}, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42},
      {6, 26, 46}, {6, 28, 50}, {6, 30, 54}, {6, 32, 58}, {6, 34, 62}, {6, 26, 46, 66},
      {6, 26, 48, 70}, {6, 26, 50, 74}, {6, 30, 54, 78}, {6, 30, 56, 82}, {6, 30, 58, 86},
      {6, 34, 62, 90}, {6, 28, 50, 72, 94}, {6, 26, 50, 74, 98}, {6, 30, 54, 78, 102},
      {6, 28, 54, 80, 106}, {6, 32, 58, 84, 110}, {6, 30, 58, 86, 114}, {6, 34, 62, 90, 118},
      {6, 26, 50, 74, 98, 122}, {6, 30, 54, 78, 102, 126}, {6, 26, 52, 78, 104, 130},
      {6, 30, 56, 82, 108, 134}, {6, 34, 60, 86, 112, 138}, {6, 30, 58, 86, 114, 142},
      {6, 34, 62, 90, 118, 146}, {6, 30, 54, 78, 102, 126, 150}, {6, 24, 50, 76, 102, 128, 154},
      {6, 28, 54, 80, 106, 132, 158}, {6, 32, 58, 84, 110, 136, 162},
      {6, 26, 54, 82, 110, 138, 166}, {6, 30, 58, 86, 114, 142, 170}};

  private static final Pattern VIEW_BOX = Pattern.compile("viewBox=\"0 0 (\\d+) (\\d+)\"");
  private static final Pattern RUN = Pattern.compile("M(\\d+),(\\d+)h(\\d+)v1h-(\\d+)z");

  private static final int[] EXP = new int[512];
  private static final int[] LOG = new int[256];

  static {
    int value = 1;
    for (int i = 0; i < 255; i++) {
      EXP[i] = value;
      LOG[value] = i;
      value <<= 1;
      if (value > 0xFF) {
        value ^= 0x11D;
      }
    }
    for (int i = 255; i < EXP.length; i++) {
      EXP[i] = EXP[i - 255];
    }
  }

  private QrTestDecoder() {
  }

  /** The module matrix of a symbol, {@code [row][column]}. */
  static boolean[][] matrixOf(QrCode code) {
    boolean[][] matrix = new boolean[code.size()][code.size()];
    for (int row = 0; row < code.size(); row++) {
      for (int column = 0; column < code.size(); column++) {
        matrix[row][column] = code.isDark(column, row);
      }
    }
    return matrix;
  }

  /** Reads the module matrix back from the SVG of {@link QrCode#toSvg(int)}. */
  static boolean[][] matrixOfSvg(String svg, int border) {
    Matcher box = VIEW_BOX.matcher(svg);
    if (!box.find() || !box.group(1).equals(box.group(2))) {
      throw new IllegalStateException("no square viewBox");
    }
    int size = Integer.parseInt(box.group(1)) - 2 * border;
    boolean[][] matrix = new boolean[size][size];
    Matcher run = RUN.matcher(svg);
    while (run.find()) {
      int x = Integer.parseInt(run.group(1)) - border;
      int y = Integer.parseInt(run.group(2)) - border;
      int length = Integer.parseInt(run.group(3));
      if (length != Integer.parseInt(run.group(4))) {
        throw new IllegalStateException("a run that does not close");
      }
      for (int i = 0; i < length; i++) {
        matrix[y][x + i] = true;
      }
    }
    return matrix;
  }

  static Decoded decode(boolean[][] matrix) {
    int size = matrix.length;
    for (boolean[] row : matrix) {
      if (row.length != size) {
        throw new IllegalStateException("not square");
      }
    }
    if ((size - 17) % 4 != 0 || size < 21 || size > 177) {
      throw new IllegalStateException("no QR size: " + size);
    }
    int version = (size - 17) / 4;
    Boolean[][] reference = new Boolean[size][size];
    boolean[][] reserved = new boolean[size][size];
    referencePatterns(version, size, reference, reserved);
    for (int row = 0; row < size; row++) {
      for (int column = 0; column < size; column++) {
        if (reference[row][column] != null && reference[row][column] != matrix[row][column]) {
          throw new IllegalStateException("function module (" + column + "," + row
              + ") differs from the reference");
        }
      }
    }
    int format = readFormat(matrix, size);
    int levelBits = format >>> 13;
    int mask = (format >>> 10) & 7;
    if (version >= 7) {
      checkVersionInformation(matrix, size, version);
    }

    List<Integer> bits = new ArrayList<>();
    boolean upward = true;
    for (int column = size - 1; column > 0; column -= 2) {
      if (column == 6) {
        column--;
      }
      for (int step = 0; step < size; step++) {
        int row = upward ? size - 1 - step : step;
        for (int offset = 0; offset < 2; offset++) {
          int c = column - offset;
          if (!reserved[row][c]) {
            boolean dark = matrix[row][c] ^ maskBit(mask, row, c);
            bits.add(dark ? 1 : 0);
          }
        }
      }
      upward = !upward;
    }
    int remainder = bits.size() % 8;
    if (remainder != remainderBits(version)) {
      throw new IllegalStateException("version " + version + " has " + remainderBits(version)
          + " remainder bits, found " + remainder);
    }
    int[] codewords = new int[bits.size() / 8];
    for (int i = 0; i < codewords.length; i++) {
      int value = 0;
      for (int b = 0; b < 8; b++) {
        value = value << 1 | bits.get(i * 8 + b);
      }
      codewords[i] = value;
    }

    QrCode.Ecc ecc = levelOf(levelBits);
    int blockCount = QrCode.blocks(version, ecc);
    int eccLength = QrCode.eccCodewordsPerBlock(version, ecc);
    int shortLength = codewords.length / blockCount;
    int shortBlocks = blockCount - codewords.length % blockCount;
    int[][] data = new int[blockCount][];
    int[][] check = new int[blockCount][eccLength];
    for (int j = 0; j < blockCount; j++) {
      data[j] = new int[shortLength - eccLength + (j < shortBlocks ? 0 : 1)];
    }
    int next = 0;
    for (int i = 0; i <= shortLength - eccLength; i++) {
      for (int j = 0; j < blockCount; j++) {
        if (i < data[j].length) {
          data[j][i] = codewords[next++];
        }
      }
    }
    for (int i = 0; i < eccLength; i++) {
      for (int j = 0; j < blockCount; j++) {
        check[j][i] = codewords[next++];
      }
    }
    if (next != codewords.length) {
      throw new IllegalStateException("codewords left over");
    }
    ByteArrayOutputStream stream = new ByteArrayOutputStream();
    for (int j = 0; j < blockCount; j++) {
      checkSyndromes(data[j], check[j]);
      for (int value : data[j]) {
        stream.write(value);
      }
    }
    String text = parse(stream.toByteArray(), version);
    return new Decoded(text, version, levelBits, mask);
  }

  private static QrCode.Ecc levelOf(int bits) {
    return switch (bits) {
      case 1 -> QrCode.Ecc.LOW;
      case 0 -> QrCode.Ecc.MEDIUM;
      case 3 -> QrCode.Ecc.QUARTILE;
      default -> QrCode.Ecc.HIGH;
    };
  }

  /** ISO/IEC 18004, table 1: remainder bits per version. */
  static int remainderBits(int version) {
    if (version == 1 || (version >= 7 && version <= 13) || version >= 35) {
      return 0;
    }
    if (version <= 6) {
      return 7;
    }
    if (version <= 20 || version >= 28) {
      return 3;
    }
    return 4;
  }

  /** The masks of table 10, {@code i} the row and {@code j} the column. */
  private static boolean maskBit(int mask, int i, int j) {
    return switch (mask) {
      case 0 -> (i + j) % 2 == 0;
      case 1 -> i % 2 == 0;
      case 2 -> j % 3 == 0;
      case 3 -> (i + j) % 3 == 0;
      case 4 -> ((i / 2) + (j / 3)) % 2 == 0;
      case 5 -> (i * j) % 2 + (i * j) % 3 == 0;
      case 6 -> ((i * j) % 2 + (i * j) % 3) % 2 == 0;
      default -> ((i + j) % 2 + (i * j) % 3) % 2 == 0;
    };
  }

  private static void referencePatterns(int version, int size, Boolean[][] reference,
                                        boolean[][] reserved) {
    // finder patterns with separators: 8 x 8 in three corners
    int[][] corners = {{0, 0}, {size - 7, 0}, {0, size - 7}};
    for (int[] corner : corners) {
      for (int dr = -1; dr <= 7; dr++) {
        for (int dc = -1; dc <= 7; dc++) {
          int row = corner[1] + dr;
          int column = corner[0] + dc;
          if (row < 0 || row >= size || column < 0 || column >= size) {
            continue;
          }
          boolean inFinder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          boolean dark = inFinder && (dr == 0 || dr == 6 || dc == 0 || dc == 6
              || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
          reference[row][column] = dark;
          reserved[row][column] = true;
        }
      }
    }
    // timing patterns
    for (int i = 8; i < size - 8; i++) {
      reference[6][i] = i % 2 == 0;
      reference[i][6] = i % 2 == 0;
      reserved[6][i] = true;
      reserved[i][6] = true;
    }
    // alignment patterns, except where they would overlap a finder
    int[] centers = ALIGNMENT[version];
    for (int row : centers) {
      for (int column : centers) {
        boolean overlapsFinder = (row < 9 && column < 9) || (row < 9 && column > size - 10)
            || (row > size - 10 && column < 9);
        if (overlapsFinder) {
          continue;
        }
        for (int dr = -2; dr <= 2; dr++) {
          for (int dc = -2; dc <= 2; dc++) {
            boolean dark = Math.abs(dr) == 2 || Math.abs(dc) == 2 || (dr == 0 && dc == 0);
            reference[row + dr][column + dc] = dark;
            reserved[row + dr][column + dc] = true;
          }
        }
      }
    }
    // format areas (read separately) and the dark module
    for (int i = 0; i <= 8; i++) {
      reserved[8][i] = true;
      reserved[i][8] = true;
    }
    for (int i = 0; i < 8; i++) {
      reserved[8][size - 1 - i] = true;
      reserved[size - 1 - i][8] = true;
    }
    reference[size - 8][8] = true;
    // version areas (read separately)
    if (version >= 7) {
      for (int a = 0; a < 6; a++) {
        for (int b = size - 11; b < size - 8; b++) {
          reserved[a][b] = true;
          reserved[b][a] = true;
        }
      }
    }
  }

  private static int readFormat(boolean[][] m, int size) {
    // first copy: bit 14 at row 8 column 0 ... (most significant first)
    int[][] first = {{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8}, {7, 8},
        {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8}};
    int copyOne = 0;
    for (int[] position : first) {
      copyOne = copyOne << 1 | (m[position[0]][position[1]] ? 1 : 0);
    }
    int copyTwo = 0;
    for (int i = 0; i < 7; i++) {
      copyTwo = copyTwo << 1 | (m[size - 1 - i][8] ? 1 : 0);
    }
    for (int i = 0; i < 8; i++) {
      copyTwo = copyTwo << 1 | (m[8][size - 8 + i] ? 1 : 0);
    }
    if (copyOne != copyTwo) {
      throw new IllegalStateException("the two format copies differ");
    }
    int format = copyOne ^ 0x5412;
    if (polynomialRemainder(format, 15, 0x537, 11) != 0) {
      throw new IllegalStateException("format information fails its BCH check");
    }
    return format;
  }

  private static void checkVersionInformation(boolean[][] m, int size, int version) {
    int topRight = 0;
    int bottomLeft = 0;
    for (int i = 17; i >= 0; i--) {
      int a = size - 11 + i % 3;
      int b = i / 3;
      topRight = topRight << 1 | (m[b][a] ? 1 : 0);
      bottomLeft = bottomLeft << 1 | (m[a][b] ? 1 : 0);
    }
    if (topRight != bottomLeft) {
      throw new IllegalStateException("the two version copies differ");
    }
    if (polynomialRemainder(topRight, 18, 0x1F25, 13) != 0 || topRight >>> 12 != version) {
      throw new IllegalStateException("version information is not version " + version);
    }
  }

  /** Remainder of a {@code length}-bit word divided by a generator of {@code generatorBits}. */
  private static int polynomialRemainder(int word, int length, int generator, int generatorBits) {
    int value = word;
    for (int bit = length - 1; bit >= generatorBits - 1; bit--) {
      if (((value >>> bit) & 1) != 0) {
        value ^= generator << (bit - generatorBits + 1);
      }
    }
    return value;
  }

  /** All syndromes S_0 ... S_(n-1) of data plus error correction must vanish. */
  private static void checkSyndromes(int[] data, int[] check) {
    int[] word = new int[data.length + check.length];
    System.arraycopy(data, 0, word, 0, data.length);
    System.arraycopy(check, 0, word, data.length, check.length);
    for (int r = 0; r < check.length; r++) {
      int syndrome = 0;
      for (int value : word) {
        // Horner: syndrome * alpha^r + value
        syndrome = (syndrome == 0 ? 0 : EXP[LOG[syndrome] + r]) ^ value;
      }
      if (syndrome != 0) {
        throw new IllegalStateException("Reed-Solomon syndrome " + r + " is not zero");
      }
    }
  }

  private static String parse(byte[] data, int version) {
    BitReader reader = new BitReader(data);
    if (reader.read(4) != 0b0100) {
      throw new IllegalStateException("not byte mode");
    }
    int count = reader.read(version <= 9 ? 8 : 16);
    byte[] text = new byte[count];
    for (int i = 0; i < count; i++) {
      text[i] = (byte) reader.read(8);
    }
    int terminator = Math.min(4, reader.remaining());
    if (reader.read(terminator) != 0) {
      throw new IllegalStateException("no terminator");
    }
    int padding = reader.position % 8 == 0 ? 0 : 8 - reader.position % 8;
    if (reader.read(padding) != 0) {
      throw new IllegalStateException("bit padding is not zero");
    }
    int expected = 0xEC;
    while (reader.remaining() >= 8) {
      if (reader.read(8) != expected) {
        throw new IllegalStateException("pad codewords do not alternate EC/11");
      }
      expected = expected == 0xEC ? 0x11 : 0xEC;
    }
    try {
      return StandardCharsets.UTF_8.newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(text)).toString();
    } catch (CharacterCodingException notUtf8) {
      throw new IllegalStateException("not UTF-8", notUtf8);
    }
  }

  private static final class BitReader {
    private final byte[] data;
    private int position;

    private BitReader(byte[] data) {
      this.data = data;
    }

    private int remaining() {
      return data.length * 8 - position;
    }

    private int read(int count) {
      if (count > remaining()) {
        throw new IllegalStateException("data ends early");
      }
      int value = 0;
      for (int i = 0; i < count; i++) {
        int bit = (data[position >>> 3] >>> (7 - (position & 7))) & 1;
        value = value << 1 | bit;
        position++;
      }
      return value;
    }
  }
}
