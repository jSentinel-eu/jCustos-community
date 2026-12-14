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
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * A small QR code encoder without a third-party library (decision TOTP-2, option a; TOTP concept
 * A.4 of 00.86.00). It encodes text in byte mode (UTF-8) as a Model 2 symbol of ISO/IEC 18004,
 * versions 1 to 40, with the error correction level of the caller's choice, and renders it as
 * SVG ({@link #toSvg(int)}). That is all an {@code otpauth} URI needs: its content is short and
 * its format fixed, so neither the numeric, alphanumeric and kanji modes nor structured append
 * or ECI are implemented.
 *
 * <p>The encoder picks the smallest version that holds the text, adds the Reed-Solomon
 * codewords, interleaves the blocks, places the function patterns and the data, and chooses the
 * mask with the lowest penalty score of the standard (rules N1 to N4). The result is immutable.
 * Scanning the symbol reveals the text: for an {@code otpauth} URI the symbol carries the TOTP
 * secret and must be shown only to its holder.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class QrCode {

  /** The smallest version. */
  public static final int MIN_VERSION = 1;
  /** The largest version. */
  public static final int MAX_VERSION = 40;
  /** The quiet zone the standard asks for around the symbol, in modules. */
  public static final int DEFAULT_BORDER = 4;
  /** Code of the refusal when the text does not fit into a version-40 symbol. */
  public static final String TOO_LONG = "qr/data-too-long";

  /** Error correction levels: roughly 7, 15, 25 and 30 per cent of the codewords restorable. */
  public enum Ecc {
    /** About 7 per cent. */
    LOW(1),
    /** About 15 per cent; the usual choice for an {@code otpauth} URI. */
    MEDIUM(0),
    /** About 25 per cent. */
    QUARTILE(3),
    /** About 30 per cent. */
    HIGH(2);

    /** The two bits of the level in the format information. */
    final int formatBits;

    Ecc(int formatBits) {
      this.formatBits = formatBits;
    }
  }

  // Error correction codewords per block and number of blocks, indexed [level][version]
  // (ISO/IEC 18004:2015, table 9). Index 0 of each row is unused.
  private static final int[][] ECC_CODEWORDS_PER_BLOCK = {
      // LOW
      {-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28,
          30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
      // MEDIUM
      {-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28,
          28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
      // QUARTILE
      {-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30,
          30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
      // HIGH
      {-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24,
          30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30}};

  private static final int[][] NUM_ERROR_CORRECTION_BLOCKS = {
      // LOW
      {-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12,
          13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
      // MEDIUM
      {-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21,
          23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
      // QUARTILE
      {-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27,
          29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
      // HIGH
      {-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32,
          35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81}};

  private static final int PENALTY_N1 = 3;
  private static final int PENALTY_N2 = 3;
  private static final int PENALTY_N3 = 40;
  private static final int PENALTY_N4 = 10;
  private static final int MODE_BYTE = 0x4;
  private static final int PAD_FIRST = 0xEC;
  private static final int PAD_SECOND = 0x11;
  private static final int FORMAT_GENERATOR = 0x537;
  private static final int FORMAT_XOR_MASK = 0x5412;
  private static final int VERSION_GENERATOR = 0x1F25;
  private static final int GF_MODULUS = 0x11D;

  private final int version;
  private final int size;
  private final Ecc ecc;
  private final int mask;
  private final boolean[][] modules;

  private QrCode(int version, Ecc ecc, int mask, boolean[][] modules) {
    this.version = version;
    this.size = modules.length;
    this.ecc = ecc;
    this.mask = mask;
    this.modules = modules;
  }

  /**
   * Encodes {@code text} as UTF-8 in byte mode, in the smallest version that holds it.
   *
   * @param text the text; non-null
   * @param ecc  the error correction level; non-null
   * @return the symbol, or the failure {@link #TOO_LONG} when even version 40 cannot hold it
   */
  public static Result<QrCode, String> encode(String text, Ecc ecc) {
    Objects.requireNonNull(text, "text must not be null");
    Objects.requireNonNull(ecc, "ecc must not be null");
    return encode(text.getBytes(StandardCharsets.UTF_8), ecc, -1);
  }

  /**
   * Encodes {@code text} as UTF-8 in byte mode, in the smallest version that holds it, without
   * turning it into a {@link String}: for a secret such as an {@code otpauth} URI, whose caller
   * overwrites the array afterwards. The UTF-8 bytes and the data codewords made from them are
   * overwritten before the method returns; the symbol itself necessarily carries the content.
   *
   * @param text the text; non-null, not retained
   * @param ecc  the error correction level; non-null
   * @return the symbol, or the failure {@link #TOO_LONG} when even version 40 cannot hold it
   */
  public static Result<QrCode, String> encode(char[] text, Ecc ecc) {
    Objects.requireNonNull(text, "text must not be null");
    Objects.requireNonNull(ecc, "ecc must not be null");
    // Charset.encode replaces malformed input as String.getBytes does; its buffer is on the heap
    ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(text));
    byte[] data = new byte[encoded.remaining()];
    encoded.get(data);
    try {
      return encode(data, ecc, -1);
    } finally {
      Arrays.fill(data, (byte) 0);
      if (encoded.hasArray()) {
        Arrays.fill(encoded.array(), (byte) 0);
      }
    }
  }

  /**
   * Encodes with a fixed mask (0 to 7), or with the mask of the lowest penalty for {@code -1}.
   * Package-private for the tests, which decode every mask.
   */
  static Result<QrCode, String> encode(byte[] data, Ecc ecc, int forcedMask) {
    Objects.requireNonNull(data, "data must not be null");
    Objects.requireNonNull(ecc, "ecc must not be null");
    if (forcedMask < -1 || forcedMask > 7) {
      throw new IllegalArgumentException("mask must be -1 or 0 to 7, was " + forcedMask);
    }
    int version = MIN_VERSION;
    while (version <= MAX_VERSION && bitsNeeded(data.length, version)
        > dataCodewords(version, ecc) * 8) {
      version++;
    }
    if (version > MAX_VERSION) {
      return Result.failure(TOO_LONG);
    }
    byte[] padded = dataWithPadding(data, version, ecc);
    byte[] codewords = interleave(padded, version, ecc);
    Builder builder = new Builder(version);
    builder.drawFunctionPatterns(ecc);
    builder.drawCodewords(codewords);
    // the codewords carry the content; once drawn they are no longer needed
    Arrays.fill(padded, (byte) 0);
    Arrays.fill(codewords, (byte) 0);
    int chosen = forcedMask;
    if (chosen == -1) {
      int lowest = Integer.MAX_VALUE;
      for (int candidate = 0; candidate < 8; candidate++) {
        builder.applyMask(candidate);
        builder.drawFormatBits(ecc, candidate);
        int penalty = builder.penalty();
        if (penalty < lowest) {
          lowest = penalty;
          chosen = candidate;
        }
        builder.applyMask(candidate);
      }
    }
    builder.applyMask(chosen);
    builder.drawFormatBits(ecc, chosen);
    return Result.success(new QrCode(version, ecc, chosen, builder.modules));
  }

  /** @return the version, 1 to 40 */
  public int version() {
    return version;
  }

  /** @return the number of modules per side: {@code 4 * version + 17} */
  public int size() {
    return size;
  }

  /** @return the error correction level */
  public Ecc ecc() {
    return ecc;
  }

  /** @return the mask pattern, 0 to 7 */
  public int mask() {
    return mask;
  }

  /**
   * Whether a module is dark. Coordinates outside the symbol are light, as the quiet zone is.
   *
   * @param x the column, 0 at the left
   * @param y the row, 0 at the top
   * @return {@code true} for a dark module
   */
  public boolean isDark(int x, int y) {
    return x >= 0 && x < size && y >= 0 && y < size && modules[y][x];
  }

  /**
   * The symbol as an SVG document: one square unit per module, a white background including the
   * quiet zone, the dark modules as one black path of horizontal runs. The image has a
   * {@code viewBox} and no fixed size, so it scales with its container; {@code crispEdges} keeps
   * the modules sharp.
   *
   * @param border the quiet zone in modules; 0 or more, {@link #DEFAULT_BORDER} by the standard
   * @return the SVG markup; it contains no text of the encoded content
   */
  public String toSvg(int border) {
    if (border < 0) {
      throw new IllegalArgumentException("border must not be negative, was " + border);
    }
    int extent = size + 2 * border;
    StringBuilder path = new StringBuilder();
    for (int y = 0; y < size; y++) {
      int x = 0;
      while (x < size) {
        if (!modules[y][x]) {
          x++;
          continue;
        }
        int start = x;
        while (x < size && modules[y][x]) {
          x++;
        }
        int run = x - start;
        if (!path.isEmpty()) {
          path.append(' ');
        }
        path.append('M').append(start + border).append(',').append(y + border)
            .append('h').append(run).append("v1h-").append(run).append('z');
      }
    }
    return "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" viewBox=\"0 0 " + extent
        + " " + extent + "\" stroke=\"none\" shape-rendering=\"crispEdges\">"
        + "<rect width=\"100%\" height=\"100%\" fill=\"#FFFFFF\"/>"
        + "<path d=\"" + path + "\" fill=\"#000000\"/></svg>";
  }

  @Override
  public String toString() {
    // never the modules: they carry the encoded content, an otpauth secret above all
    return "QrCode[version=" + version + ", ecc=" + ecc + ", mask=" + mask + "]";
  }

  // ---------------------------------------------------------------------------------------
  // capacity

  /** Bits of the byte-mode segment: mode indicator, character count and the data. */
  private static long bitsNeeded(int length, int version) {
    int countBits = characterCountBits(version);
    if (length >= (1 << countBits)) {
      return Long.MAX_VALUE;
    }
    return 4L + countBits + 8L * length;
  }

  /** Width of the character count indicator of the byte mode. */
  static int characterCountBits(int version) {
    return version <= 9 ? 8 : 16;
  }

  /** Modules available for data and error correction, remainder bits included. */
  static int rawDataModules(int version) {
    checkVersion(version);
    int result = (16 * version + 128) * version + 64;
    if (version >= 2) {
      int alignments = version / 7 + 2;
      result -= (25 * alignments - 10) * alignments - 55;
      if (version >= 7) {
        result -= 36;
      }
    }
    return result;
  }

  /** Data codewords of a version and level - total codewords less the error correction. */
  static int dataCodewords(int version, Ecc ecc) {
    checkVersion(version);
    return rawDataModules(version) / 8
        - ECC_CODEWORDS_PER_BLOCK[ecc.ordinal()][version]
        * NUM_ERROR_CORRECTION_BLOCKS[ecc.ordinal()][version];
  }

  /** Error correction codewords per block. */
  static int eccCodewordsPerBlock(int version, Ecc ecc) {
    checkVersion(version);
    return ECC_CODEWORDS_PER_BLOCK[ecc.ordinal()][version];
  }

  /** Number of blocks. */
  static int blocks(int version, Ecc ecc) {
    checkVersion(version);
    return NUM_ERROR_CORRECTION_BLOCKS[ecc.ordinal()][version];
  }

  /** Centre coordinates of the alignment patterns along one axis, ascending. */
  static int[] alignmentPatternPositions(int version) {
    checkVersion(version);
    if (version == 1) {
      return new int[0];
    }
    int count = version / 7 + 2;
    int step = version == 32 ? 26 : (version * 4 + count * 2 + 1) / (count * 2 - 2) * 2;
    int[] result = new int[count];
    result[0] = 6;
    for (int i = count - 1, position = version * 4 + 17 - 7; i >= 1; i--, position -= step) {
      result[i] = position;
    }
    return result;
  }

  private static void checkVersion(int version) {
    if (version < MIN_VERSION || version > MAX_VERSION) {
      throw new IllegalArgumentException("version must be 1 to 40, was " + version);
    }
  }

  // ---------------------------------------------------------------------------------------
  // data codewords and error correction

  /** Mode, count, data, terminator, bit padding and the alternating pad codewords. */
  private static byte[] dataWithPadding(byte[] data, int version, Ecc ecc) {
    int capacityBits = dataCodewords(version, ecc) * 8;
    BitBuffer bits = new BitBuffer(capacityBits);
    bits.append(MODE_BYTE, 4);
    bits.append(data.length, characterCountBits(version));
    for (byte value : data) {
      bits.append(value & 0xFF, 8);
    }
    bits.append(0, Math.min(4, capacityBits - bits.length));
    bits.append(0, (8 - bits.length % 8) % 8);
    for (int pad = PAD_FIRST; bits.length < capacityBits; pad ^= PAD_FIRST ^ PAD_SECOND) {
      bits.append(pad, 8);
    }
    return bits.toBytes();
  }

  /** Splits into blocks, appends each block's Reed-Solomon codewords and interleaves. */
  private static byte[] interleave(byte[] data, int version, Ecc ecc) {
    int blockCount = blocks(version, ecc);
    int eccLength = eccCodewordsPerBlock(version, ecc);
    int rawCodewords = rawDataModules(version) / 8;
    int shortBlocks = blockCount - rawCodewords % blockCount;
    int shortBlockLength = rawCodewords / blockCount;
    byte[] divisor = reedSolomonDivisor(eccLength);
    byte[][] blocks = new byte[blockCount][];
    for (int i = 0, offset = 0; i < blockCount; i++) {
      int dataLength = shortBlockLength - eccLength + (i < shortBlocks ? 0 : 1);
      byte[] slice = Arrays.copyOfRange(data, offset, offset + dataLength);
      offset += dataLength;
      byte[] remainder = reedSolomonRemainder(slice, divisor);
      // a short block gets a placeholder at the position of the long blocks' extra codeword
      byte[] block = new byte[shortBlockLength + 1];
      System.arraycopy(slice, 0, block, 0, dataLength);
      System.arraycopy(remainder, 0, block, shortBlockLength + 1 - eccLength, eccLength);
      blocks[i] = block;
    }
    byte[] result = new byte[rawCodewords];
    int next = 0;
    for (int i = 0; i <= shortBlockLength; i++) {
      for (int j = 0; j < blockCount; j++) {
        if (i != shortBlockLength - eccLength || j >= shortBlocks) {
          result[next++] = blocks[j][i];
        }
      }
    }
    return result;
  }

  /** The generator polynomial of degree {@code degree}, leading coefficient omitted. */
  private static byte[] reedSolomonDivisor(int degree) {
    byte[] result = new byte[degree];
    result[degree - 1] = 1;
    int root = 1;
    for (int i = 0; i < degree; i++) {
      for (int j = 0; j < degree; j++) {
        result[j] = (byte) multiply(result[j] & 0xFF, root);
        if (j + 1 < degree) {
          result[j] ^= result[j + 1];
        }
      }
      root = multiply(root, 0x02);
    }
    return result;
  }

  private static byte[] reedSolomonRemainder(byte[] data, byte[] divisor) {
    byte[] result = new byte[divisor.length];
    for (byte value : data) {
      int factor = (value ^ result[0]) & 0xFF;
      System.arraycopy(result, 1, result, 0, result.length - 1);
      result[result.length - 1] = 0;
      for (int i = 0; i < result.length; i++) {
        result[i] ^= (byte) multiply(divisor[i] & 0xFF, factor);
      }
    }
    return result;
  }

  /** Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1. */
  private static int multiply(int x, int y) {
    int z = 0;
    for (int i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * GF_MODULUS);
      z ^= ((y >>> i) & 1) * x;
    }
    return z;
  }

  /** BCH code of the format information: level, mask, ten check bits, XOR mask applied. */
  static int formatBits(Ecc ecc, int mask) {
    int data = ecc.formatBits << 3 | mask;
    int remainder = data;
    for (int i = 0; i < 10; i++) {
      remainder = (remainder << 1) ^ ((remainder >>> 9) * FORMAT_GENERATOR);
    }
    return (data << 10 | remainder) ^ FORMAT_XOR_MASK;
  }

  /** BCH code of the version information of versions 7 and above. */
  static int versionBits(int version) {
    int remainder = version;
    for (int i = 0; i < 12; i++) {
      remainder = (remainder << 1) ^ ((remainder >>> 11) * VERSION_GENERATOR);
    }
    return version << 12 | remainder;
  }

  private static boolean bit(int value, int index) {
    return ((value >>> index) & 1) != 0;
  }

  // ---------------------------------------------------------------------------------------
  // placement

  /** The module grid under construction and which modules belong to function patterns. */
  private static final class Builder {
    private final int version;
    private final int size;
    private final boolean[][] modules;
    private final boolean[][] function;

    private Builder(int version) {
      this.version = version;
      this.size = version * 4 + 17;
      this.modules = new boolean[size][size];
      this.function = new boolean[size][size];
    }

    private void set(int x, int y, boolean dark) {
      modules[y][x] = dark;
      function[y][x] = true;
    }

    private void drawFunctionPatterns(Ecc ecc) {
      for (int i = 0; i < size; i++) {
        set(6, i, i % 2 == 0);
        set(i, 6, i % 2 == 0);
      }
      drawFinder(3, 3);
      drawFinder(size - 4, 3);
      drawFinder(3, size - 4);
      int[] positions = alignmentPatternPositions(version);
      int last = positions.length - 1;
      for (int i = 0; i < positions.length; i++) {
        for (int j = 0; j < positions.length; j++) {
          boolean finderCorner = (i == 0 && j == 0) || (i == 0 && j == last)
              || (i == last && j == 0);
          if (!finderCorner) {
            drawAlignment(positions[i], positions[j]);
          }
        }
      }
      // reserves the format areas; the real bits follow once the mask is chosen
      drawFormatBits(ecc, 0);
      drawVersion();
    }

    /** A finder pattern with its separator, centred on (x, y). */
    private void drawFinder(int x, int y) {
      for (int dy = -4; dy <= 4; dy++) {
        for (int dx = -4; dx <= 4; dx++) {
          int distance = Math.max(Math.abs(dx), Math.abs(dy));
          int xx = x + dx;
          int yy = y + dy;
          if (xx >= 0 && xx < size && yy >= 0 && yy < size) {
            set(xx, yy, distance != 2 && distance != 4);
          }
        }
      }
    }

    private void drawAlignment(int x, int y) {
      for (int dy = -2; dy <= 2; dy++) {
        for (int dx = -2; dx <= 2; dx++) {
          set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) != 1);
        }
      }
    }

    private void drawFormatBits(Ecc ecc, int mask) {
      int bits = formatBits(ecc, mask);
      // first copy, around the top-left finder
      for (int i = 0; i <= 5; i++) {
        set(8, i, bit(bits, i));
      }
      set(8, 7, bit(bits, 6));
      set(8, 8, bit(bits, 7));
      set(7, 8, bit(bits, 8));
      for (int i = 9; i < 15; i++) {
        set(14 - i, 8, bit(bits, i));
      }
      // second copy, split between the top-right and the bottom-left finder
      for (int i = 0; i < 8; i++) {
        set(size - 1 - i, 8, bit(bits, i));
      }
      for (int i = 8; i < 15; i++) {
        set(8, size - 15 + i, bit(bits, i));
      }
      // the dark module
      set(8, size - 8, true);
    }

    private void drawVersion() {
      if (version < 7) {
        return;
      }
      int bits = versionBits(version);
      for (int i = 0; i < 18; i++) {
        boolean dark = bit(bits, i);
        int a = size - 11 + i % 3;
        int b = i / 3;
        set(a, b, dark);
        set(b, a, dark);
      }
    }

    /** Places the codewords in the two-column zigzag, from the bottom-right corner. */
    private void drawCodewords(byte[] codewords) {
      int index = 0;
      int totalBits = codewords.length * 8;
      for (int right = size - 1; right >= 1; right -= 2) {
        if (right == 6) {
          right = 5;
        }
        for (int vertical = 0; vertical < size; vertical++) {
          for (int j = 0; j < 2; j++) {
            int x = right - j;
            boolean upward = ((right + 1) & 2) == 0;
            int y = upward ? size - 1 - vertical : vertical;
            if (!function[y][x] && index < totalBits) {
              modules[y][x] = bit(codewords[index >>> 3], 7 - (index & 7));
              index++;
            }
          }
        }
      }
    }

    /** XORs the mask into the data modules; applying it twice undoes it. */
    private void applyMask(int mask) {
      for (int y = 0; y < size; y++) {
        for (int x = 0; x < size; x++) {
          if (!function[y][x] && masked(mask, x, y)) {
            modules[y][x] = !modules[y][x];
          }
        }
      }
    }

    private static boolean masked(int mask, int x, int y) {
      return switch (mask) {
        case 0 -> (x + y) % 2 == 0;
        case 1 -> y % 2 == 0;
        case 2 -> x % 3 == 0;
        case 3 -> (x + y) % 3 == 0;
        case 4 -> (x / 3 + y / 2) % 2 == 0;
        case 5 -> x * y % 2 + x * y % 3 == 0;
        case 6 -> (x * y % 2 + x * y % 3) % 2 == 0;
        case 7 -> ((x + y) % 2 + x * y % 3) % 2 == 0;
        default -> throw new IllegalArgumentException("mask must be 0 to 7, was " + mask);
      };
    }

    /** The penalty score of the standard (rules N1 to N4); lower is easier to scan. */
    private int penalty() {
      int result = 0;
      for (int line = 0; line < size; line++) {
        result += runPenalty(line, true) + runPenalty(line, false);
        result += finderLikePenalty(line, true) + finderLikePenalty(line, false);
      }
      for (int y = 0; y < size - 1; y++) {
        for (int x = 0; x < size - 1; x++) {
          boolean color = modules[y][x];
          if (color == modules[y][x + 1] && color == modules[y + 1][x]
              && color == modules[y + 1][x + 1]) {
            result += PENALTY_N2;
          }
        }
      }
      long dark = 0;
      for (boolean[] row : modules) {
        for (boolean module : row) {
          if (module) {
            dark++;
          }
        }
      }
      long total = (long) size * size;
      long k = (Math.abs(dark * 20 - total * 10) + total - 1) / total - 1;
      result += (int) (k * PENALTY_N4);
      return result;
    }

    private boolean at(int line, int position, boolean horizontal) {
      return horizontal ? modules[line][position] : modules[position][line];
    }

    /** N1: five or more modules of one colour in a row or column. */
    private int runPenalty(int line, boolean horizontal) {
      int result = 0;
      int run = 1;
      for (int i = 1; i < size; i++) {
        if (at(line, i, horizontal) == at(line, i - 1, horizontal)) {
          run++;
        } else {
          result += run >= 5 ? PENALTY_N1 + run - 5 : 0;
          run = 1;
        }
      }
      return result + (run >= 5 ? PENALTY_N1 + run - 5 : 0);
    }

    /** N3: dark-light-dark-dark-dark-light-dark with four light modules on one side. */
    private int finderLikePenalty(int line, boolean horizontal) {
      int result = 0;
      for (int i = 0; i + 11 <= size; i++) {
        boolean core = at(line, i + 4, horizontal) && !at(line, i + 5, horizontal)
            && at(line, i + 6, horizontal) && at(line, i + 7, horizontal)
            && at(line, i + 8, horizontal) && !at(line, i + 9, horizontal)
            && at(line, i + 10, horizontal);
        boolean lightBefore = !at(line, i, horizontal) && !at(line, i + 1, horizontal)
            && !at(line, i + 2, horizontal) && !at(line, i + 3, horizontal);
        if (core && lightBefore) {
          result += PENALTY_N3;
        }
        boolean reversed = at(line, i, horizontal) && !at(line, i + 1, horizontal)
            && at(line, i + 2, horizontal) && at(line, i + 3, horizontal)
            && at(line, i + 4, horizontal) && !at(line, i + 5, horizontal)
            && at(line, i + 6, horizontal);
        boolean lightAfter = !at(line, i + 7, horizontal) && !at(line, i + 8, horizontal)
            && !at(line, i + 9, horizontal) && !at(line, i + 10, horizontal);
        if (reversed && lightAfter) {
          result += PENALTY_N3;
        }
      }
      return result;
    }
  }

  /** An append-only bit sequence of fixed capacity, most significant bit first. */
  private static final class BitBuffer {
    private final byte[] bytes;
    private int length;

    private BitBuffer(int capacityBits) {
      this.bytes = new byte[(capacityBits + 7) / 8];
    }

    private void append(int value, int count) {
      for (int i = count - 1; i >= 0; i--) {
        if (bit(value, i)) {
          bytes[length >>> 3] |= (byte) (0x80 >>> (length & 7));
        }
        length++;
      }
    }

    private byte[] toBytes() {
      return bytes.clone();
    }
  }
}
