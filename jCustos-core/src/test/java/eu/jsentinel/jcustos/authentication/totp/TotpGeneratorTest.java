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
package eu.jsentinel.jcustos.authentication.totp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** T1: RFC 6238 code generation, checked against the reference vectors of RFC 6238 and 4226. */
@DisplayName("T1 - TOTP generator")
class TotpGeneratorTest {

  /** RFC 6238, appendix B: the ASCII seeds of the three algorithms. */
  static final byte[] SEED_SHA1 = ascii("12345678901234567890");
  static final byte[] SEED_SHA256 = ascii("12345678901234567890123456789012");
  static final byte[] SEED_SHA512 =
      ascii("1234567890123456789012345678901234567890123456789012345678901234");

  private static final TotpParameters EIGHT_DIGITS = TotpParameters.DEFAULT.withDigits(8);

  static byte[] ascii(String value) {
    return value.getBytes(StandardCharsets.US_ASCII);
  }

  private static byte[] seed(TotpAlgorithm algorithm) {
    return switch (algorithm) {
      case SHA1 -> SEED_SHA1;
      case SHA256 -> SEED_SHA256;
      case SHA512 -> SEED_SHA512;
    };
  }

  @ParameterizedTest(name = "{0} at {1} s -> {2}")
  @DisplayName("RFC 6238 appendix B: every test vector, 8 digits, 30-second steps")
  @CsvSource({
      "SHA1,   59,          94287082",
      "SHA256, 59,          46119246",
      "SHA512, 59,          90693936",
      "SHA1,   1111111109,  07081804",
      "SHA256, 1111111109,  68084774",
      "SHA512, 1111111109,  25091201",
      "SHA1,   1111111111,  14050471",
      "SHA256, 1111111111,  67062674",
      "SHA512, 1111111111,  99943326",
      "SHA1,   1234567890,  89005924",
      "SHA256, 1234567890,  91819424",
      "SHA512, 1234567890,  93441116",
      "SHA1,   2000000000,  69279037",
      "SHA256, 2000000000,  90698825",
      "SHA512, 2000000000,  38618901",
      "SHA1,   20000000000, 65353130",
      "SHA256, 20000000000, 77737706",
      "SHA512, 20000000000, 47863826"
  })
  void rfc6238Vectors(TotpAlgorithm algorithm, long epochSecond, String expected) {
    TotpGenerator generator = new TotpGenerator(EIGHT_DIGITS.withAlgorithm(algorithm));
    assertEquals(expected, generator.codeAt(seed(algorithm), Instant.ofEpochSecond(epochSecond)));
  }

  @ParameterizedTest(name = "counter {0} -> {1}")
  @DisplayName("RFC 4226 appendix D: 6-digit HOTP values are the codes of steps 0 to 9")
  @CsvSource({
      "0, 755224", "1, 287082", "2, 359152", "3, 969429", "4, 338314",
      "5, 254676", "6, 287922", "7, 162583", "8, 399871", "9, 520489"
  })
  void rfc4226Vectors(long counter, String expected) {
    TotpGenerator generator = new TotpGenerator(TotpParameters.DEFAULT);
    assertEquals(expected, generator.codeFor(SEED_SHA1, counter));
  }

  @ParameterizedTest(name = "step {0}")
  @DisplayName("every byte of the counter counts: large steps agree with a reference HOTP")
  @ValueSource(longs = {0x0100_0000_0000_0000L, 0x7f00_0000_0000_0000L, Long.MAX_VALUE,
      0x0001_0000_0000_0000L, 0x0000_0100_0000_0000L})
  void largeCounters(long step) throws Exception {
    for (TotpAlgorithm algorithm : TotpAlgorithm.values()) {
      TotpGenerator generator = new TotpGenerator(EIGHT_DIGITS.withAlgorithm(algorithm));
      assertEquals(referenceHotp(algorithm, seed(algorithm), step, 8),
          generator.codeFor(seed(algorithm), step), algorithm.name());
    }
  }

  /** RFC 4226, section 5.3, written as plainly as possible as an independent oracle. */
  private static String referenceHotp(TotpAlgorithm algorithm, byte[] key, long counter,
                                      int digits) throws Exception {
    Mac mac = Mac.getInstance(algorithm.macAlgorithm());
    mac.init(new SecretKeySpec(key, algorithm.macAlgorithm()));
    byte[] hash = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(counter).array());
    int offset = hash[hash.length - 1] & 0xf;
    int binary = ByteBuffer.wrap(hash, offset, Integer.BYTES).getInt() & 0x7fffffff;
    String code = Integer.toString(binary % (int) Math.pow(10, digits));
    return "0".repeat(digits - code.length()) + code;
  }

  @Test
  @DisplayName("a code keeps its leading zeros")
  void leadingZeros() {
    TotpGenerator generator = new TotpGenerator(EIGHT_DIGITS);
    String code = generator.codeAt(SEED_SHA1, Instant.ofEpochSecond(1111111109L));
    assertEquals("07081804", code);
    assertEquals(8, code.length());
  }

  @Test
  @DisplayName("stepAt divides the epoch seconds by the period, rounding down")
  void stepAt() {
    TotpGenerator thirty = new TotpGenerator(TotpParameters.DEFAULT);
    assertEquals(0, thirty.stepAt(Instant.EPOCH));
    assertEquals(0, thirty.stepAt(Instant.ofEpochSecond(29, 999_999_999)));
    assertEquals(1, thirty.stepAt(Instant.ofEpochSecond(30)));
    assertEquals(1, thirty.stepAt(Instant.ofEpochSecond(59)));
    assertEquals(37037036L, thirty.stepAt(Instant.ofEpochSecond(1111111109L)));
    assertEquals(3, thirty.stepAt(Instant.ofEpochSecond(119)));
    assertEquals(4, thirty.stepAt(Instant.ofEpochSecond(120)));
  }

  @Test
  @DisplayName("startOf is the inverse of stepAt at the step boundary")
  void startOf() {
    TotpGenerator generator = new TotpGenerator(TotpParameters.DEFAULT);
    assertEquals(Instant.EPOCH, generator.startOf(0));
    assertEquals(Instant.ofEpochSecond(30), generator.startOf(1));
    assertEquals(1, generator.stepAt(generator.startOf(1)));
    assertThrows(IllegalArgumentException.class, () -> generator.startOf(-1));
  }

  @Test
  @DisplayName("an instant before the epoch and a negative step are refused")
  void beforeEpoch() {
    TotpGenerator generator = new TotpGenerator(TotpParameters.DEFAULT);
    assertThrows(IllegalArgumentException.class,
        () -> generator.stepAt(Instant.ofEpochSecond(-1)));
    assertThrows(IllegalArgumentException.class, () -> generator.codeFor(SEED_SHA1, -1));
    assertEquals("755224", generator.codeFor(SEED_SHA1, 0));
  }

  @Test
  @DisplayName("a secret shorter than 128 bits is refused, 16 bytes are accepted")
  void secretLength() {
    TotpGenerator generator = new TotpGenerator(TotpParameters.DEFAULT);
    assertThrows(IllegalArgumentException.class,
        () -> generator.codeFor(new byte[TotpGenerator.MIN_SECRET_LENGTH - 1], 1));
    assertThrows(NullPointerException.class, () -> generator.codeFor(null, 1));
    assertEquals(6, generator.codeFor(new byte[TotpGenerator.MIN_SECRET_LENGTH], 1).length());
  }

  @Test
  @DisplayName("the generator does not change the caller's secret")
  void secretUntouched() {
    byte[] secret = SEED_SHA1.clone();
    new TotpGenerator(TotpParameters.DEFAULT).codeFor(secret, 7);
    assertEquals(new String(SEED_SHA1, StandardCharsets.US_ASCII),
        new String(secret, StandardCharsets.US_ASCII));
  }

  @Test
  @DisplayName("parameters are kept and null is refused")
  void parameters() {
    assertSame(TotpParameters.DEFAULT, new TotpGenerator(TotpParameters.DEFAULT).parameters());
    assertThrows(NullPointerException.class, () -> new TotpGenerator(null));
    assertThrows(NullPointerException.class,
        () -> new TotpGenerator(TotpParameters.DEFAULT).stepAt(null));
  }
}
