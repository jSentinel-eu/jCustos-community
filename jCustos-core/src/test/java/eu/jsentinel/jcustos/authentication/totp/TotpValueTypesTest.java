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
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** T1: parameters, algorithms, match, rejection codes and secrets. */
@DisplayName("T1 - TOTP value types")
class TotpValueTypesTest {

  @Nested
  @DisplayName("TotpParameters")
  class Parameters {

    @Test
    @DisplayName("the defaults are SHA-1, 6 digits, 30 seconds, window 1")
    void defaults() {
      TotpParameters d = TotpParameters.DEFAULT;
      assertEquals(TotpAlgorithm.SHA1, d.algorithm());
      assertEquals(6, d.digits());
      assertEquals(Duration.ofSeconds(30), d.period());
      assertEquals(30, d.periodSeconds());
      assertEquals(1, d.window());
    }

    @ParameterizedTest(name = "window {0}")
    @DisplayName("a window outside 0..1 is refused, so +-2 can never be configured")
    @ValueSource(ints = {-1, 2, 3, Integer.MAX_VALUE, Integer.MIN_VALUE})
    void windowBounds(int window) {
      assertThrows(IllegalArgumentException.class,
          () -> TotpParameters.DEFAULT.withWindow(window));
    }

    @Test
    @DisplayName("window 0 and 1 are accepted")
    void windowAccepted() {
      assertEquals(0, TotpParameters.DEFAULT.withWindow(0).window());
      assertEquals(1, TotpParameters.DEFAULT.withWindow(0).withWindow(1).window());
    }

    @ParameterizedTest(name = "digits {0}")
    @DisplayName("only 6 and 8 digits are accepted")
    @ValueSource(ints = {0, 5, 7, 9, 10, -6})
    void digitsRefused(int digits) {
      assertThrows(IllegalArgumentException.class,
          () -> TotpParameters.DEFAULT.withDigits(digits));
    }

    @Test
    @DisplayName("6 and 8 digits are accepted")
    void digitsAccepted() {
      assertEquals(8, TotpParameters.DEFAULT.withDigits(8).digits());
      assertEquals(6, TotpParameters.DEFAULT.withDigits(8).withDigits(6).digits());
    }

    @ParameterizedTest(name = "{0}")
    @DisplayName("any period but 30 seconds is refused, so the tolerance never exceeds +-30 s")
    @ValueSource(strings = {"PT15S", "PT29S", "PT31S", "PT60S", "PT0S", "PT-30S", "PT30.5S",
        "PT29.999999999S", "PT30.000000001S"})
    void periodRefused(String period) {
      Duration duration = Duration.parse(period);
      assertThrows(IllegalArgumentException.class,
          () -> new TotpParameters(TotpAlgorithm.SHA1, 6, duration, 1));
    }

    @Test
    @DisplayName("30 seconds is accepted, however it is expressed")
    void periodAccepted() {
      assertEquals(TotpParameters.DEFAULT, new TotpParameters(TotpAlgorithm.SHA1, 6,
          Duration.ofMillis(30_000), 1));
      assertEquals(TotpParameters.DEFAULT_PERIOD,
          new TotpParameters(TotpAlgorithm.SHA256, 8, Duration.ofSeconds(30), 0).period());
    }

    @Test
    @DisplayName("null components are refused, withAlgorithm keeps the rest")
    void nulls() {
      assertThrows(NullPointerException.class, () -> TotpParameters.DEFAULT.withAlgorithm(null));
      assertThrows(NullPointerException.class,
          () -> new TotpParameters(TotpAlgorithm.SHA1, 6, null, 1));
      TotpParameters sha512 = TotpParameters.DEFAULT.withAlgorithm(TotpAlgorithm.SHA512);
      assertEquals(new TotpParameters(TotpAlgorithm.SHA512, 6, Duration.ofSeconds(30), 1), sha512);
    }
  }

  @Nested
  @DisplayName("TotpAlgorithm")
  class Algorithm {

    @ParameterizedTest(name = "{0}")
    @DisplayName("JCA name, otpauth name and secret length")
    @CsvSource({"SHA1, HmacSHA1, SHA1, 20", "SHA256, HmacSHA256, SHA256, 32",
        "SHA512, HmacSHA512, SHA512, 64"})
    void names(TotpAlgorithm algorithm, String mac, String otpauth, int length) {
      assertEquals(mac, algorithm.macAlgorithm());
      assertEquals(otpauth, algorithm.otpauthName());
      assertEquals(length, algorithm.secretLength());
    }
  }

  @Nested
  @DisplayName("TotpMatch and TotpRejection")
  class MatchAndRejection {

    @Test
    @DisplayName("a match needs a non-negative step and a drift within the window")
    void match() {
      assertEquals(0, new TotpMatch(0, 0).step());
      assertEquals(-1, new TotpMatch(5, -1).drift());
      assertEquals(1, new TotpMatch(5, 1).drift());
      assertThrows(IllegalArgumentException.class, () -> new TotpMatch(-1, 0));
      assertThrows(IllegalArgumentException.class, () -> new TotpMatch(5, 2));
      assertThrows(IllegalArgumentException.class, () -> new TotpMatch(5, -2));
    }

    @Test
    @DisplayName("rejections carry stable codes")
    void codes() {
      assertEquals("totp/malformed", new TotpRejection.Malformed().code());
      assertEquals("totp/mismatch", new TotpRejection.Mismatch().code());
      assertEquals("totp/replay", new TotpRejection.Replay(7).code());
      assertEquals(7, new TotpRejection.Replay(7).step());
    }
  }

  @Nested
  @DisplayName("TotpSecrets")
  class Secrets {

    @ParameterizedTest(name = "{0}")
    @DisplayName("a generated secret has the algorithm's length and is random")
    @EnumSource(TotpAlgorithm.class)
    void generate(TotpAlgorithm algorithm) {
      SecureRandom random = new SecureRandom();
      byte[] first = TotpSecrets.generate(algorithm, random);
      byte[] second = TotpSecrets.generate(algorithm, random);
      assertEquals(algorithm.secretLength(), first.length);
      assertFalse(Arrays.equals(first, second));
      assertFalse(Arrays.equals(new byte[first.length], first));
      assertTrue(first.length >= TotpGenerator.MIN_SECRET_LENGTH);
    }

    @Test
    @DisplayName("generate refuses null")
    void generateNulls() {
      assertThrows(NullPointerException.class,
          () -> TotpSecrets.generate(null, new SecureRandom()));
      assertThrows(NullPointerException.class,
          () -> TotpSecrets.generate(TotpAlgorithm.SHA1, null));
    }

    @ParameterizedTest(name = "\"{0}\" -> \"{1}\"")
    @DisplayName("Base32 after the test vectors of RFC 4648, section 10, without padding")
    @CsvSource(value = {"'', ''", "f, MY", "fo, MZXQ", "foo, MZXW6", "foob, MZXW6YQ",
        "fooba, MZXW6YTB", "foobar, MZXW6YTBOI"})
    void base32Vectors(String input, String expected) {
      assertEquals(expected, new String(
          TotpSecrets.toBase32(input.getBytes(StandardCharsets.US_ASCII))));
    }

    @Test
    @DisplayName("Base32 of the RFC 6238 SHA-1 seed and of all byte values")
    void base32Seed() {
      assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
          new String(TotpSecrets.toBase32(TotpGeneratorTest.SEED_SHA1)));
      assertArrayEquals("74".toCharArray(), TotpSecrets.toBase32(new byte[] {(byte) 0xff}));
      assertArrayEquals("AA".toCharArray(), TotpSecrets.toBase32(new byte[] {0}));
      assertArrayEquals("777777Y".toCharArray(),
          TotpSecrets.toBase32(new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}));
      assertEquals(32, TotpSecrets.toBase32(new byte[20]).length);
      assertThrows(NullPointerException.class, () -> TotpSecrets.toBase32(null));
    }
  }
}
