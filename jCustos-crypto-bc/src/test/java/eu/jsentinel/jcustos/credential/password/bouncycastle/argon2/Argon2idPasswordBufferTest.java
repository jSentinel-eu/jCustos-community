/*-
 * #%L
 * Security Crypto — BouncyCastle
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
package eu.jsentinel.jcustos.credential.password.bouncycastle.argon2;

import eu.jsentinel.jcustos.credential.CredentialType;
import eu.jsentinel.jcustos.credential.password.PasswordHashResult;
import eu.jsentinel.jcustos.credential.password.ProviderVerificationResult;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashCodec;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashFormatVersion;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;
import org.bouncycastle.crypto.PasswordConverter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL031: the Argon2id provider encodes the password into a buffer it owns and zeroes it,
 * with an encoding bit-identical to the Bouncy Castle converter it replaced.
 */
class Argon2idPasswordBufferTest {

  private static final String UMLAUT_PASSWORD = "pässwörd-€";
  private static final String SALT_B64 = "IiIiIiIiIiIiIiIiIiIiIg==";
  /** Inner hashes derived with 00.86.00 (char[] overload, BC PasswordConverter.UTF8). */
  private static final String UMLAUT_INNER_HASH_0086 =
      "4IGrjHeLt8/hYXj+bLRWVwwrjCqYrVkZQ/Ga4NjvxbM=";
  private static final String ASCII_INNER_HASH_0086 =
      "710wWlrca3bI/5AIGw/UIWcb2eVe588cgyv6wAc4dpA=";
  private static final String EMOJI_INNER_HASH_0086 =
      "kpwc9IX+lprD1VN+pm2ZQxOnMt1s1sLOOMXAKc/OyMM=";

  /** Records every buffer the provider allocates for the password. */
  private static final class RecordingBuffers implements IntFunction<byte[]> {
    private final List<byte[]> handedOut = new ArrayList<>();

    @Override
    public byte[] apply(int length) {
      byte[] buffer = new byte[length];
      handedOut.add(buffer);
      return buffer;
    }

    void assertAllZeroed() {
      for (byte[] buffer : handedOut) {
        for (byte b : buffer) {
          assertEquals(0, b, "password buffer must be zeroed after use");
        }
      }
    }
  }

  /** SecureRandom emitting a fixed salt of 0x22 bytes. */
  private static final class FixedSecureRandom extends SecureRandom {
    @Override
    public void nextBytes(byte[] bytes) {
      Arrays.fill(bytes, (byte) 0x22);
    }
  }

  private static PasswordHashPolicy fastPolicy() {
    Map<String, String> defaults = new LinkedHashMap<>();
    defaults.put(Argon2idParameterNames.ITERATIONS, "1");
    defaults.put(Argon2idParameterNames.MEMORY_KIB, "8192");
    defaults.put(Argon2idParameterNames.PARALLELISM, "1");
    defaults.put(Argon2idParameterNames.HASH_LENGTH, "32");
    Map<String, String> min = new LinkedHashMap<>(defaults);
    min.put(Argon2idParameterNames.SALT_LENGTH, "16");
    Map<String, String> max = new LinkedHashMap<>();
    max.put(Argon2idParameterNames.ITERATIONS, "5");
    max.put(Argon2idParameterNames.MEMORY_KIB, "65536");
    max.put(Argon2idParameterNames.PARALLELISM, "4");
    max.put(Argon2idParameterNames.HASH_LENGTH, "64");
    max.put(Argon2idParameterNames.SALT_LENGTH, "64");
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Argon2idParameterNames.ALGORITHM)
        .preferredProviderId(Argon2idParameterNames.PROVIDER_ID)
        .defaultParameters(Argon2idParameterNames.ALGORITHM, defaults)
        .minimumParameters(Argon2idParameterNames.ALGORITHM, min)
        .maximumParameters(Argon2idParameterNames.ALGORITHM, max)
        .build();
  }

  private static PasswordHashEnvelope envelope(
      String iterations, String memoryKib, String parallelism, String innerHash) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put(Argon2idParameterNames.ITERATIONS, iterations);
    params.put(Argon2idParameterNames.MEMORY_KIB, memoryKib);
    params.put(Argon2idParameterNames.PARALLELISM, parallelism);
    params.put(Argon2idParameterNames.HASH_LENGTH, "32");
    params.put(Argon2idParameterNames.SALT, SALT_B64);
    return new PasswordHashEnvelope(
        PasswordHashFormatVersion.V1, CredentialType.PASSWORD,
        Argon2idParameterNames.ALGORITHM, Argon2idParameterNames.PROVIDER_ID,
        1, Optional.empty(), params, innerHash);
  }

  private static PasswordHashEnvelope fixture(String innerHash) {
    return envelope("1", "8192", "1", innerHash);
  }

  @Test
  @DisplayName("hashes stored by 00.86.00 still verify (umlauts, euro sign, ASCII, surrogate pair)")
  void storedHashesStillVerify() {
    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider();
    assertSame(ProviderVerificationResult.Matched.INSTANCE, provider.verify(
        UMLAUT_PASSWORD.toCharArray(), fixture(UMLAUT_INNER_HASH_0086), Optional.empty()));
    assertSame(ProviderVerificationResult.Matched.INSTANCE, provider.verify(
        "hunter2".toCharArray(), fixture(ASCII_INNER_HASH_0086), Optional.empty()));
    assertSame(ProviderVerificationResult.Matched.INSTANCE, provider.verify(
        "a😀".toCharArray(), fixture(EMOJI_INNER_HASH_0086), Optional.empty()));
  }

  @Test
  @DisplayName("a new hash with the same salt equals the one 00.86.00 produced")
  void newHashEqualsOldHash() {
    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider(
        PasswordHashCodec.DEFAULT, new FixedSecureRandom());
    PasswordHashResult result = provider.hash(
        UMLAUT_PASSWORD.toCharArray(), fastPolicy(), Optional.empty());
    PasswordHashEnvelope env = PasswordHashCodec.DEFAULT.decode(result.encodedHash()).envelope();
    assertEquals(UMLAUT_INNER_HASH_0086, env.innerHash());
  }

  @Test
  @DisplayName("the encoder matches Bouncy Castle's UTF-8 converter on random well-formed text")
  void encoderMatchesBouncyCastle() {
    Random random = new Random(31);
    for (int round = 0; round < 2_000; round++) {
      StringBuilder text = new StringBuilder();
      int length = random.nextInt(24);
      for (int i = 0; i < length; i++) {
        int codePoint;
        do {
          codePoint = switch (random.nextInt(4)) {
            case 0 -> random.nextInt(0x80);
            case 1 -> 0x80 + random.nextInt(0x780);
            case 2 -> 0x800 + random.nextInt(0xF800);
            default -> 0x10000 + random.nextInt(0x100000);
          };
        } while (codePoint >= Character.MIN_SURROGATE && codePoint <= Character.MAX_SURROGATE);
        text.appendCodePoint(codePoint);
      }
      char[] chars = text.toString().toCharArray();
      assertArrayEquals(PasswordConverter.UTF8.convert(chars),
          Argon2idPasswordEncoder.encode(chars, byte[]::new), text::toString);
    }
  }

  @Test
  @DisplayName("an unpaired surrogate is refused as Bouncy Castle refused it (since RF04 typed), nothing is allocated")
  void unpairedSurrogateRefused() {
    for (String password : List.of("a\uD800b", "a\uDC00b", "a\uD800")) {
      char[] chars = password.toCharArray();
      assertThrows(IllegalStateException.class, () -> PasswordConverter.UTF8.convert(chars),
          "Bouncy Castle 1.86 refuses an unpaired surrogate");
      RecordingBuffers buffers = new RecordingBuffers();
      Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider(
          PasswordHashCodec.DEFAULT, new SecureRandom(), buffers);
      // RF04: the refusal is a PasswordNotRepresentableException the services catch
      Argon2idPasswordHashProvider.Argon2idUnpairedSurrogateException refused = assertThrows(
          Argon2idPasswordHashProvider.Argon2idUnpairedSurrogateException.class,
          () -> provider.hash(chars, fastPolicy(), Optional.empty()));
      assertEquals(Argon2idPasswordEncoder.UNPAIRED_SURROGATE, refused.getMessage());
      assertInstanceOf(ProviderVerificationResult.ProviderError.class,
          provider.verify(chars, fixture(ASCII_INNER_HASH_0086), Optional.empty()));
      assertTrue(buffers.handedOut.isEmpty(), "no buffer for a refused password");
    }
  }

  @Test
  @DisplayName("the password buffer is zeroed after hash and after a matching verify")
  void bufferZeroedAfterHashAndMatch() {
    RecordingBuffers buffers = new RecordingBuffers();
    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider(
        PasswordHashCodec.DEFAULT, new SecureRandom(), buffers);
    PasswordHashResult result = provider.hash(
        UMLAUT_PASSWORD.toCharArray(), fastPolicy(), Optional.empty());
    PasswordHashEnvelope env = PasswordHashCodec.DEFAULT.decode(result.encodedHash()).envelope();
    assertSame(ProviderVerificationResult.Matched.INSTANCE,
        provider.verify(UMLAUT_PASSWORD.toCharArray(), env, Optional.empty()));
    assertEquals(2, buffers.handedOut.size());
    assertEquals(UMLAUT_PASSWORD.getBytes(java.nio.charset.StandardCharsets.UTF_8).length,
        buffers.handedOut.getFirst().length);
    buffers.assertAllZeroed();
  }

  @Test
  @DisplayName("the password buffer is zeroed after a failed verify")
  void bufferZeroedAfterMismatch() {
    RecordingBuffers buffers = new RecordingBuffers();
    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider(
        PasswordHashCodec.DEFAULT, new SecureRandom(), buffers);
    assertSame(ProviderVerificationResult.NotMatched.INSTANCE, provider.verify(
        "wrong-password".toCharArray(), fixture(UMLAUT_INNER_HASH_0086), Optional.empty()));
    assertEquals(1, buffers.handedOut.size());
    assertFalse(buffers.handedOut.getFirst().length == 0);
    buffers.assertAllZeroed();
  }

  @Test
  @DisplayName("the password buffer is zeroed when the generator rejects the parameters")
  void bufferZeroedOnGeneratorRejection() {
    RecordingBuffers buffers = new RecordingBuffers();
    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider(
        PasswordHashCodec.DEFAULT, new SecureRandom(), buffers);
    // zero lanes pass the ceiling check but Bouncy Castle refuses them
    ProviderVerificationResult result = provider.verify(UMLAUT_PASSWORD.toCharArray(),
        envelope("1", "8192", "0", UMLAUT_INNER_HASH_0086), Optional.empty());
    assertInstanceOf(ProviderVerificationResult.ProviderError.class, result);
    assertEquals(1, buffers.handedOut.size());
    buffers.assertAllZeroed();
  }

  @Test
  @DisplayName("over-ceiling cost or a corrupt envelope ends in ProviderError before any buffer")
  void providerErrorBeforeAllocation() {
    RecordingBuffers buffers = new RecordingBuffers();
    Argon2idPasswordHashProvider provider = new Argon2idPasswordHashProvider(
        PasswordHashCodec.DEFAULT, new SecureRandom(), buffers);
    assertInstanceOf(ProviderVerificationResult.ProviderError.class, provider.verify(
        UMLAUT_PASSWORD.toCharArray(),
        envelope("1", "2000000", "1", UMLAUT_INNER_HASH_0086), Optional.empty()));
    assertInstanceOf(ProviderVerificationResult.ProviderError.class, provider.verify(
        UMLAUT_PASSWORD.toCharArray(),
        envelope("x", "8192", "1", UMLAUT_INNER_HASH_0086), Optional.empty()));
    buffers.assertAllZeroed();
    assertTrue(buffers.handedOut.isEmpty());
  }

  @Test
  @DisplayName("the fixture salt is the 0x22 salt the fixtures were derived with")
  void fixtureSalt() {
    byte[] salt = Base64.getDecoder().decode(SALT_B64);
    byte[] expected = new byte[16];
    Arrays.fill(expected, (byte) 0x22);
    assertArrayEquals(expected, salt);
  }
}
