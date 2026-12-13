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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.security.SecureRandom;
import java.util.Objects;

/**
 * Generation and Base32 rendering of TOTP secrets.
 *
 * <p>A secret is {@link TotpAlgorithm#secretLength()} random bytes from a {@link SecureRandom}
 * (160 bits for SHA-1). An authenticator app receives it in Base32 after RFC 4648, section 6,
 * upper case and without padding, as the {@code secret} parameter of the {@code otpauth} URI and
 * as the key for manual entry. Both methods return arrays the caller owns and overwrites after
 * use.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpSecrets {

  private static final char[] BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();
  private static final int BASE32_BITS = 5;
  private static final int BASE32_MASK = 0x1f;

  private TotpSecrets() {
  }

  /**
   * Generates a fresh secret of the algorithm's length.
   *
   * @param algorithm the HMAC function the secret is for; non-null
   * @param random    the source of randomness; non-null
   * @return {@link TotpAlgorithm#secretLength()} random bytes
   */
  public static byte[] generate(TotpAlgorithm algorithm, SecureRandom random) {
    Objects.requireNonNull(algorithm, "algorithm");
    Objects.requireNonNull(random, "random");
    byte[] secret = new byte[algorithm.secretLength()];
    random.nextBytes(secret);
    return secret;
  }

  /**
   * Renders bytes in Base32 (RFC 4648, section 6), upper case and without padding.
   *
   * @param data the bytes; non-null, not retained
   * @return the Base32 characters, {@code ceil(8 * length / 5)} of them
   */
  public static char[] toBase32(byte[] data) {
    Objects.requireNonNull(data, "data");
    char[] out = new char[(data.length * Byte.SIZE + BASE32_BITS - 1) / BASE32_BITS];
    int buffer = 0;
    int bits = 0;
    int next = 0;
    for (byte b : data) {
      buffer = (buffer << Byte.SIZE) | (b & 0xff);
      bits += Byte.SIZE;
      while (bits >= BASE32_BITS) {
        bits -= BASE32_BITS;
        out[next++] = BASE32_ALPHABET[(buffer >>> bits) & BASE32_MASK];
      }
    }
    if (bits > 0) {
      out[next] = BASE32_ALPHABET[(buffer << (BASE32_BITS - bits)) & BASE32_MASK];
    }
    return out;
  }
}
