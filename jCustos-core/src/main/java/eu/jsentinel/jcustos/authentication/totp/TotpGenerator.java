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

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * Computes TOTP codes after RFC 6238 on the HMAC of the JCA, without a third-party library.
 *
 * <p>The time step of an instant is {@code floor(epochSecond / period)} with {@code T0} at the
 * Unix epoch; the code of a step is the HOTP value of RFC 4226 with the step as the 8-byte
 * big-endian counter: HMAC, dynamic truncation, modulo {@code 10^digits}, padded with leading
 * zeros.</p>
 *
 * <p>Immutable and thread-safe; every call uses its own {@link Mac}. The generator never keeps the
 * secret. The caller owns the secret array and overwrites it once the code is computed
 * ({@code Arrays.fill(secret, (byte) 0)}); the HMAC output is overwritten here. Like every JCA
 * key, the copy inside the {@link Mac} lives until the garbage collector reclaims it - the same
 * honest limit as for {@link eu.jsentinel.jcustos.credential.secret.SecretValue}.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class TotpGenerator {

  /** The shortest accepted secret: 128 bits, the minimum of RFC 4226, requirement R6. */
  public static final int MIN_SECRET_LENGTH = 16;

  private static final int[] POWERS_OF_TEN = {
      1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000};

  private final TotpParameters parameters;

  /**
   * A generator for the given parameters.
   *
   * @param parameters algorithm, digits and period; non-null
   */
  public TotpGenerator(TotpParameters parameters) {
    this.parameters = Objects.requireNonNull(parameters, "parameters");
  }

  /** @return the parameters of this generator */
  public TotpParameters parameters() {
    return parameters;
  }

  /**
   * The time step that contains {@code instant}.
   *
   * @param instant the instant; non-null and not before the Unix epoch
   * @return the step, zero or greater
   */
  public long stepAt(Instant instant) {
    Objects.requireNonNull(instant, "instant");
    if (instant.getEpochSecond() < 0) {
      throw new IllegalArgumentException("instant must not be before the Unix epoch: " + instant);
    }
    return instant.getEpochSecond() / parameters.periodSeconds();
  }

  /**
   * The first instant of a time step.
   *
   * @param step the step; zero or greater
   * @return the start of the step
   */
  public Instant startOf(long step) {
    requireStep(step);
    return Instant.ofEpochSecond(Math.multiplyExact(step, parameters.periodSeconds()));
  }

  /**
   * The code valid at {@code instant}.
   *
   * @param secret  the shared secret; at least {@value #MIN_SECRET_LENGTH} bytes, not retained
   * @param instant the instant; not before the Unix epoch
   * @return the code with exactly {@link TotpParameters#digits()} decimal digits
   */
  public String codeAt(byte[] secret, Instant instant) {
    return codeFor(secret, stepAt(instant));
  }

  /**
   * The code of a time step.
   *
   * @param secret the shared secret; at least {@value #MIN_SECRET_LENGTH} bytes, not retained
   * @param step   the time step; zero or greater
   * @return the code with exactly {@link TotpParameters#digits()} decimal digits
   */
  public String codeFor(byte[] secret, long step) {
    requireStep(step);
    byte[] digits = digitsFor(newMac(secret), step);
    try {
      return new String(digits, StandardCharsets.US_ASCII);
    } finally {
      Arrays.fill(digits, (byte) 0);
    }
  }

  /**
   * A {@link Mac} keyed with the secret; package-private so that the verifier computes every
   * window position with one key setup.
   *
   * @param secret the shared secret
   * @return the initialised MAC
   */
  Mac newMac(byte[] secret) {
    Objects.requireNonNull(secret, "secret");
    if (secret.length < MIN_SECRET_LENGTH) {
      throw new IllegalArgumentException("secret must have at least " + MIN_SECRET_LENGTH
          + " bytes, had " + secret.length);
    }
    String name = parameters.algorithm().macAlgorithm();
    try {
      Mac mac = Mac.getInstance(name);
      mac.init(new SecretKeySpec(secret, name));
      return mac;
    } catch (GeneralSecurityException e) {
      // HmacSHA1/256/512 ship with every JDK and accept any non-empty key
      throw new IllegalStateException("HMAC " + name + " is not available", e);
    }
  }

  /**
   * The code of a step as ASCII digits. The caller owns the returned array and overwrites it
   * after use.
   *
   * @param mac  a MAC from {@link #newMac(byte[])}
   * @param step the step; zero or greater
   * @return {@link TotpParameters#digits()} ASCII digits
   */
  byte[] digitsFor(Mac mac, long step) {
    byte[] counter = new byte[Long.BYTES];
    long value = step;
    for (int i = counter.length - 1; i >= 0; i--) {
      counter[i] = (byte) value;
      value >>>= Byte.SIZE;
    }
    byte[] hash = mac.doFinal(counter);
    try {
      int offset = hash[hash.length - 1] & 0x0f;
      int binary = ((hash[offset] & 0x7f) << 24)
          | ((hash[offset + 1] & 0xff) << 16)
          | ((hash[offset + 2] & 0xff) << 8)
          | (hash[offset + 3] & 0xff);
      int digits = parameters.digits();
      int otp = binary % POWERS_OF_TEN[digits];
      byte[] out = new byte[digits];
      for (int i = digits - 1; i >= 0; i--) {
        out[i] = (byte) ('0' + otp % 10);
        otp /= 10;
      }
      return out;
    } finally {
      Arrays.fill(hash, (byte) 0);
    }
  }

  private static void requireStep(long step) {
    if (step < 0) {
      throw new IllegalArgumentException("step must not be negative, was " + step);
    }
  }
}
