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

import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashValidationException;

import java.util.Base64;
import java.util.Map;
import java.util.Optional;

/**
 * Bounds the Argon2id wire parameters before any BouncyCastle KDF call.
 *
 * <p>Enforces minimum and maximum for time cost, memory cost (CWE-400 /
 * CWE-770), parallelism and derived-key length, and verifies the
 * encoded salt is base64-decodable with a length inside the policy's
 * salt-length window.</p>
 *
 * <p>{@link #validateStored(Map, Map, Map)} (SB24, since 00.84.30) checks a
 * stored envelope on the verify path with the same rules, except that the
 * lower bound of each parameter is the smaller of the policy's minimum and
 * the absolute floor in {@link Argon2idDefaults}; for the memory cost that
 * floor is RFC&nbsp;9106's {@code 8 * p} KiB. A hash written with, say,
 * {@code m = 16384} KiB therefore verifies under a policy whose minimum is
 * 19&nbsp;MiB and is reported for a rehash.</p>
 */
public final class Argon2idParameterValidator implements PasswordHashParameterValidator {

  /**
   * SC043: the OWASP Password Storage Cheat Sheet rows for Argon2id with {@code p=1}, as
   * {@code {t, minimum m in KiB}}; a time cost above the last row needs the memory of the last.
   */
  private static final int[][] OWASP_ROWS = {
      {1, 47_104}, {2, 19_456}, {3, 12_288}, {4, 9_216}, {5, 7_168}};

  @Override
  public String algorithm() {
    return Argon2idParameterNames.ALGORITHM;
  }

  @Override
  public void validate(
      Map<String, String> parameters,
      Map<String, String> minimum,
      Map<String, String> maximum) {
    check(parameters, minimum, maximum, false);
  }

  /**
   * {@inheritDoc}
   *
   * @since 00.84.30
   */
  @Override
  public void validateStored(
      Map<String, String> parameters,
      Map<String, String> minimum,
      Map<String, String> maximum) {
    check(parameters, minimum, maximum, true);
  }

  /**
   * {@inheritDoc}
   *
   * <p>The baseline is the OWASP table of equivalent rows ({@code p=1}): {@code t=1} needs
   * {@code m >= 47104} KiB, {@code t=2} 19456, {@code t=3} 12288, {@code t=4} 9216 and
   * {@code t >= 5} 7168. The table judges the pair, so it also reports a set the single
   * minimum limits of a deliberately lowered policy let through.</p>
   *
   * @since 00.87.00
   */
  @Override
  public Optional<String> baselineAdvisory(Map<String, String> parameters) {
    Integer t = parseOrNull(parameters.get(Argon2idParameterNames.ITERATIONS));
    Integer m = parseOrNull(parameters.get(Argon2idParameterNames.MEMORY_KIB));
    if (t == null || m == null || t < 1) {
      return Optional.empty();
    }
    int[] row = OWASP_ROWS[Math.min(t, OWASP_ROWS.length) - 1];
    if (m >= row[1]) {
      return Optional.empty();
    }
    return Optional.of("Argon2id t=" + t + ", m=" + m + " KiB is below the OWASP baseline: t="
        + t + " needs m >= " + row[1] + " KiB");
  }

  private static Integer parseOrNull(String raw) {
    if (raw == null) {
      return null;
    }
    try {
      return Integer.parseInt(raw);
    } catch (NumberFormatException notAnInteger) {
      return null;
    }
  }

  private static void check(
      Map<String, String> parameters,
      Map<String, String> minimum,
      Map<String, String> maximum,
      boolean stored) {

    requireInRange(Argon2idParameterNames.ITERATIONS,
        requireInt(parameters, Argon2idParameterNames.ITERATIONS),
        minimum, maximum,
        stored ? Argon2idDefaults.ABSOLUTE_MIN_ITERATIONS : null);
    int parallelism = requireInt(parameters, Argon2idParameterNames.PARALLELISM);
    requireInRange(Argon2idParameterNames.PARALLELISM, parallelism,
        minimum, maximum,
        stored ? Argon2idDefaults.ABSOLUTE_MIN_PARALLELISM : null);
    // RFC 9106: m >= 8 * p; p is bounded above, so the product cannot overflow
    requireInRange(Argon2idParameterNames.MEMORY_KIB,
        requireInt(parameters, Argon2idParameterNames.MEMORY_KIB),
        minimum, maximum,
        stored
            ? (int) Math.min(Integer.MAX_VALUE,
                (long) Argon2idDefaults.ABSOLUTE_MIN_MEMORY_KIB_PER_LANE * parallelism)
            : null);
    requireInRange(Argon2idParameterNames.HASH_LENGTH,
        requireInt(parameters, Argon2idParameterNames.HASH_LENGTH),
        minimum, maximum,
        stored ? Argon2idDefaults.ABSOLUTE_MIN_HASH_LENGTH : null);

    String saltBase64 = parameters.get(Argon2idParameterNames.SALT);
    if (saltBase64 == null || saltBase64.isEmpty()) {
      throw new PasswordHashValidationException(
          "missing argon2id salt parameter");
    }
    int saltLength;
    try {
      saltLength = Base64.getDecoder().decode(saltBase64).length;
    } catch (IllegalArgumentException e) {
      throw new PasswordHashValidationException(
          "argon2id salt parameter is not valid base64");
    }
    requireInRange(Argon2idParameterNames.SALT_LENGTH,
        saltLength, minimum, maximum,
        stored ? Argon2idDefaults.ABSOLUTE_MIN_SALT_LENGTH : null);
  }

  private static int requireInt(Map<String, String> map, String key) {
    String raw = map.get(key);
    if (raw == null) {
      throw new PasswordHashValidationException(
          "missing argon2id parameter: " + key);
    }
    try {
      return Integer.parseInt(raw);
    } catch (NumberFormatException e) {
      throw new PasswordHashValidationException(
          "argon2id parameter is not an integer: " + key);
    }
  }

  /**
   * @param absoluteFloor {@code null} for the strict check; for a stored
   *                      envelope the floor of the primitive, so the lower
   *                      bound is the smaller of it and the policy's minimum
   */
  private static void requireInRange(
      String key, int value,
      Map<String, String> minimum, Map<String, String> maximum,
      Integer absoluteFloor) {
    Integer min = parseBoundary(minimum.get(key), key);
    Integer max = parseBoundary(maximum.get(key), key);
    if (min == null || max == null) {
      throw new PasswordHashValidationException(
          "policy is missing bounds for argon2id parameter: " + key);
    }
    if (absoluteFloor != null) {
      min = Math.min(min, absoluteFloor);
    }
    if (value < min) {
      throw new PasswordHashValidationException(
          "argon2id parameter below minimum: " + key);
    }
    if (value > max) {
      throw new PasswordHashValidationException(
          "argon2id parameter above maximum: " + key);
    }
  }

  private static Integer parseBoundary(String raw, String key) {
    if (raw == null) {
      return null;
    }
    try {
      return Integer.parseInt(raw);
    } catch (NumberFormatException e) {
      throw new PasswordHashValidationException(
          "policy bound for argon2id parameter is not an integer: " + key);
    }
  }
}
