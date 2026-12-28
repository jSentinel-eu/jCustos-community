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
package eu.jsentinel.jcustos.credential.password.bouncycastle.scrypt;

import eu.jsentinel.jcustos.credential.password.policy.PasswordHashParameterValidator;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashValidationException;

import java.util.Base64;
import java.util.Map;
import java.util.Optional;

/**
 * Bounds the scrypt envelope parameters before any BouncyCastle KDF call.
 *
 * <p>Enforces:</p>
 * <ul>
 *   <li>{@code N} is a power of two greater than one, inside the
 *       policy's min/max window (RFC&nbsp;7914 §2);</li>
 *   <li>{@code r}, {@code p}, {@code l} are within the policy window;</li>
 *   <li>the salt decodes from base64 with a length inside
 *       {@code sl} window (CWE-20);</li>
 *   <li>the implied memory cost {@code 128 * r * N} bytes does not
 *       overflow a {@code long} (CWE-400 / CWE-770).</li>
 * </ul>
 *
 * <p>{@link #validateStored(Map, Map, Map)} (SB24, since 00.84.30) checks a
 * stored envelope on the verify path with the same rules, except that the
 * lower bound of each parameter is the smaller of the policy's minimum and
 * the absolute floor in {@link ScryptDefaults} (for example
 * {@link ScryptDefaults#ABSOLUTE_MIN_N}). A hash written under the pre-00.75.20
 * default {@code N = 2^15} therefore verifies again under the reference policy
 * and is reported for a rehash.</p>
 */
public final class ScryptParameterValidator implements PasswordHashParameterValidator {

  /** SC043: the block size of every OWASP row. */
  private static final int OWASP_R = 8;

  /** SC043: the OWASP Password Storage Cheat Sheet rows with {@code r=8}, as {@code {N, p}}. */
  private static final int[][] OWASP_ROWS = {
      {131_072, 1}, {65_536, 2}, {32_768, 3}, {16_384, 5}, {8_192, 10}};

  @Override
  public String algorithm() {
    return ScryptParameterNames.ALGORITHM;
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
   * <p>The baseline is the OWASP table, every row with {@code r=8}: {@code N=2^17, p=1},
   * {@code N=2^16, p=2}, {@code N=2^15, p=3}, {@code N=2^14, p=5}, {@code N=2^13, p=10}. A set
   * is reported when {@code r < 8} or when no row with {@code N' <= N} has {@code p' <= p}.</p>
   *
   * @since 00.87.00
   */
  @Override
  public Optional<String> baselineAdvisory(Map<String, String> parameters) {
    Integer n = parseOrNull(parameters.get(ScryptParameterNames.N));
    Integer r = parseOrNull(parameters.get(ScryptParameterNames.R));
    Integer p = parseOrNull(parameters.get(ScryptParameterNames.P));
    if (n == null || r == null || p == null) {
      return Optional.empty();
    }
    if (r < OWASP_R) {
      return Optional.of("scrypt r=" + r + " is below the OWASP baseline r=" + OWASP_R);
    }
    for (int[] row : OWASP_ROWS) {
      if (n >= row[0] && p >= row[1]) {
        return Optional.empty();
      }
    }
    return Optional.of("scrypt N=" + n + ", p=" + p + " is below the OWASP baseline "
        + "(N=2^17 with p=1, down to N=2^13 with p=10)");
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
    int n = requireInt(parameters, ScryptParameterNames.N);
    requireInRange(ScryptParameterNames.N, n, minimum, maximum,
        stored ? ScryptDefaults.ABSOLUTE_MIN_N : null);
    if (n < 2 || (n & (n - 1)) != 0) {
      throw new PasswordHashValidationException(
          "scrypt N must be a power of two greater than 1");
    }

    int r = requireInt(parameters, ScryptParameterNames.R);
    requireInRange(ScryptParameterNames.R, r, minimum, maximum,
        stored ? ScryptDefaults.ABSOLUTE_MIN_R : null);

    int p = requireInt(parameters, ScryptParameterNames.P);
    requireInRange(ScryptParameterNames.P, p, minimum, maximum,
        stored ? ScryptDefaults.ABSOLUTE_MIN_P : null);

    int l = requireInt(parameters, ScryptParameterNames.HASH_LENGTH);
    requireInRange(ScryptParameterNames.HASH_LENGTH, l, minimum, maximum,
        stored ? ScryptDefaults.ABSOLUTE_MIN_HASH_LENGTH : null);

    // Sanity check the implied memory footprint: 128 * r * N bytes.
    long memoryEstimate = 128L * (long) r * (long) n;
    if (memoryEstimate <= 0L) {
      throw new PasswordHashValidationException(
          "scrypt parameter combination overflows the memory cost estimate");
    }

    String saltBase64 = parameters.get(ScryptParameterNames.SALT);
    if (saltBase64 == null || saltBase64.isEmpty()) {
      throw new PasswordHashValidationException(
          "missing scrypt salt parameter");
    }
    int saltLength;
    try {
      saltLength = Base64.getDecoder().decode(saltBase64).length;
    } catch (IllegalArgumentException e) {
      throw new PasswordHashValidationException(
          "scrypt salt parameter is not valid base64");
    }
    requireInRange(ScryptParameterNames.SALT_LENGTH,
        saltLength, minimum, maximum,
        stored ? ScryptDefaults.ABSOLUTE_MIN_SALT_LENGTH : null);
  }

  private static int requireInt(Map<String, String> map, String key) {
    String raw = map.get(key);
    if (raw == null) {
      throw new PasswordHashValidationException(
          "missing scrypt parameter: " + key);
    }
    try {
      return Integer.parseInt(raw);
    } catch (NumberFormatException e) {
      throw new PasswordHashValidationException(
          "scrypt parameter is not an integer: " + key);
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
          "policy is missing bounds for scrypt parameter: " + key);
    }
    if (absoluteFloor != null) {
      min = Math.min(min, absoluteFloor);
    }
    if (value < min) {
      throw new PasswordHashValidationException(
          "scrypt parameter below minimum: " + key);
    }
    if (value > max) {
      throw new PasswordHashValidationException(
          "scrypt parameter above maximum: " + key);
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
          "policy bound for scrypt parameter is not an integer: " + key);
    }
  }
}
