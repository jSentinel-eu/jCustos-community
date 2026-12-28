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

import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import eu.jsentinel.jcustos.credential.password.policy.PasswordHashPolicy;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Reference parameters for the Phase-1b Argon2id password hashing path.
 *
 * <p>Defaults follow OWASP 2023 / RFC&nbsp;9106 guidance for
 * interactive logins:</p>
 * <ul>
 *   <li>{@code t} = 3 iterations</li>
 *   <li>{@code m} = 65&nbsp;536 KiB (64&nbsp;MiB)</li>
 *   <li>{@code p} = 1 lane</li>
 *   <li>{@code l} = 32-byte derived key</li>
 *   <li>16-byte random salt</li>
 * </ul>
 *
 * <p>Upper bounds are deliberately tight on memory (max 1&nbsp;GiB) so
 * a single verification cannot exhaust process memory (CWE-400 /
 * CWE-770).</p>
 */
public final class Argon2idDefaults {

  public static final int DEFAULT_ITERATIONS = 3;
  public static final int DEFAULT_MEMORY_KIB = 65_536;
  public static final int DEFAULT_PARALLELISM = 1;
  public static final int DEFAULT_HASH_LENGTH = 32;
  public static final int DEFAULT_SALT_LENGTH = 16;

  // SC043 (00.87.00, CWE-916): MIN_ITERATIONS and MIN_MEMORY_KIB together form
  // the OWASP Password Storage Cheat Sheet row m=19456 KiB (19 MiB), t=2, p=1.
  // Until 00.87.00 the floor was t=1, so t=1 with 19 MiB - below every OWASP
  // row - passed; the row t=1 needs m=47104 KiB. Single limits cannot express
  // the trade-off table, so the floor is the 19 MiB row and the t=1 row is
  // refused by the shipped minimum as well (SC043-D1); lower the minimum map
  // deliberately to use it.
  public static final int MIN_ITERATIONS = 2;
  public static final int MAX_ITERATIONS = 10;
  // R044: OWASP Password Storage Cheat Sheet minimum for Argon2id interactive
  // logins is m=19456 KiB (19 MiB) with t=2, p=1. The previous 8 MiB floor was
  // below that. The DEFAULT_MEMORY_KIB (64 MiB) already exceeds it. The MIN_*
  // values bound newly written hashes. Since 00.84.30 (SB24) a stored hash
  // below them still verifies, down to the ABSOLUTE_MIN_* floors below, and is
  // reported for a rehash on that successful verify; from 00.75.20 to 00.84.20
  // the verify path rejected it as a wrong password instead.
  public static final int MIN_MEMORY_KIB = 19_456;    // 19 MiB (OWASP minimum)
  public static final int MAX_MEMORY_KIB = 1_048_576; //  1 GiB
  public static final int MIN_PARALLELISM = 1;
  public static final int MAX_PARALLELISM = 8;
  public static final int MIN_HASH_LENGTH = 16;
  public static final int MAX_HASH_LENGTH = 64;
  public static final int MIN_SALT_LENGTH = 12;
  public static final int MAX_SALT_LENGTH = 64;

  /**
   * Absolute floor of the time cost {@code t} for a stored hash, whatever
   * the policy's minimum (SB24).
   *
   * @since 00.84.30
   */
  public static final int ABSOLUTE_MIN_ITERATIONS = 1;

  /**
   * Absolute floor of the memory cost in KiB per lane for a stored hash
   * (SB24): RFC&nbsp;9106 requires {@code m >= 8 * p}, so the floor of
   * {@code m} is this value times the envelope's parallelism.
   *
   * @since 00.84.30
   */
  public static final int ABSOLUTE_MIN_MEMORY_KIB_PER_LANE = 8;

  /**
   * Absolute floor of the parallelism {@code p} for a stored hash (SB24).
   *
   * @since 00.84.30
   */
  public static final int ABSOLUTE_MIN_PARALLELISM = 1;

  /**
   * Absolute floor of the derived-key length in bytes for a stored hash
   * (SB24).
   *
   * @since 00.84.30
   */
  public static final int ABSOLUTE_MIN_HASH_LENGTH = 16;

  /**
   * Absolute floor of the salt length in bytes for a stored hash (SB24).
   *
   * @since 00.84.30
   */
  public static final int ABSOLUTE_MIN_SALT_LENGTH = 8;

  private Argon2idDefaults() { }

  public static Map<String, String> defaultParameters() {
    Map<String, String> m = new LinkedHashMap<>();
    m.put(Argon2idParameterNames.ITERATIONS, Integer.toString(DEFAULT_ITERATIONS));
    m.put(Argon2idParameterNames.MEMORY_KIB, Integer.toString(DEFAULT_MEMORY_KIB));
    m.put(Argon2idParameterNames.PARALLELISM, Integer.toString(DEFAULT_PARALLELISM));
    m.put(Argon2idParameterNames.HASH_LENGTH, Integer.toString(DEFAULT_HASH_LENGTH));
    return m;
  }

  public static Map<String, String> minimumParameters() {
    Map<String, String> m = new LinkedHashMap<>();
    m.put(Argon2idParameterNames.ITERATIONS, Integer.toString(MIN_ITERATIONS));
    m.put(Argon2idParameterNames.MEMORY_KIB, Integer.toString(MIN_MEMORY_KIB));
    m.put(Argon2idParameterNames.PARALLELISM, Integer.toString(MIN_PARALLELISM));
    m.put(Argon2idParameterNames.HASH_LENGTH, Integer.toString(MIN_HASH_LENGTH));
    m.put(Argon2idParameterNames.SALT_LENGTH, Integer.toString(MIN_SALT_LENGTH));
    return m;
  }

  public static Map<String, String> maximumParameters() {
    Map<String, String> m = new LinkedHashMap<>();
    m.put(Argon2idParameterNames.ITERATIONS, Integer.toString(MAX_ITERATIONS));
    m.put(Argon2idParameterNames.MEMORY_KIB, Integer.toString(MAX_MEMORY_KIB));
    m.put(Argon2idParameterNames.PARALLELISM, Integer.toString(MAX_PARALLELISM));
    m.put(Argon2idParameterNames.HASH_LENGTH, Integer.toString(MAX_HASH_LENGTH));
    m.put(Argon2idParameterNames.SALT_LENGTH, Integer.toString(MAX_SALT_LENGTH));
    return m;
  }

  /**
   * Single-algorithm reference policy that emits Argon2id envelopes
   * under the Phase-1b defaults.
   */
  public static PasswordHashPolicy referencePolicy() {
    return DefaultPasswordHashPolicy.builder()
        .policyVersion(1)
        .preferredAlgorithm(Argon2idParameterNames.ALGORITHM)
        .preferredProviderId(Argon2idParameterNames.PROVIDER_ID)
        .defaultParameters(Argon2idParameterNames.ALGORITHM, defaultParameters())
        .minimumParameters(Argon2idParameterNames.ALGORITHM, minimumParameters())
        .maximumParameters(Argon2idParameterNames.ALGORITHM, maximumParameters())
        .build();
  }
}
