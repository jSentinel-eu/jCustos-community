/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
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
package eu.jsentinel.jcustos.credential.password.calibration;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Reproducible calibration result for a single password-hash algorithm.
 *
 * <p>Operators run the calibrator once for a target verification time
 * (typically 200–500&nbsp;ms) and persist the resulting profile. At
 * startup the policy loads the profile and uses its parameters; the
 * system <em>never</em> calibrates silently on every startup (a quiet
 * recalibration would defeat reproducibility and make rehash decisions
 * non-deterministic, CWE-754).</p>
 *
 * <p><strong>A loaded profile is configuration from a file</strong> (SC036, CWE-732, since
 * 00.87.00): the constructor checks the shape of the record, not whether its parameters are
 * safe. Before a profile's parameters become the defaults of a policy, check them against the
 * bounds of the provider with {@link #requireWithin(Map, Map)} - for PBKDF2
 * {@code Pbkdf2Defaults.minimumParameters()} and {@code maximumParameters()} - or build the
 * policy through {@code DefaultPasswordHashPolicy.builder()} with the reference minimum, which
 * refuses defaults below it (SB24).</p>
 *
 * @param algorithm           canonical algorithm identifier
 * @param providerId          provider that produced the profile
 * @param parameters          calibrated parameter map (defensive copy,
 *                            unmodifiable)
 * @param targetMillis        the runtime the operator asked for
 * @param measuredMillis      the runtime actually achieved with
 *                            {@code parameters} during calibration
 * @param calibratedAt        instant the calibration finished
 */
public record CalibrationProfile(
    String algorithm,
    String providerId,
    Map<String, String> parameters,
    long targetMillis,
    long measuredMillis,
    Instant calibratedAt
) {

  public CalibrationProfile {
    Objects.requireNonNull(algorithm, "algorithm");
    if (algorithm.isBlank()) {
      throw new IllegalArgumentException("algorithm must not be blank");
    }
    Objects.requireNonNull(providerId, "providerId");
    if (providerId.isBlank()) {
      throw new IllegalArgumentException("providerId must not be blank");
    }
    Objects.requireNonNull(parameters, "parameters");
    parameters = Collections.unmodifiableMap(new LinkedHashMap<>(parameters));
    if (targetMillis <= 0L) {
      throw new IllegalArgumentException("targetMillis must be positive");
    }
    if (measuredMillis < 0L) {
      throw new IllegalArgumentException("measuredMillis must be >= 0");
    }
    Objects.requireNonNull(calibratedAt, "calibratedAt");
  }

  /**
   * Checks every parameter of this profile against the given bounds (SC036, CWE-1284). A
   * parameter is compared with the bound of the same name where one is given; a parameter
   * without a bound is not checked, and a bound without a parameter is ignored. Every value
   * and every bound must be a decimal integer - all shipped providers (PBKDF2, bcrypt, scrypt,
   * Argon2id) use integer parameters only.
   *
   * @param minimum the smallest accepted value per parameter name, for example
   *                {@code Pbkdf2Defaults.minimumParameters()}; non-null
   * @param maximum the largest accepted value per parameter name, for example
   *                {@code Pbkdf2Defaults.maximumParameters()}; non-null
   * @return this profile, or a message naming the algorithm, the parameter, its value and the
   *         bound it violates
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public Result<CalibrationProfile, String> requireWithin(
      Map<String, String> minimum, Map<String, String> maximum) {
    Objects.requireNonNull(minimum, "minimum");
    Objects.requireNonNull(maximum, "maximum");
    for (Map.Entry<String, String> parameter : parameters.entrySet()) {
      String name = parameter.getKey();
      Result<Long, String> value = integer(parameter.getValue(),
          "calibration profile parameter " + algorithm + "." + name);
      if (value.isFailure()) {
        return Result.failure(value.fold(ok -> "", reason -> reason));
      }
      long actual = value.getOrThrow();
      Result<CalibrationProfile, String> below = bound(minimum.get(name), name, actual,
          true);
      if (below.isFailure()) {
        return below;
      }
      Result<CalibrationProfile, String> above = bound(maximum.get(name), name, actual,
          false);
      if (above.isFailure()) {
        return above;
      }
    }
    return Result.success(this);
  }

  private Result<CalibrationProfile, String> bound(
      String limit, String name, long actual, boolean lower) {
    if (limit == null) {
      return Result.success(this);
    }
    String what = lower ? "minimum" : "maximum";
    Result<Long, String> parsed = integer(limit, "the " + what + " of " + algorithm + "." + name);
    if (parsed.isFailure()) {
      return Result.failure(parsed.fold(ok -> "", reason -> reason));
    }
    long bound = parsed.getOrThrow();
    if (lower ? actual < bound : actual > bound) {
      return Result.failure("calibration profile parameter " + algorithm + "." + name + "="
          + actual + " is " + (lower ? "below the minimum " : "above the maximum ") + bound);
    }
    return Result.success(this);
  }

  private static Result<Long, String> integer(String text, String what) {
    try {
      return Result.success(Long.parseLong(text));
    } catch (NumberFormatException notAnInteger) {
      return Result.failure(what + " is not an integer");
    }
  }
}
