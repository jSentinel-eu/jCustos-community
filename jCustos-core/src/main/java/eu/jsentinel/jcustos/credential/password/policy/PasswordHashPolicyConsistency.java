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
package eu.jsentinel.jcustos.credential.password.policy;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.util.Map;
import java.util.Objects;
import java.util.OptionalInt;

/**
 * Checks that a {@link PasswordHashPolicy} can verify the hashes it writes
 * (SB24, CWE-703, since 00.84.30).
 *
 * <p>Every integer default parameter of the preferred algorithm that the
 * policy also bounds must lie inside its minimum and maximum. A policy whose
 * Argon2id default is {@code m = 16384} KiB under a minimum of
 * {@code 19456} KiB used to write hashes without complaint that the same
 * pipeline then rejected on verify. The check is structural and cheap: it
 * compares the maps, it does not run a KDF and does not need the
 * algorithm's parameter validator; parameters that are not integers, or that
 * have no bound, are left to that validator.</p>
 *
 * <p>{@link DefaultPasswordHashPolicy} runs it when it is built, and
 * {@code DefaultPasswordHashingService} runs it at construction for every
 * other {@link PasswordHashPolicy} implementation.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class PasswordHashPolicyConsistency {

  private PasswordHashPolicyConsistency() { }

  /**
   * Checks the defaults of the preferred algorithm against its bounds.
   *
   * @param policy the policy to check; non-null
   * @return the policy when its defaults lie inside the bounds; otherwise a
   *         failure naming the algorithm, the parameter, its default and the
   *         violated bound (no secret: parameters are public configuration)
   */
  public static Result<PasswordHashPolicy, String> check(PasswordHashPolicy policy) {
    Objects.requireNonNull(policy, "policy");
    String algorithm = policy.preferredAlgorithm();
    Map<String, String> defaults;
    Map<String, String> minimum;
    Map<String, String> maximum;
    try {
      defaults = policy.defaultParameters(algorithm);
      minimum = policy.minimumParameters(algorithm);
      maximum = policy.maximumParameters(algorithm);
    } catch (PasswordHashValidationException missing) {
      return Result.failure("password-hash policy names no defaults or bounds for its"
          + " preferred algorithm " + algorithm);
    }
    for (Map.Entry<String, String> entry : defaults.entrySet()) {
      OptionalInt parsed = parseInt(entry.getValue());
      if (parsed.isEmpty()) {
        continue;
      }
      int value = parsed.getAsInt();
      String key = entry.getKey();
      OptionalInt min = parseInt(minimum.get(key));
      if (min.isPresent() && value < min.getAsInt()) {
        return Result.failure("password-hash policy default " + algorithm + "." + key
            + "=" + value + " is below its own minimum " + min.getAsInt()
            + "; hashes written with it could not be verified");
      }
      OptionalInt max = parseInt(maximum.get(key));
      if (max.isPresent() && value > max.getAsInt()) {
        return Result.failure("password-hash policy default " + algorithm + "." + key
            + "=" + value + " is above its own maximum " + max.getAsInt()
            + "; hashes written with it could not be verified");
      }
    }
    return Result.success(policy);
  }

  /**
   * The integer {@code raw} stands for; empty when it is absent or not an integer, since such a
   * parameter is left to the algorithm's validator (see the class documentation).
   */
  private static OptionalInt parseInt(String raw) {
    if (raw == null) {
      return OptionalInt.empty();
    }
    try {
      return OptionalInt.of(Integer.parseInt(raw.trim()));
    } catch (NumberFormatException notAnInteger) {
      return OptionalInt.empty();
    }
  }
}
