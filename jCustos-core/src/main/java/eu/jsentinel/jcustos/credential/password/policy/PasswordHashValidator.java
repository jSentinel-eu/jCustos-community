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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.credential.password.envelope.PasswordHashEnvelope;

/**
 * Validates a parsed envelope against the active policy <em>before</em>
 * a KDF is executed. The validator is the budget gate: it rejects
 * malformed or out-of-bound parameters cheaply so that no expensive
 * provider runs against unbounded input.
 */
public interface PasswordHashValidator {

  /**
   * @throws PasswordHashValidationException on the first policy
   *                                          violation
   */
  ValidatedPasswordHash validate(
      PasswordHashEnvelope envelope,
      PasswordHashPolicy policy);

  /**
   * Whether the parameters of an envelope reach the policy's minimum
   * &mdash; the bound for newly written hashes (SB24).
   *
   * <p>{@link #validate(PasswordHashEnvelope, PasswordHashPolicy)} accepts a
   * stored envelope below that minimum, down to the primitive's absolute
   * floor, unless {@link PasswordHashPolicy#rejectBelowMinimumOnVerify()} is
   * set. The pipeline asks this method after a successful verification to
   * report such an envelope ({@code VERIFICATION_SUCCEEDED_BELOW_MINIMUM})
   * and to require its rehash.</p>
   *
   * <p>The default answers {@code true}: a validator written before
   * 00.84.30 enforces the minimum in {@code validate} already.</p>
   *
   * @param envelope an envelope that passed {@code validate}
   * @param policy   the active policy
   * @return {@code false} if a parameter falls below the policy's minimum
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default boolean meetsPolicyMinimum(
      PasswordHashEnvelope envelope,
      PasswordHashPolicy policy) {
    return true;
  }

  /**
   * Whether the defaults of the policy's preferred algorithm lie below the OWASP baseline of
   * that primitive (SC043, since 00.87.00) - see
   * {@link PasswordHashParameterValidator#baselineAdvisory(java.util.Map)}. The pipeline logs a
   * present answer as {@code credential/kdf-below-owasp-baseline} when it is built.
   *
   * <p>The default answers empty: a validator written before 00.87.00 reports nothing.</p>
   *
   * @param policy the active policy
   * @return the advisory, or empty
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default java.util.Optional<String> baselineAdvisory(PasswordHashPolicy policy) {
    return java.util.Optional.empty();
  }
}
