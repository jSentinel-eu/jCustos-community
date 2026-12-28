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

import java.util.Map;
import java.util.Optional;

/**
 * Algorithm-specific validator for a {@code parameters} map carried by a
 * password-hash envelope.
 *
 * <p>Phase 1a ships only the PBKDF2 implementation. Modern profile
 * algorithms (Argon2id, bcrypt, scrypt) plug their validators in through
 * the same SPI from the optional {@code security-crypto-bc} module.</p>
 *
 * <p>Validators must complete in O(parameters) time and must not run any
 * KDF, decode arbitrary user input or call out to providers. They are
 * the cheap gate that runs <em>before</em> the expensive hashing step.</p>
 *
 * <p><strong>Two modes (SB24, CWE-703, CWE-440, since 00.84.30).</strong>
 * {@link #validate(Map, Map, Map)} is the strict check: every parameter lies
 * inside the policy's window. {@link #validateStored(Map, Map, Map)} is the
 * check for a <em>stored</em> envelope on the verify path: it keeps the upper
 * bounds and the structural rules, but a cost parameter below the policy's
 * minimum is accepted as long as it is not below the absolute floor of the
 * primitive &mdash; the envelope then verifies and is reported for a rehash.
 * Until 00.84.30 the verify path applied the strict check, so raising a
 * minimum locked every account whose hash was written under the old one out
 * with the answer &quot;wrong password&quot;.</p>
 */
public interface PasswordHashParameterValidator {

  /**
   * Algorithm identifier this validator handles, matched verbatim against
   * the {@code alg} field of the envelope.
   */
  String algorithm();

  /**
   * Validates the supplied parameter map against the active policy
   * bounds.
   *
   * @param parameters parameters as parsed from the envelope
   * @param minimum    lower bound from the active policy
   * @param maximum    upper bound from the active policy
   * @throws PasswordHashValidationException on the first violation
   */
  void validate(
      Map<String, String> parameters,
      Map<String, String> minimum,
      Map<String, String> maximum);

  /**
   * Validates the parameter map of a <em>stored</em> envelope before it is
   * verified (SB24).
   *
   * <p>Implementations keep the upper bounds (CWE-400, CWE-770), the
   * structural rules (required parameters, integer syntax, salt encoding and
   * the like) and an absolute floor of the primitive as hard rejections, but
   * do not enforce the policy's minimum for cost parameters: a hash written
   * under a weaker, older policy must still verify so that it can be
   * rehashed. The lower bound a stored envelope must reach is the smaller of
   * the policy's minimum and the primitive's absolute floor, so this check is
   * never stricter than {@link #validate(Map, Map, Map)}.</p>
   *
   * <p>The default delegates to {@link #validate(Map, Map, Map)}, so a
   * validator written before 00.84.30 keeps its behaviour. The validators
   * shipped with jCustos override it.</p>
   *
   * @param parameters parameters as parsed from the envelope
   * @param minimum    lower bound from the active policy
   * @param maximum    upper bound from the active policy
   * @throws PasswordHashValidationException on the first violation
   * @since 00.84.30
   */
  @ExperimentalJCustosApi
  default void validateStored(
      Map<String, String> parameters,
      Map<String, String> minimum,
      Map<String, String> maximum) {
    validate(parameters, minimum, maximum);
  }

  /**
   * Whether a parameter set lies below the OWASP Password Storage Cheat Sheet baseline of the
   * primitive, whatever the policy's own bounds (SC043, CWE-916, since 00.87.00).
   *
   * <p>The policy bounds are set by the operator; an operator who lowers the defaults and the
   * minimum together stays inside the policy and below OWASP. The pipeline asks this method for
   * the defaults of the preferred algorithm when it is built and logs the answer as the WARN line
   * {@code credential/kdf-below-owasp-baseline}; it never refuses the start for it. The answer
   * is a short text without secrets that names the parameters and the baseline.</p>
   *
   * <p>The default answers empty, so a validator written before 00.87.00 keeps its behaviour;
   * the validators shipped with jCustos override it. A parameter that is missing or not an
   * integer is no advisory - {@link #validate(Map, Map, Map)} refuses such a set.</p>
   *
   * @param parameters the parameters to judge, typically the policy's defaults
   * @return the advisory, or empty when the parameters reach the baseline
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  default Optional<String> baselineAdvisory(Map<String, String> parameters) {
    return Optional.empty();
  }
}
