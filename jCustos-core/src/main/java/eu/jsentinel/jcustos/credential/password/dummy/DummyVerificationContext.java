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
package eu.jsentinel.jcustos.credential.password.dummy;

/**
 * Why the verification pipeline took the dummy KDF path.
 *
 * <p>Carried internally so audit sinks can differentiate the
 * enumeration-resistant failures, but never surfaced through the public
 * response (CWE-203).</p>
 */
public enum DummyVerificationContext {
  UNKNOWN_USER,
  ENVELOPE_DECODE_ERROR,
  ENVELOPE_VALIDATION_ERROR,
  PROVIDER_MISSING,
  PEPPER_KEY_UNKNOWN,

  /**
   * No longer used; superseded by the verification time floor
   * ({@code eu.jsentinel.jcustos.credential.password.VerificationCostFloor}).
   *
   * <p>From 00.82.00 to 00.84.20 the pipeline ran an extra dummy KDF with this
   * context after verifying a hash on a non-preferred algorithm or provider.
   * That added a full KDF round instead of evening the cost out, so unmigrated
   * accounts stayed distinguishable by their response time, and hashes on
   * older parameters of the preferred algorithm were not covered at all
   * (SB18, CWE-208). The pipeline no longer passes this context.</p>
   *
   * @since 00.82.00
   * @deprecated since 00.84.30, superseded by the verification time floor;
   *             will be removed
   */
  @Deprecated(since = "00.84.30", forRemoval = true)
  NON_PREFERRED_ALGORITHM_COST_FLOOR,

  /**
   * The stored hash carries no pepper although the policy requires one, or
   * names a pepper key the policy does not accept (SL051, CWE-757). The
   * refusal runs the dummy KDF like every other one.
   *
   * @since 00.87.00
   */
  PEPPER_NOT_ACCEPTED
}
