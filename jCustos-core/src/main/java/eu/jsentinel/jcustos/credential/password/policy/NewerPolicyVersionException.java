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

/**
 * Thrown by {@link DefaultPasswordHashValidator} when a stored envelope
 * carries a policy version newer than the active policy's and the policy
 * refuses such envelopes, which is the default
 * ({@link PasswordHashPolicy#rejectNewerPolicyVersions()}, SB25, CWE-693,
 * CWE-703).
 *
 * <p>A separate type so that the pipeline can report the refusal as
 * {@code VERIFICATION_FAILED_NEWER_POLICY_VERSION} and log both versions,
 * instead of folding it into {@code VERIFICATION_FAILED_INVALID_PARAMETERS},
 * which looked exactly like a wrong password or a damaged hash. The public
 * outcome stays {@code INVALID_CREDENTIALS}. The message carries the two
 * version numbers only, never envelope payloads.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class NewerPolicyVersionException extends PasswordHashValidationException {

  private final int envelopePolicyVersion;
  private final int activePolicyVersion;

  /**
   * @param envelopePolicyVersion the policy version stored in the envelope
   * @param activePolicyVersion   the version of the policy that refused it
   */
  public NewerPolicyVersionException(int envelopePolicyVersion, int activePolicyVersion) {
    super("envelope policy version " + envelopePolicyVersion
        + " is newer than the active policy version " + activePolicyVersion);
    this.envelopePolicyVersion = envelopePolicyVersion;
    this.activePolicyVersion = activePolicyVersion;
  }

  /**
   * @return the policy version stored in the refused envelope
   */
  public int envelopePolicyVersion() {
    return envelopePolicyVersion;
  }

  /**
   * @return the version of the active policy that refused the envelope
   */
  public int activePolicyVersion() {
    return activePolicyVersion;
  }
}
