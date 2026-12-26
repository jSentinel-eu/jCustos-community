/*-
 * #%L
 * Security Core
 * $Id:$
 * $HeadURL:$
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

package eu.jsentinel.jcustos.credential.password;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Concrete reason that causes a stored credential to be flagged for
 * transparent rehashing on the next successful verification.
 *
 * <p>The reasons are deliberately mutually exclusive at decision time:
 * the active policy reading produces exactly one dominant reason per
 * credential. The corresponding policy and provider types are introduced
 * in later Phase-1a prompts.</p>
 *
 * <p>Since 00.87.00 the enum has the constant {@link #INPUT_NOT_NORMALISED};
 * an exhaustive {@code switch} over it needs a branch for it.</p>
 */
public enum RehashReason {
  ALGORITHM_DEPRECATED,
  PROVIDER_DEPRECATED,
  POLICY_VERSION_OUTDATED,
  PARAMETERS_OUTDATED,
  PEPPER_KEY_ROTATED,
  FORMAT_VERSION_OUTDATED,
  /**
   * The stored hash was derived from the password as it was entered, not from
   * its Unicode normalisation: it verified only in the form as entered. Every
   * hash written before 00.87.00 is such a hash when the password has more than
   * one Unicode spelling; ASCII passwords are not affected. Reported once by
   * {@link DefaultPasswordHashingService#needsRehash(String)} right after such a
   * verification, so that the caller rewrites the hash from the normalised form
   * (SL045, decision SL045-D2, CWE-176).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  INPUT_NOT_NORMALISED
}
