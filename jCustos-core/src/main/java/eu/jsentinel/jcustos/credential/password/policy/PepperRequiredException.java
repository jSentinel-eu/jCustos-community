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
 * Thrown by {@link DefaultPasswordHashValidator} when a stored envelope carries
 * no pepper key id although the active policy requires a pepper
 * ({@link PasswordHashPolicy#pepperRequired()}, SL051, CWE-757, CWE-345).
 *
 * <p>A separate type so that the pipeline can report the refusal as
 * {@code VERIFICATION_FAILED_PEPPER_REQUIRED}. The public outcome stays
 * {@code INVALID_CREDENTIALS}, and the dummy KDF runs as for every other refusal.
 * Without the setting, which is the default, a hash without a pepper still
 * verifies and is reported for a rehash, so a store can be migrated to a pepper
 * first and the setting switched on afterwards.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class PepperRequiredException extends PasswordHashValidationException {

  /** Creates the exception with its fixed, structural message. */
  public PepperRequiredException() {
    super("envelope carries no pepper although the active policy requires one");
  }
}
