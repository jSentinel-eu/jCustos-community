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
 * Thrown by {@link DefaultPasswordHashValidator} when a stored envelope names a
 * pepper key id that the active policy does not list in a non-empty
 * {@link PasswordHashPolicy#acceptedPepperKeyIds()} (SL051, CWE-757).
 *
 * <p>A separate type so that the pipeline can report the refusal as
 * {@code VERIFICATION_FAILED_PEPPER_KEY_NOT_ACCEPTED}: a retired key can be
 * refused this way without deleting it from the pepper source. The public
 * outcome stays {@code INVALID_CREDENTIALS}, and the dummy KDF runs as for every
 * other refusal. The message never carries the key id.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class PepperKeyNotAcceptedException extends PasswordHashValidationException {

  /** Creates the exception with its fixed, structural message. */
  public PepperKeyNotAcceptedException() {
    super("pepper key is not acceptable under the active policy");
  }
}
