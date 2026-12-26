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
 * provider that the active policy does not list in
 * {@link PasswordHashPolicy#acceptableProviderIds()} (SL030, CWE-684, CWE-1059).
 *
 * <p>A separate type so that the pipeline can report the refusal as
 * {@code VERIFICATION_FAILED_PROVIDER_NOT_ACCEPTED} instead of folding it into
 * {@code VERIFICATION_FAILED_INVALID_PARAMETERS}. The public outcome stays
 * {@code INVALID_CREDENTIALS}, and the dummy KDF runs as for every other refusal.
 * Until 00.86.00 the set of acceptable providers had no effect on verification:
 * every registered provider verified every envelope that named it. The message
 * is structural and never carries the provider id or any other envelope
 * payload.</p>
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class ProviderNotAcceptedException extends PasswordHashValidationException {

  /** Creates the exception with its fixed, structural message. */
  public ProviderNotAcceptedException() {
    super("provider is not acceptable under the active policy");
  }
}
