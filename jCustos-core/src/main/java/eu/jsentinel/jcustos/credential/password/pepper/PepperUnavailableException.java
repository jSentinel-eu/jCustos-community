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
package eu.jsentinel.jcustos.credential.password.pepper;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Thrown when the pepper source cannot compute a tag at this moment
 * ({@link PepperMacFailure#UNAVAILABLE}), typically because a PKCS#11 token is unreachable.
 *
 * <p>{@code PasswordHashingService.hash(...)} throws it instead of producing an unpeppered or
 * otherwise weaker hash; {@code PasswordChangeService} answers it with
 * {@code VerificationUnavailable}. Verification never throws it: the pipeline returns
 * {@code TEMPORARILY_UNAVAILABLE} with the internal event
 * {@code VERIFICATION_FAILED_PEPPER_UNAVAILABLE} instead. {@link PepperApplicator} throws it out
 * of a provider; a provider must let it pass rather than turn it into a provider error.</p>
 *
 * <p>The message is fixed and names neither the key, nor the token, nor the account.</p>
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public final class PepperUnavailableException extends RuntimeException {

  /** Creates the exception with its fixed, non-revealing message. */
  public PepperUnavailableException() {
    super("the pepper source cannot compute the pepper tag at the moment");
  }
}
