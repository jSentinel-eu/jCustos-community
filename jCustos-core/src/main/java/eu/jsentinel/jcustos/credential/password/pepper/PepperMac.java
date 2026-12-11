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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * Computes the pepper tag {@code HMAC-SHA-256(key, input)} for one key, wherever that key is
 * kept. A {@link PepperReference} carries one instead of key bytes, and {@link PepperApplicator}
 * calls it; the key never leaves its source, for example a PKCS#11 token that computes
 * {@code CKM_SHA256_HMAC} itself.
 *
 * <p>Implementations must be safe for concurrent use, must not retain or log {@code input},
 * and return a fresh array that the caller owns and zeroes.</p>
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
@FunctionalInterface
public interface PepperMac {

  /**
   * @param input the KDF output to tag; not modified and not retained
   * @return the 32-byte tag, or why it could not be computed; {@link PepperApplicator} refuses a
   *         tag of any other length than
   *         {@link PepperApplicator#TAG_BYTES} and treats it as a refused key (since 00.85.00)
   */
  Result<byte[], PepperMacFailure> mac(byte[] input);
}
