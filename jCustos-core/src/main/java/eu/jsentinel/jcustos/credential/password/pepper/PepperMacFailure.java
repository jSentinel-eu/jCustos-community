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
 * Why a pepper source could not compute a tag (see {@link PepperService#mac(String, byte[])}).
 * None of the values says anything about the key material.
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public enum PepperMacFailure {

  /**
   * The source holds no usable key under the key id: unknown, wiped, or shorter than
   * {@link PepperReference#MIN_KEY_BYTES} bytes. The pipeline answers it like a wrong
   * password, after a dummy KDF run ({@code VERIFICATION_FAILED_UNKNOWN_PEPPER_KEY}).
   */
  UNKNOWN_KEY,

  /**
   * The source holds the key, but the HMAC engine refused it, for example a key of the wrong
   * type. A configuration fault that a retry does not cure; the provider reports it as a
   * provider error.
   */
  KEY_REJECTED,

  /**
   * The source could not compute the tag at this moment: the token is unreachable, removed,
   * logged out or its session is gone. Nothing was evaluated, so the pipeline fails closed with
   * {@code TEMPORARILY_UNAVAILABLE} on verification and {@link PepperUnavailableException} on
   * hashing; it never answers "wrong password" and never "verified".
   */
  UNAVAILABLE
}
