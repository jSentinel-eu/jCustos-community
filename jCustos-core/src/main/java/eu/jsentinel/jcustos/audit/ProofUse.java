/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

/**
 * What a security-key or TOTP proof was given for, as recorded by the
 * {@link MultiFactorAuditEvent} records.
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public enum ProofUse {
  /** After the password, as the second factor of a sign-in. */
  SECOND_FACTOR,
  /** As the only factor of a sign-in (discoverable credential); security keys only. */
  PASSWORDLESS,
  /** As a fresh proof in a running session (step-up). */
  STEP_UP
}
