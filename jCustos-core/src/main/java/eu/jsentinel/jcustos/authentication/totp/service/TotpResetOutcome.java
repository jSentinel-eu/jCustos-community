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
package eu.jsentinel.jcustos.authentication.totp.service;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;

/**
 * The result of an administrative TOTP reset (TOTP concept A.5 of 00.86.00).
 *
 * @param tenant              the account's tenant; non-null
 * @param subject             the account; non-null
 * @param credentialRemoved   whether an active credential was removed
 * @param enrolmentsRetired   how many pending enrolments were retired; not negative
 * @param at                  when the reset took place; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpResetOutcome(TenantId tenant, SubjectId subject, boolean credentialRemoved,
                               int enrolmentsRetired, Instant at) {

  /** Validates the components. */
  public TotpResetOutcome {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    if (enrolmentsRetired < 0) {
      throw new IllegalArgumentException("enrolmentsRetired must not be negative");
    }
    Objects.requireNonNull(at, "at");
  }
}
