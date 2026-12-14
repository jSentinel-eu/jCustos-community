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
package eu.jsentinel.jcustos.credential.webauthn.account;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;

/**
 * The outcome of {@link SecurityKeyAdministration#resetKeys} (Architecture-WebAuthn 5.8): how
 * many keys and recovery codes were withdrawn, and the enrolment link the holder registers new
 * keys with.
 *
 * @param tenant               the account's tenant; non-null
 * @param subject              the account; non-null
 * @param removedKeys          how many keys were removed; at least 0
 * @param retiredRecoveryCodes how many open recovery codes were retired; at least 0
 * @param link                 the enrolment link, shown once to the administrator; non-null
 * @param at                   when the reset took place; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record KeysReset(TenantId tenant, SubjectId subject, int removedKeys,
                        int retiredRecoveryCodes, EnrolmentLink link, Instant at) {

  /** Validates the components. */
  public KeysReset {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    if (removedKeys < 0 || retiredRecoveryCodes < 0) {
      throw new IllegalArgumentException("the counts must not be negative");
    }
    Objects.requireNonNull(link, "link must not be null");
    Objects.requireNonNull(at, "at must not be null");
  }
}
