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
import java.util.Optional;

/**
 * What the administration shows of one account (Architecture-WebAuthn 4.5, 7.1): its keys and
 * standing against the rule - as the holder sees them on the account page - and whether an
 * enrolment link is open.
 *
 * @param tenant                 the account's tenant; non-null
 * @param subject                the account; non-null
 * @param keys                   the keys, rule and status; non-null
 * @param enrolmentLinkExpiresAt the expiry of the newest open enrolment link, or empty when
 *                               none is open; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record AccountKeyOverview(TenantId tenant, SubjectId subject, AccountKeys keys,
                                 Optional<Instant> enrolmentLinkExpiresAt) {

  /** Validates the components. */
  public AccountKeyOverview {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(keys, "keys must not be null");
    Objects.requireNonNull(enrolmentLinkExpiresAt, "enrolmentLinkExpiresAt must not be null");
  }
}
