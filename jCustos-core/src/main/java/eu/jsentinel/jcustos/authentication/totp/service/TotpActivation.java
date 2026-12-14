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

import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;

/**
 * A confirmed TOTP enrolment: the credential is active (TOTP concept A.4 of 00.86.00).
 *
 * @param tenant           the account's tenant; non-null
 * @param subject          the account; non-null
 * @param credentialId     the id of the activated credential; non-null
 * @param replacedExisting whether an older TOTP credential of the account was replaced
 * @param activatedAt      when the credential was activated; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpActivation(TenantId tenant, SubjectId subject, TotpCredentialId credentialId,
                             boolean replacedExisting, Instant activatedAt) {

  /** Validates the components. */
  public TotpActivation {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(credentialId, "credentialId");
    Objects.requireNonNull(activatedAt, "activatedAt");
  }
}
