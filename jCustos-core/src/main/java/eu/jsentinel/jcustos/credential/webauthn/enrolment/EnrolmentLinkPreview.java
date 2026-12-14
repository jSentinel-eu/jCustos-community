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
package eu.jsentinel.jcustos.credential.webauthn.enrolment;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.EnrolmentLinkPurpose;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;

/**
 * What the page behind an enrolment link shows before it is redeemed
 * ({@link EnrolmentLinkRedemption#inspect}): the account, why the link was issued, until when it
 * works, and whether the account's password is asked for together with it.
 *
 * @param tenant           the account's tenant; non-null
 * @param subject          the account; non-null
 * @param purpose          why the link was issued; non-null
 * @param expiresAt        when the link stops working; non-null
 * @param passwordRequired whether the redemption needs the account's password (open point 10)
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EnrolmentLinkPreview(TenantId tenant, SubjectId subject,
                                   EnrolmentLinkPurpose purpose, Instant expiresAt,
                                   boolean passwordRequired) {

  /** Validates the components. */
  public EnrolmentLinkPreview {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(purpose, "purpose must not be null");
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
  }
}
