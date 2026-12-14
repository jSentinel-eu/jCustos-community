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
import eu.jsentinel.jcustos.session.SessionId;

import java.util.Objects;

/**
 * Who resets a TOTP credential and why (TOTP concept A.5 of 00.86.00; the TOTP counterpart of the
 * {@code AdminAction} sketched in Architecture 4.5).
 *
 * @param actorTenant  the administrator's tenant; non-null
 * @param actor        the administrator; non-null
 * @param reason       the justification, recorded in the audit trail; non-blank
 * @param actorSession the administrator's session, which must hold a fresh proof; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record TotpAdminAction(TenantId actorTenant, SubjectId actor, String reason,
                              SessionId actorSession) {

  /** Validates the components. */
  public TotpAdminAction {
    Objects.requireNonNull(actorTenant, "actorTenant");
    Objects.requireNonNull(actor, "actor");
    Objects.requireNonNull(reason, "reason");
    if (reason.isBlank()) {
      throw new IllegalArgumentException("an administrative reset needs a reason");
    }
    Objects.requireNonNull(actorSession, "actorSession");
  }
}
