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
package eu.jsentinel.jcustos.admin.emergency;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.logout.SubjectId;

import java.time.Instant;
import java.util.Objects;

/**
 * What a successful emergency command hands out, exactly once (00.86.00, S12): the
 * single-use enrolment link for the named administrator and the PUK that replaces the one
 * just used.
 *
 * <p>The caller shows both and then calls {@link #destroy()}. {@link #toString()} shows
 * neither (CWE-532); the selector of the link is not secret.</p>
 *
 * @param tenant    the tenant; non-null
 * @param subject   the administrator the link registers keys for; non-null
 * @param linkToken the plain link token; non-null
 * @param selector  the non-secret selector of the link, as audited; non-blank
 * @param expiresAt when the link expires; non-null
 * @param nextPuk   the successor of the used PUK; non-null
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public record EmergencyGrant(TenantId tenant, SubjectId subject, SecretValue linkToken,
                             String selector, Instant expiresAt, IssuedPuk nextPuk) {

  /** Validates the components. */
  public EmergencyGrant {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(linkToken, "linkToken must not be null");
    Objects.requireNonNull(selector, "selector must not be null");
    Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    Objects.requireNonNull(nextPuk, "nextPuk must not be null");
  }

  /** Overwrites the link token and the next PUK in memory. */
  public void destroy() {
    linkToken.destroy();
    nextPuk.destroy();
  }

  /**
   * Masks the link token and the PUK (CWE-532).
   *
   * @return a description without secrets
   */
  @Override
  public String toString() {
    return "EmergencyGrant[tenant=" + tenant.value() + ", subject=" + subject.value()
        + ", linkToken=***, selector=" + selector + ", expiresAt=" + expiresAt + ", nextPuk="
        + nextPuk + "]";
  }
}
