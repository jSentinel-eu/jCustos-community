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
package eu.jsentinel.jcustos.session;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import static java.util.Objects.requireNonNull;

/**
 * Composite key under which {@link JCustosVersionStore} tracks the
 * current {@link JCustosVersion} of a subject.
 * <p>
 * Tenant-aware: the same {@link SubjectId} can have an independent
 * version per tenant. A role change in one tenant must not invalidate
 * the subject's sessions in another tenant, which is what the planned
 * {@code JCustosVersionCheck} interceptor relies on.
 *
 * <p><strong>The tenant is required (SC057, since 00.87.00; CWE-613, CWE-754).</strong> Until
 * 00.87.00 a {@code null} tenant became {@link TenantId#DEFAULT}. A
 * {@code SubjectIdResolver} that could not determine the tenant of a subject in a multi-tenant
 * installation thereby bound the session to the security version of {@code (DEFAULT, subject)},
 * another account: a password change or a revoked role in the subject's real tenant never ended
 * the session. Pass {@link TenantId#DEFAULT} explicitly where it is meant.
 *
 * @param tenant    tenant scope; non-null (since 00.87.00)
 * @param subjectId subject identifier; non-null
 */
@ExperimentalJCustosApi
public record JCustosVersionKey(TenantId tenant, SubjectId subjectId) {

  /**
   * Validates the record components.
   *
   * @param tenant    tenant scope; non-null
   * @param subjectId non-null subject id
   * @throws NullPointerException when {@code tenant} or {@code subjectId} is {@code null}
   */
  public JCustosVersionKey {
    // SC057 (decision SC057-D1): an unresolved tenant is no licence to use DEFAULT's version
    requireNonNull(tenant, "tenant must not be null");
    requireNonNull(subjectId, "subjectId must not be null");
  }
}
