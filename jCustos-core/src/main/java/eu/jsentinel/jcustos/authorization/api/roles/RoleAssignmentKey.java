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
package eu.jsentinel.jcustos.authorization.api.roles;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;

import static java.util.Objects.requireNonNull;

/**
 * Composite key under which {@link RoleAssignmentStore} tracks the
 * set of roles assigned to a subject.
 * <p>
 * Tenant-aware so the same {@link SubjectId} can carry different
 * roles in different tenants — typical in B2B/multi-tenant SaaS
 * deployments where a user invited into multiple workspaces has a
 * different role per workspace.
 *
 * <p>{@link TenantId#DEFAULT} - and with it the {@code null} tenant - is the
 * scope of single-tenant installations (SB69). Multi-tenant applications
 * store assignments under the real tenant; roles stored under
 * {@code DEFAULT} are read only by the single-tenant constructor of
 * {@link StoreBackedRoleAuthorizationService} or by a tenant resolver that
 * returns {@code DEFAULT} explicitly, never for a tenant that cannot be
 * established. Tenant identifiers from outside go through
 * {@link TenantId#ofExternal(String)}, so no real tenant can collide with
 * {@code DEFAULT}.
 *
 * @param tenant    tenant scope; {@code null} becomes {@link TenantId#DEFAULT}
 * @param subjectId subject identifier; non-null
 */
@ExperimentalJCustosApi
public record RoleAssignmentKey(TenantId tenant, SubjectId subjectId) {

  /**
   * Validates the record components and normalises a {@code null}
   * tenant to {@link TenantId#DEFAULT}.
   *
   * @param tenant    tenant scope; {@code null} becomes DEFAULT
   * @param subjectId subject identifier; non-null
   */
  public RoleAssignmentKey {
    tenant = tenant == null ? TenantId.DEFAULT : tenant;
    requireNonNull(subjectId, "subjectId must not be null");
  }
}
