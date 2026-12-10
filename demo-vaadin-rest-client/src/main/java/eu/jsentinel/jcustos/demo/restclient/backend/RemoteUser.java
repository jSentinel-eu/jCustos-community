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
package eu.jsentinel.jcustos.demo.restclient.backend;

import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.util.Collection;
import java.util.Set;

/**
 * Snapshot of the authenticated user as returned by the backend's
 * {@code GET /api/me}.
 * <p>
 * Carries roles + permissions so the Vaadin UI can drive
 * {@code AuthorizationListener} and {@code PermissionGuard} locally
 * without round-tripping for every UI decision. The server remains
 * authoritative for mutating actions — see {@code BackendOperationCard}.
 * <p>
 * SB76 (CWE-613): the snapshot is a cache of bounded freshness. The Vaadin
 * tier confirms it with the backend before a navigation, and before an action
 * inside an open view that the tier decides itself, once it is older than
 * the revalidation interval ({@code BackendSnapshotRevalidator}, 30 seconds by
 * default), replaces it when the backend reports other roles or permissions,
 * and discards it with the session on every {@code 401}
 * ({@code BackendSessionGuard}).
 */
public record RemoteUser(
    String subjectId,
    String displayName,
    Set<RoleName> roles,
    Set<PermissionName> permissions
) implements HasRoles, HasPermissions {

  public RemoteUser {
    if (subjectId == null || subjectId.isBlank()) {
      throw new IllegalArgumentException("subjectId must not be blank");
    }
    displayName = displayName == null ? subjectId : displayName;
    roles = Set.copyOf(roles);
    permissions = Set.copyOf(permissions);
  }

  @Override
  public Collection<RoleName> roleNames() {
    return roles;
  }

  @Override
  public Collection<PermissionName> permissionNames() {
    return permissions;
  }
}
