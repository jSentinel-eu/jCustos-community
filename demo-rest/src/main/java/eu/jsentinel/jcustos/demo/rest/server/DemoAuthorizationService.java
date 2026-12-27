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
package eu.jsentinel.jcustos.demo.rest.server;

import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.demo.rest.domain.DemoRolePermissionMapping;
import eu.jsentinel.jcustos.demo.rest.domain.DemoUser;

import java.util.List;
import java.util.Objects;

/**
 * The demo's {@link AuthorizationService}, passed to the bootstrap with
 * {@code .authorization(...)} (SL074, CWE-1188): the role of a {@link DemoUser} and the
 * permissions {@link DemoRolePermissionMapping} grants to it - the same table the
 * {@link DemoSubjectResolver} applies to bearer tokens. Without a service of record every start
 * reported the ERROR {@code missing-authorization-service}.
 *
 * @since 00.87.00
 */
final class DemoAuthorizationService implements AuthorizationService<DemoUser> {

  private final DemoRolePermissionMapping mapping;

  DemoAuthorizationService(DemoRolePermissionMapping mapping) {
    this.mapping = Objects.requireNonNull(mapping, "mapping");
  }

  @Override
  public HasRoles rolesFor(DemoUser subject) {
    Objects.requireNonNull(subject, "subject");
    List<RoleName> roles = List.of(subject.role().roleName());
    return () -> roles;
  }

  @Override
  public HasPermissions permissionsFor(DemoUser subject) {
    Objects.requireNonNull(subject, "subject");
    List<PermissionName> permissions =
        List.copyOf(mapping.permissionsFor(subject.role().roleName()));
    return () -> permissions;
  }
}
