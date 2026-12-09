package eu.jsentinel.jcustos.demo.skill.vaadin.security.services;

import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionMapping;
import eu.jsentinel.jcustos.authorization.api.permissions.RolePermissionResolver;
import eu.jsentinel.jcustos.authorization.api.permissions.StaticRolePermissionMapping;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.autoservice.api.JCustosAutoService;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;

import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import static eu.jsentinel.jcustos.demo.skill.vaadin.security.permissions.AppPermission.*;

/**
 * Role → permission table. SPI-registered via
 * {@link JCustosAutoService @JCustosAutoService}.
 *
 * <ul>
 *   <li>ADMIN: every permission</li>
 *   <li>USER: just app:view</li>
 * </ul>
 *
 * <p>Subject's effective permission set = union of every role's
 * permissions (delegated to {@link RolePermissionResolver}).
 *
 * <p>The roles are read from the user directory on every check, not from
 * the record the session was given at login (SB31, CWE-613, CWE-863): a
 * revoked role is gone at the next access check, and a user who was
 * deleted keeps no role at all (fail-closed). The record in the session
 * only names the user by its id. The directory never issues an id twice
 * (RF10, CWE-694), so a session that outlived its deleted account never
 * resolves to the roles of an account created later. The role administration
 * ({@code AdminRolesView}) also ends the user's open sessions on every role
 * change, so a view that is already open does not keep serving the old
 * rights.
 */
@JCustosAutoService(AuthorizationService.class)
public class MyAuthorizationService
    implements AuthorizationService<User> {

  private static final RolePermissionMapping ROLE_PERMISSIONS = StaticRolePermissionMapping.builder()
      .put(roleName(AuthorizationRole.ADMIN), Set.of(
          APP_VIEW.permissionName(),
          AUDIT_READ.permissionName(),
          ADMIN_SESSIONS.permissionName(),
          ADMIN_ROLES.permissionName()))
      .put(roleName(AuthorizationRole.USER), Set.of(
          APP_VIEW.permissionName()))
      .build();

  @Override
  public HasRoles rolesFor(User subject) {
    Objects.requireNonNull(subject);
    List<RoleName> roles = currentRoles(subject).stream()
        .map(MyAuthorizationService::roleName)
        .toList();
    return () -> roles;
  }

  @Override
  public HasPermissions permissionsFor(User subject) {
    Objects.requireNonNull(subject);
    Set<RoleName> roles = currentRoles(subject).stream()
        .map(MyAuthorizationService::roleName)
        .collect(Collectors.toSet());
    Set<PermissionName> permissions =
        RolePermissionResolver.permissionsForRoles(roles, ROLE_PERMISSIONS);
    return () -> List.copyOf(permissions);
  }

  /**
   * The roles the directory holds for the subject now. A subject without an
   * id, or one the directory no longer knows, has no role (fail-closed).
   */
  private static Set<AuthorizationRole> currentRoles(User subject) {
    Long id = subject.id();
    if (id == null) {
      return Set.of();
    }
    return UserDirectoryProvider.directory().findById(id)
        .map(User::roles)
        .orElse(Set.of());
  }

  private static RoleName roleName(AuthorizationRole role) {
    return new RoleName(role.name());
  }
}
