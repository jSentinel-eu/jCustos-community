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
package eu.jsentinel.jcustos.authorization.api;

import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.util.Objects;

/**
 * Stateless permission/role checks. Use {@link #hasPermission} for UI
 * affordances (visibility, enablement) and {@link #requirePermission} as
 * the authoritative server-side guard before mutating actions.
 *
 * <p>SB13 (CWE-778): {@link #requirePermission} and {@link #requireRole} publish an
 * {@code AccessDenied} audit event before they throw - route
 * {@code PermissionGuard:<permission>} or {@code PermissionGuard:role:<role>}, reason
 * {@code Forbidden:missing-permission} or {@code Forbidden:missing-role}. The subject id is
 * always that of the subject <em>checked</em>, never that of the caller: the id of a
 * {@link JCustosSubject} passed in; otherwise - the {@code HasRoles} and {@code HasPermissions}
 * views carry no id - the value of the registered {@link SubjectIdResolver} for the subject
 * passed in, when it is of the application's subject type; otherwise the id of the subject
 * bound through {@link CurrentSubject}, but only when the subject passed in is that very
 * object; otherwise none (exit review RF03, CWE-778: up to then a check on another user was
 * recorded under the id of the bound caller). A {@code null} subject is reported as
 * {@code Unauthenticated:no-subject} without a subject id, even when a subject is bound:
 * the check was asked about no subject, so the event names none. A passing check publishes
 * nothing, and a failing audit service changes no decision. The {@code has*} queries are
 * never audited.
 */
public final class PermissionGuard {

  private PermissionGuard() {
  }

  // ── Permissions ────────────────────────────────────────────────

  public static boolean hasPermission(HasPermissions subject, PermissionName permission) {
    if (subject == null || permission == null) return false;
    return subject.permissionNames().contains(permission);
  }

  public static void requirePermission(HasPermissions subject, PermissionName permission) {
    Objects.requireNonNull(permission, "permission");
    if (!hasPermission(subject, permission)) {
      auditDenial(subject, "PermissionGuard:" + permission.value(),
          MethodSecurityAudit.REASON_MISSING_PERMISSION);
      throw new AccessDeniedException("Missing permission: " + permission.value());
    }
  }

  // ── Roles ──────────────────────────────────────────────────────

  public static boolean hasRole(HasRoles subject, RoleName role) {
    if (subject == null || role == null) return false;
    return subject.roleNames().contains(role);
  }

  public static void requireRole(HasRoles subject, RoleName role) {
    Objects.requireNonNull(role, "role");
    if (!hasRole(subject, role)) {
      auditDenial(subject, "PermissionGuard:role:" + role.value(),
          MethodSecurityAudit.REASON_MISSING_ROLE);
      throw new AccessDeniedException("Missing role: " + role.value());
    }
  }

  /**
   * Publishes the {@code AccessDenied} of a refused check (SB13). A {@code null} subject is
   * {@code Unauthenticated:no-subject} without an id; otherwise {@code forbiddenReason} with
   * the id of the subject checked, as {@link MethodSecurityAudit#checkedSubjectId(Object)}
   * attributes it (RF03) - never that of a bound caller who was not checked.
   */
  private static void auditDenial(Object subject, String route, String forbiddenReason) {
    if (subject == null) {
      MethodSecurityAudit.denied(null, route, MethodSecurityAudit.REASON_NO_SUBJECT);
      return;
    }
    MethodSecurityAudit.denied(MethodSecurityAudit.checkedSubjectId(subject), route,
        forbiddenReason);
  }
}
