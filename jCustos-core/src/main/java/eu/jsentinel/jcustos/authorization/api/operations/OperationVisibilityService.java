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
package eu.jsentinel.jcustos.authorization.api.operations;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionMatcher;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleMatcher;

import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Filters {@link SecuredOperationDescriptor}s against a {@link JCustosSubject}.
 * <p>
 * <b>Semantics (ALL/ALL).</b> An operation is visible when the subject
 * satisfies <em>all</em> required roles AND <em>all</em> required
 * permissions. Roles are matched with
 * {@link RoleMatcher#containsAllImplied(java.util.Collection, java.util.Collection, RoleHierarchy)},
 * so a role inherited through the {@link RoleHierarchy} counts (with
 * {@code ADMIN -> EDITOR}, a subject holding {@code ADMIN} satisfies a
 * required {@code EDITOR}). Permissions are matched with
 * {@link PermissionMatcher#containsAll(java.util.Collection, java.util.Collection)},
 * so a granted terminal wildcard such as {@code doc:*} covers
 * {@code doc:read} (but not {@code docs:read}). These are the matchers the
 * enforcement paths ({@code @RequiresRole}, {@code @RequiresPermission},
 * {@code JCustosEnforcer}) use, so the discovery list shows what enforcement
 * admits. Until 00.87.00 (ER35) both comparisons were exact, and operations
 * that wildcard or inherited grants allowed were hidden.
 * <p>
 * Empty role/permission sets are treated as "authenticated-only" and pass
 * for any non-{@code null} subject; a {@code null} subject sees nothing.
 */
public final class OperationVisibilityService {

  private final SecuredOperationRegistry registry;
  private final Supplier<RoleHierarchy> hierarchy;

  /**
   * Creates a service that consults the role hierarchy registered with
   * {@link JCustosServiceResolver#roleHierarchy()}. The hierarchy is looked
   * up on every check, as the enforcement paths do, so a hierarchy
   * registered after construction is honoured.
   *
   * @param registry the operation registry; must not be {@code null}
   */
  public OperationVisibilityService(SecuredOperationRegistry registry) {
    this(registry, JCustosServiceResolver::roleHierarchy);
  }

  /**
   * Creates a service that consults the given role hierarchy instead of
   * the registered one.
   *
   * @param registry  the operation registry; must not be {@code null}
   * @param hierarchy the role hierarchy; must not be {@code null}
   * @since 00.87.00, experimental ({@code @ExperimentalJCustosApi} does not apply to constructors)
   */
  public OperationVisibilityService(SecuredOperationRegistry registry, RoleHierarchy hierarchy) {
    this(registry, constant(Objects.requireNonNull(hierarchy, "hierarchy")));
  }

  private OperationVisibilityService(SecuredOperationRegistry registry,
                                     Supplier<RoleHierarchy> hierarchy) {
    this.registry = Objects.requireNonNull(registry, "registry");
    this.hierarchy = hierarchy;
  }

  private static Supplier<RoleHierarchy> constant(RoleHierarchy hierarchy) {
    return () -> hierarchy;
  }

  /**
   * Returns the registered operations the subject may invoke.
   *
   * @param subject the subject; {@code null} yields an empty list
   * @return the visible operations, in registry order
   */
  public List<SecuredOperationDescriptor> visibleFor(JCustosSubject subject) {
    if (subject == null) return List.of();
    final RoleHierarchy roles = Objects.requireNonNull(hierarchy.get(), "roleHierarchy");
    return registry.all().stream()
        .filter(op -> isAllowed(subject, op, roles))
        .toList();
  }

  static boolean isAllowed(JCustosSubject subject, SecuredOperationDescriptor op,
                           RoleHierarchy hierarchy) {
    if (!RoleMatcher.containsAllImplied(subject.roleNames(), op.requiredRoles(), hierarchy)) {
      return false;
    }
    return PermissionMatcher.containsAll(subject.permissionNames(), op.requiredPermissions());
  }
}
