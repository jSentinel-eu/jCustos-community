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
package eu.jsentinel.jcustos.policy.api;

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionMatcher;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleMatcher;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;

import static java.util.Objects.requireNonNull;

/**
 * Predicate factories that branch on the {@link JCustosSubject} carried
 * by a {@link PolicyContext}.
 *
 * <p>All predicates return {@code false} when no subject is present,
 * except {@link #isAnonymous()} which is the explicit complement.
 *
 * <p><strong>Matching (SL025, CWE-863).</strong> {@link #hasRole}, {@link #hasAnyRole} and
 * {@link #hasPermission} decide as {@code @RequiresRole}, {@code @RequiresPermission} and
 * {@code JCustosEnforcer} do: a held role satisfies a required one when the registered
 * {@link RoleHierarchy} ({@link JCustosServiceResolver#roleHierarchy()}, looked up at every
 * evaluation, so a hierarchy registered after the policy was built is honoured) implies it
 * ({@link RoleMatcher}), and a held permission covers a required one when it is equal to it or
 * ends in the terminal wildcard {@code :*} ({@link PermissionMatcher}). The role hierarchy and
 * terminal wildcards are honoured in {@code allowIf} as well as in {@code denyIf}: an exclusion
 * {@code denyIf(hasRole("ROLE_EDITOR"))} also excludes a subject that inherits the role, and
 * {@code denyIf(hasPermission("doc:read"))} a holder of {@code doc:*}. Until 00.87.00 the three
 * predicates compared exactly, so such an exclusion missed those subjects and an
 * {@code allowIf} rule refused them. {@link #hasRoleExactly} and {@link #hasPermissionExactly}
 * keep the literal comparison.
 */
@ExperimentalJCustosApi
public final class SubjectPredicates {

  private SubjectPredicates() {
  }

  /**
   * Matches when an authenticated subject holds the given role or a role the registered role
   * hierarchy makes imply it (SL025).
   *
   * @param roleName non-blank role identifier
   * @return predicate
   */
  public static Predicate<PolicyContext> hasRole(String roleName) {
    RoleName role = new RoleName(requireNonNull(roleName, "roleName must not be null"));
    List<RoleName> required = List.of(role);
    return ctx -> ctx.subject()
        .map(s -> RoleMatcher.containsAnyImplied(s.roleNames(), required,
            JCustosServiceResolver.roleHierarchy()))
        .orElse(false);
  }

  /**
   * Matches when an authenticated subject holds exactly the given role; the role hierarchy is
   * not consulted (SL025).
   *
   * @param roleName non-blank role identifier
   * @return predicate
   * @since 00.87.00
   */
  public static Predicate<PolicyContext> hasRoleExactly(String roleName) {
    RoleName role = new RoleName(requireNonNull(roleName, "roleName must not be null"));
    return ctx -> ctx.subject()
        .map(s -> s.roleNames().contains(role))
        .orElse(false);
  }

  /**
   * Matches when an authenticated subject holds at least one of the
   * given roles, directly or through the registered role hierarchy (SL025).
   *
   * @param roleNames non-blank role identifiers; must not be empty
   * @return predicate
   */
  public static Predicate<PolicyContext> hasAnyRole(String... roleNames) {
    requireNonNull(roleNames, "roleNames must not be null");
    if (roleNames.length == 0) {
      throw new IllegalArgumentException("hasAnyRole requires at least one role");
    }
    List<RoleName> roles = Arrays.stream(roleNames)
        .map(RoleName::new)
        .toList();
    return ctx -> {
      Optional<JCustosSubject> subject = ctx.subject();
      if (subject.isEmpty()) {
        return false;
      }
      return RoleMatcher.containsAnyImplied(subject.get().roleNames(), roles,
          JCustosServiceResolver.roleHierarchy());
    };
  }

  /**
   * Matches when an authenticated subject holds the given permission or a terminal wildcard
   * covering it - {@code doc:*} covers {@code doc:read}, not {@code docs:read} (SL025).
   *
   * @param permissionName non-blank permission identifier
   * @return predicate
   */
  public static Predicate<PolicyContext> hasPermission(String permissionName) {
    PermissionName permission = new PermissionName(
        requireNonNull(permissionName, "permissionName must not be null"));
    Set<PermissionName> required = Set.of(permission);
    return ctx -> ctx.subject()
        .map(s -> PermissionMatcher.containsAny(s.permissionNames(), required))
        .orElse(false);
  }

  /**
   * Matches when an authenticated subject holds exactly the given permission; a wildcard does
   * not count (SL025).
   *
   * @param permissionName non-blank permission identifier
   * @return predicate
   * @since 00.87.00
   */
  public static Predicate<PolicyContext> hasPermissionExactly(String permissionName) {
    PermissionName permission = new PermissionName(
        requireNonNull(permissionName, "permissionName must not be null"));
    return ctx -> ctx.subject()
        .map(s -> s.permissionNames().contains(permission))
        .orElse(false);
  }

  /**
   * Matches when no authenticated subject is bound to the context.
   *
   * @return predicate
   */
  public static Predicate<PolicyContext> isAnonymous() {
    return ctx -> ctx.subject().isEmpty();
  }
}
