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

import java.util.Set;

/**
 * Application-provided role inheritance graph.
 * <p>
 * Returns the set of roles implied by a single held role. The
 * implication is transitive: an {@code ADMIN} that inherits from
 * {@code EDITOR}, which itself inherits from {@code VIEWER}, must
 * return both {@code EDITOR} and {@code VIEWER} (plus itself) from
 * {@link #impliedRoles(RoleName) impliedRoles(ADMIN)}.
 *
 * <p>Discovered via {@code java.util.ServiceLoader}; if no SPI is
 * registered, the framework falls back to a no-op hierarchy that
 * implies only the role itself (i.e. no inheritance).
 *
 * <p>Implementations must be thread-safe and side-effect-free —
 * {@link #impliedRoles(RoleName)} runs on every role-based admission
 * check. Since 00.87.00 that holds for every enforcement point that checks a
 * role: {@code @RequiresRole} and its siblings, {@code JCustosEnforcer},
 * {@code PermissionGuard}, the policy predicates of {@code SubjectPredicates}
 * (and with them {@code JCustosPolicies.ownerOrAdmin} and
 * {@code anyRoleOrPermission}), {@code OperationVisibilityService}, the
 * secured Vaadin components through {@code SecuredVisibility} and the Vaadin
 * starter's {@code @SecureRoute(roles = ...)} (ER35, SL023, SL025, SC063). The
 * registered hierarchy is looked up at every check, so one registered after a
 * policy or component was built is honoured. {@code hasRoleExactly} of
 * {@code PermissionGuard} and {@code SubjectPredicates} keep the literal
 * comparison.
 */
@ExperimentalJCustosApi
public interface RoleHierarchy {

  /**
   * Returns the closure of roles implied by the given held role.
   * The returned set always contains the held role itself.
   *
   * @param held a single role held by the subject; never {@code null}
   * @return non-empty, read-only set including {@code held} plus
   *         every role transitively inherited from it
   */
  Set<RoleName> impliedRoles(RoleName held);

  /**
   * Convenience: returns {@code true} when {@code held} implies
   * {@code required}, either by identity or via the inheritance
   * graph.
   *
   * @param held     a single role held by the subject
   * @param required a single role demanded by an admission rule
   * @return {@code true} if {@code held} satisfies {@code required}
   */
  default boolean impliesRole(RoleName held, RoleName required) {
    return impliedRoles(held).contains(required);
  }

  /**
   * The roles this hierarchy declares as inheriting from another role - every role for which
   * {@link #impliedRoles(RoleName)} answers more than the role itself. Diagnostics use it to
   * find the roles that imply a role with a security-key requirement (00.86.00, decision
   * S5c-D2), without the operator listing them again.
   *
   * <p>The default answers an empty set: a hierarchy that cannot enumerate its roles (for
   * example one computed on demand) is simply not enumerated. Admission checks never use this
   * method.</p>
   *
   * @return read-only set of the declared inheriting roles; empty when unknown
   * @since 00.86.00
   */
  default Set<RoleName> declaredRoles() {
    return Set.of();
  }
}
