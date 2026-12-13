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
package eu.jsentinel.jcustos.credential.webauthn.requirement;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The assigned roles of an account together with every role they imply under the
 * {@link RoleHierarchy} - the same expansion {@code RequiresRoleEvaluator} and
 * {@code RoleBasedAccessEvaluator} apply at the admission check. A rule that sits on a role
 * reached only through the hierarchy (a requirement on {@code finance}, held through
 * {@code admin}) must be seen by the tracker and the withholding, or the implying role would
 * carry the rights of the requiring role without any key.
 */
final class RoleClosure {

  private final Map<RoleName, Set<RoleName>> impliedByAssigned;
  private final Set<RoleName> all;

  private RoleClosure(Map<RoleName, Set<RoleName>> impliedByAssigned) {
    this.impliedByAssigned = impliedByAssigned;
    Set<RoleName> union = new HashSet<>();
    impliedByAssigned.values().forEach(union::addAll);
    this.all = Set.copyOf(union);
  }

  /**
   * The closure of {@code assigned} under the hierarchy.
   *
   * @param assigned  the assigned roles; non-null
   * @param hierarchy the hierarchy source; non-null
   * @return the closure, or why the hierarchy could not be read (it failed, answered
   *         {@code null} or a {@code null} role)
   */
  static Result<RoleClosure, String> of(Set<RoleName> assigned, Supplier<RoleHierarchy> hierarchy) {
    Objects.requireNonNull(assigned, "assigned must not be null");
    Objects.requireNonNull(hierarchy, "hierarchy must not be null");
    if (assigned.isEmpty()) {
      return Result.success(new RoleClosure(Map.of()));
    }
    try {
      RoleHierarchy graph = hierarchy.get();
      if (graph == null) {
        return Result.failure("no role hierarchy");
      }
      Map<RoleName, Set<RoleName>> implied = new LinkedHashMap<>();
      for (RoleName role : assigned) {
        Set<RoleName> answered = graph.impliedRoles(role);
        if (answered == null) {
          return Result.failure("the role hierarchy answered null");
        }
        Set<RoleName> closure = new HashSet<>();
        for (RoleName impliedRole : answered) {
          if (impliedRole == null) {
            return Result.failure("the role hierarchy answered a null role");
          }
          closure.add(impliedRole);
        }
        closure.add(role);
        implied.put(role, Set.copyOf(closure));
      }
      return Result.success(new RoleClosure(implied));
    } catch (RuntimeException hierarchyFailure) {
      return Result.failure("the role hierarchy failed: " + hierarchyFailure.getClass().getName());
    }
  }

  /**
   * The closure without a hierarchy: every role implies only itself.
   *
   * @param assigned the assigned roles; non-null
   * @return the closure
   */
  static RoleClosure direct(Set<RoleName> assigned) {
    Map<RoleName, Set<RoleName>> implied = new LinkedHashMap<>();
    for (RoleName role : Objects.requireNonNull(assigned, "assigned must not be null")) {
      implied.put(role, Set.of(role));
    }
    return new RoleClosure(implied);
  }

  /** @return the assigned roles and every role they imply */
  Set<RoleName> all() {
    return all;
  }

  /**
   * The roles to withhold so that none of {@code requiring} is reached: the requiring roles
   * themselves and every assigned role that implies one of them.
   *
   * @param requiring the roles whose requirement is not met; non-null
   * @return the roles to withhold; empty when {@code requiring} is empty
   */
  Set<RoleName> carriersOf(Set<RoleName> requiring) {
    if (requiring.isEmpty()) {
      return Set.of();
    }
    Set<RoleName> carriers = new HashSet<>(requiring);
    impliedByAssigned.forEach((assigned, implied) -> {
      if (implied.stream().anyMatch(requiring::contains)) {
        carriers.add(assigned);
      }
    });
    return Set.copyOf(carriers);
  }
}
