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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER35: hierarchy-aware ALL matching of roles.
 */
@DisplayName("RoleMatcher.containsAllImplied (ER35)")
class RoleMatcherContainsAllImpliedTest {

  private static final RoleName ADMIN = new RoleName("ROLE_ADMIN");
  private static final RoleName EDITOR = new RoleName("ROLE_EDITOR");
  private static final RoleName VIEWER = new RoleName("ROLE_VIEWER");
  private static final RoleName AUDITOR = new RoleName("ROLE_AUDITOR");

  private static final RoleHierarchy CHAIN = StaticRoleHierarchy.builder()
      .role(ADMIN).inheritsFrom(EDITOR)
      .role(EDITOR).inheritsFrom(VIEWER)
      .build();

  @Test
  @DisplayName("an inherited role satisfies the requirement, transitively")
  void inheritedRoleSatisfies() {
    assertTrue(RoleMatcher.containsAllImplied(Set.of(ADMIN), Set.of(EDITOR), CHAIN));
    assertTrue(RoleMatcher.containsAllImplied(Set.of(ADMIN), Set.of(VIEWER, EDITOR), CHAIN));
  }

  @Test
  @DisplayName("every required role must be implied (ALL, not ANY)")
  void allRequiredRolesMustBeImplied() {
    assertFalse(RoleMatcher.containsAllImplied(Set.of(ADMIN), Set.of(EDITOR, AUDITOR), CHAIN));
    assertTrue(RoleMatcher.containsAllImplied(
        Set.of(ADMIN, AUDITOR), Set.of(EDITOR, AUDITOR), CHAIN));
  }

  @Test
  @DisplayName("required roles may be covered by different held roles")
  void requiredRolesCoveredByDifferentHeldRoles() {
    RoleHierarchy split = StaticRoleHierarchy.builder()
        .role(ADMIN).inheritsFrom(EDITOR)
        .role(AUDITOR).inheritsFrom(VIEWER)
        .build();
    assertTrue(RoleMatcher.containsAllImplied(
        List.of(ADMIN, AUDITOR), List.of(EDITOR, VIEWER), split));
  }

  @Test
  @DisplayName("the hierarchy is followed top-down only")
  void hierarchyIsTopDownOnly() {
    assertFalse(RoleMatcher.containsAllImplied(Set.of(VIEWER), Set.of(ADMIN), CHAIN));
    assertFalse(RoleMatcher.containsAllImplied(Set.of(EDITOR), Set.of(ADMIN), CHAIN));
  }

  @Test
  @DisplayName("without a hierarchy only direct membership counts")
  void noopHierarchyIsDirectMembership() {
    RoleHierarchy noop = NoopRoleHierarchy.INSTANCE;
    assertFalse(RoleMatcher.containsAllImplied(Set.of(ADMIN), Set.of(EDITOR), noop));
    assertTrue(RoleMatcher.containsAllImplied(Set.of(ADMIN, EDITOR), Set.of(EDITOR), noop));
  }

  @Test
  @DisplayName("empty required set is satisfied, empty granted set satisfies nothing else")
  void emptySets() {
    assertTrue(RoleMatcher.containsAllImplied(Set.of(), Set.of(), CHAIN));
    assertTrue(RoleMatcher.containsAllImplied(Set.of(ADMIN), Set.of(), CHAIN));
    assertFalse(RoleMatcher.containsAllImplied(Set.of(), Set.of(VIEWER), CHAIN));
  }

  @Test
  @DisplayName("a null hierarchy is rejected")
  void nullHierarchyRejected() {
    assertThrows(NullPointerException.class,
        () -> RoleMatcher.containsAllImplied(Set.of(ADMIN), Set.of(EDITOR), null));
  }
}
