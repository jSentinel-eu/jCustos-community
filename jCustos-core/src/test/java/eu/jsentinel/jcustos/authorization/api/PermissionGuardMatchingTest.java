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

import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL023 (CWE-710): {@link PermissionGuard} matches as {@link JCustosEnforcer} does - terminal
 * wildcards for permissions, the registered role hierarchy for roles - in the checks and in the
 * throwing guards; the exact variants keep the literal comparison. The parity against every
 * other enforcement path is pinned in {@code MatcherParityTest}.
 */
@DisplayName("SL023 - PermissionGuard matches wildcards and the role hierarchy")
class PermissionGuardMatchingTest {

  private static final RoleName ADMIN = new RoleName("ROLE_ADMIN");
  private static final RoleName EDITOR = new RoleName("ROLE_EDITOR");
  private static final PermissionName DOC_ALL = new PermissionName("doc:*");
  private static final PermissionName DOC_DELETE = new PermissionName("doc:delete");

  private final JCustosSubject wildcardAdmin =
      new JCustosSubject("u-1", "Admin", Set.of(ADMIN), Set.of(DOC_ALL));

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("doc:* covers doc:delete in hasPermission and requirePermission, not docs:read")
  void wildcardCoversThePrefix() {
    assertTrue(PermissionGuard.hasPermission(wildcardAdmin, DOC_DELETE));
    assertDoesNotThrow(() -> PermissionGuard.requirePermission(wildcardAdmin, DOC_DELETE));
    assertFalse(PermissionGuard.hasPermission(wildcardAdmin, new PermissionName("docs:read")));
    assertThrows(AccessDeniedException.class,
        () -> PermissionGuard.requirePermission(wildcardAdmin, new PermissionName("docs:read")));
  }

  @Test
  @DisplayName("an inherited role satisfies hasRole and requireRole; the hierarchy is top-down")
  void inheritedRoleIsHeld() {
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(ADMIN).inheritsFrom(EDITOR)
        .build());
    JCustosSubject editor = new JCustosSubject("u-2", "Editor", Set.of(EDITOR), Set.of());

    assertTrue(PermissionGuard.hasRole(wildcardAdmin, EDITOR));
    assertDoesNotThrow(() -> PermissionGuard.requireRole(wildcardAdmin, EDITOR));
    assertFalse(PermissionGuard.hasRole(editor, ADMIN));
    assertThrows(AccessDeniedException.class, () -> PermissionGuard.requireRole(editor, ADMIN));
  }

  @Test
  @DisplayName("without a registered hierarchy roles compare as before")
  void noHierarchyComparesExactly() {
    JCustosServiceResolver.setRoleHierarchy(NoopRoleHierarchy.INSTANCE);

    assertTrue(PermissionGuard.hasRole(wildcardAdmin, ADMIN));
    assertFalse(PermissionGuard.hasRole(wildcardAdmin, EDITOR));
  }

  @Test
  @DisplayName("hasPermissionExactly and hasRoleExactly ignore the wildcard and the hierarchy")
  void exactVariantsCompareLiterally() {
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(ADMIN).inheritsFrom(EDITOR)
        .build());

    assertFalse(PermissionGuard.hasPermissionExactly(wildcardAdmin, DOC_DELETE));
    assertTrue(PermissionGuard.hasPermissionExactly(wildcardAdmin, DOC_ALL));
    assertFalse(PermissionGuard.hasRoleExactly(wildcardAdmin, EDITOR));
    assertTrue(PermissionGuard.hasRoleExactly(wildcardAdmin, ADMIN));
    assertFalse(PermissionGuard.hasPermissionExactly(null, DOC_ALL));
    assertFalse(PermissionGuard.hasRoleExactly(wildcardAdmin, null));
  }
}
