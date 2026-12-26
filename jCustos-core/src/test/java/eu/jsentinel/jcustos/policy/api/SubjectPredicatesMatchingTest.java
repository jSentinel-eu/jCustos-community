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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL025 (CWE-863): the role and permission predicates of a policy match as the enforcement
 * does - through the registered role hierarchy and with terminal wildcards - in {@code allowIf}
 * and, above all, in {@code denyIf}; the exact variants keep the literal comparison.
 */
@DisplayName("SL025 - SubjectPredicates match roles and permissions as the enforcer does")
class SubjectPredicatesMatchingTest {

  private static final RoleName ADMIN = new RoleName("ROLE_ADMIN");
  private static final RoleName EDITOR = new RoleName("ROLE_EDITOR");

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  private static void adminInheritsEditor() {
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(ADMIN).inheritsFrom(EDITOR)
        .build());
  }

  private static PolicyContext ctxWith(Set<RoleName> roles, Set<PermissionName> permissions) {
    JCustosSubject subject = new JCustosSubject("u-1", "u-1", roles, permissions);
    return new PolicyContext(
        new AccessContext(Optional.of(subject), "rest-endpoint", "/x", "read", Map.of()),
        "test.policy");
  }

  @Test
  @DisplayName("denyIf(hasRole(EDITOR)) also excludes a subject that inherits EDITOR")
  void exclusionByRoleCoversTheHierarchy() {
    adminInheritsEditor();
    Policy noEditors = Policy.named("no-editors")
        .denyIf(SubjectPredicates.hasRole(EDITOR.value()))
        .allowIf(ctx -> true)
        .build();

    assertInstanceOf(PolicyDecision.Denied.class,
        noEditors.evaluate(ctxWith(Set.of(ADMIN), Set.of())),
        "an administrator inherits ROLE_EDITOR and is excluded like an editor");
    assertInstanceOf(PolicyDecision.Allowed.class,
        noEditors.evaluate(ctxWith(Set.of(new RoleName("ROLE_USER")), Set.of())));
  }

  @Test
  @DisplayName("denyIf(hasPermission(doc:read)) also excludes the holder of doc:*")
  void exclusionByPermissionCoversTheWildcard() {
    Policy noReaders = Policy.named("no-readers")
        .denyIf(SubjectPredicates.hasPermission("doc:read"))
        .allowIf(ctx -> true)
        .build();

    assertInstanceOf(PolicyDecision.Denied.class,
        noReaders.evaluate(ctxWith(Set.of(), Set.of(new PermissionName("doc:*")))));
    assertInstanceOf(PolicyDecision.Allowed.class,
        noReaders.evaluate(ctxWith(Set.of(), Set.of(new PermissionName("docs:*")))),
        "docs:* does not cover doc:read");
  }

  @Test
  @DisplayName("allowIf(hasAnyRole(EDITOR)) admits a subject that inherits EDITOR")
  void allowByAnyRoleCoversTheHierarchy() {
    adminInheritsEditor();
    Policy editors = Policy.named("editors")
        .allowIf(SubjectPredicates.hasAnyRole("ROLE_REVIEWER", EDITOR.value()))
        .deny("editors only")
        .build();

    assertInstanceOf(PolicyDecision.Allowed.class,
        editors.evaluate(ctxWith(Set.of(ADMIN), Set.of())));
  }

  @Test
  @DisplayName("a hierarchy registered after the policy was built is honoured")
  void hierarchyIsLookedUpAtEvaluation() {
    Policy editors = Policy.named("editors")
        .allowIf(SubjectPredicates.hasRole(EDITOR.value()))
        .deny("editors only")
        .build();
    PolicyContext admin = ctxWith(Set.of(ADMIN), Set.of());
    assertInstanceOf(PolicyDecision.Denied.class, editors.evaluate(admin),
        "without a hierarchy ROLE_ADMIN does not imply ROLE_EDITOR");

    adminInheritsEditor();

    assertInstanceOf(PolicyDecision.Allowed.class, editors.evaluate(admin));
  }

  @Test
  @DisplayName("the exact variants ignore the hierarchy and the wildcard")
  void exactVariantsCompareLiterally() {
    adminInheritsEditor();
    PolicyContext admin = ctxWith(Set.of(ADMIN), Set.of(new PermissionName("doc:*")));

    assertTrue(SubjectPredicates.hasRole(EDITOR.value()).test(admin));
    assertFalse(SubjectPredicates.hasRoleExactly(EDITOR.value()).test(admin));
    assertTrue(SubjectPredicates.hasRoleExactly(ADMIN.value()).test(admin));
    assertTrue(SubjectPredicates.hasPermission("doc:read").test(admin));
    assertFalse(SubjectPredicates.hasPermissionExactly("doc:read").test(admin));
    assertTrue(SubjectPredicates.hasPermissionExactly("doc:*").test(admin));
  }

  @Test
  @DisplayName("ownerOrAdmin admits an inheriting administrator, anyRoleOrPermission a wildcard")
  void factoriesFollowThePredicates() {
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(new RoleName("ROLE_ROOT")).inheritsFrom(ADMIN)
        .build());

    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.ownerOrAdmin("document", "ownerId")
            .evaluate(ctxWith(Set.of(new RoleName("ROLE_ROOT")), Set.of())));
    assertInstanceOf(PolicyDecision.Allowed.class,
        JCustosPolicies.anyRoleOrPermission("readers", Set.of(), Set.of("doc:read"))
            .evaluate(ctxWith(Set.of(), Set.of(new PermissionName("doc:*")))));
  }

  @Test
  @DisplayName("SL024: namedOwnerOrAdmin carries the name of the caller's choice")
  void namedOwnerOrAdminCarriesItsName() {
    Policy support = JCustosPolicies.namedOwnerOrAdmin("document.owner-or-support",
        "document", "ownerId", "ROLE_SUPPORT");

    assertEquals("document.owner-or-support", support.name());
    assertEquals("document.owner-or-admin",
        JCustosPolicies.ownerOrAdmin("document", "ownerId", "ROLE_SUPPORT").name(),
        "the three-string call keeps the conventional name");
    assertInstanceOf(PolicyDecision.Allowed.class,
        support.evaluate(ctxWith(Set.of(new RoleName("ROLE_SUPPORT")), Set.of())));
  }
}
