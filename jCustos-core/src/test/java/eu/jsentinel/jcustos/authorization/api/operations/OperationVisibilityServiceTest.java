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
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER35: {@link OperationVisibilityService} honours wildcard permissions and
 * the role hierarchy (ALL/ALL semantics).
 */
@DisplayName("OperationVisibilityService (ER35)")
class OperationVisibilityServiceTest {

  private static final RoleName ADMIN = new RoleName("ROLE_ADMIN");
  private static final RoleName EDITOR = new RoleName("ROLE_EDITOR");
  private static final RoleName AUDITOR = new RoleName("ROLE_AUDITOR");
  private static final PermissionName DOC_READ = new PermissionName("doc:read");
  private static final PermissionName DOC_DELETE = new PermissionName("doc:delete");
  private static final PermissionName DOCS_READ = new PermissionName("docs:read");
  private static final PermissionName DOC_ALL = new PermissionName("doc:*");

  private static final RoleHierarchy ADMIN_EDITOR = StaticRoleHierarchy.builder()
      .role(ADMIN).inheritsFrom(EDITOR)
      .build();

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
  }

  private static SecuredOperationDescriptor op(String id, Set<RoleName> roles,
                                               Set<PermissionName> permissions) {
    return new SecuredOperationDescriptor(
        id, "Op " + id, "", "rest-endpoint", "/op/" + id, "do",
        roles, permissions, Map.of());
  }

  private static SecuredOperationRegistry registryOf(SecuredOperationDescriptor... ops) {
    SecuredOperationRegistry registry = new SecuredOperationRegistry();
    for (SecuredOperationDescriptor op : ops) {
      registry.register(op);
    }
    return registry;
  }

  private static JCustosSubject subject(Set<RoleName> roles, Set<PermissionName> permissions) {
    return new JCustosSubject("u-1", "User", roles, permissions);
  }

  private static List<String> ids(List<SecuredOperationDescriptor> ops) {
    return ops.stream().map(SecuredOperationDescriptor::id).sorted().toList();
  }

  @Test
  @DisplayName("a granted wildcard makes the covered operations visible, not the sibling resource")
  void wildcardPermission() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("read", Set.of(), Set.of(DOC_READ)),
        op("delete", Set.of(), Set.of(DOC_DELETE)),
        op("both", Set.of(), Set.of(DOC_READ, DOC_DELETE)),
        op("other", Set.of(), Set.of(DOCS_READ))));

    assertEquals(List.of("both", "delete", "read"),
        ids(service.visibleFor(subject(Set.of(), Set.of(DOC_ALL)))));
  }

  @Test
  @DisplayName("ALL semantics for permissions: one missing permission hides the operation")
  void allPermissionsRequired() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("both", Set.of(), Set.of(DOC_READ, DOC_DELETE))));
    assertTrue(service.visibleFor(subject(Set.of(), Set.of(DOC_READ))).isEmpty());
  }

  @Test
  @DisplayName("an explicitly given hierarchy makes inherited roles count")
  void explicitHierarchy() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("edit", Set.of(EDITOR), Set.of()),
        op("admin", Set.of(ADMIN), Set.of())), ADMIN_EDITOR);

    assertEquals(List.of("admin", "edit"),
        ids(service.visibleFor(subject(Set.of(ADMIN), Set.of()))));
    assertEquals(List.of("edit"),
        ids(service.visibleFor(subject(Set.of(EDITOR), Set.of()))));
  }

  @Test
  @DisplayName("the default constructor consults the registered hierarchy at every check")
  void registeredHierarchyIsLookedUpLate() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("edit", Set.of(EDITOR), Set.of())));
    JCustosSubject admin = subject(Set.of(ADMIN), Set.of());

    assertTrue(service.visibleFor(admin).isEmpty(), "no hierarchy registered yet");

    JCustosServiceResolver.setRoleHierarchy(ADMIN_EDITOR);
    assertEquals(List.of("edit"), ids(service.visibleFor(admin)));
  }

  @Test
  @DisplayName("ALL semantics for roles: every required role must be held or inherited")
  void allRolesRequired() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("edit-audit", Set.of(EDITOR, AUDITOR), Set.of())), ADMIN_EDITOR);

    assertTrue(service.visibleFor(subject(Set.of(ADMIN), Set.of())).isEmpty());
    assertEquals(1, service.visibleFor(subject(Set.of(ADMIN, AUDITOR), Set.of())).size());
  }

  @Test
  @DisplayName("roles and permissions must both be satisfied")
  void rolesAndPermissions() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("edit-read", Set.of(EDITOR), Set.of(DOC_READ))), ADMIN_EDITOR);

    assertTrue(service.visibleFor(subject(Set.of(ADMIN), Set.of())).isEmpty());
    assertTrue(service.visibleFor(subject(Set.of(), Set.of(DOC_ALL))).isEmpty());
    assertEquals(1, service.visibleFor(subject(Set.of(ADMIN), Set.of(DOC_ALL))).size());
  }

  @Test
  @DisplayName("the hierarchy is followed top-down only")
  void hierarchyTopDownOnly() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("admin", Set.of(ADMIN), Set.of())), ADMIN_EDITOR);
    assertTrue(service.visibleFor(subject(Set.of(EDITOR), Set.of())).isEmpty());
  }

  @Test
  @DisplayName("an empty subject sees only authenticated-only operations; null sees nothing")
  void emptyAndNullSubject() {
    OperationVisibilityService service = new OperationVisibilityService(registryOf(
        op("ping", Set.of(), Set.of()),
        op("read", Set.of(), Set.of(DOC_READ)),
        op("edit", Set.of(EDITOR), Set.of())), ADMIN_EDITOR);

    assertEquals(List.of("ping"), ids(service.visibleFor(subject(Set.of(), Set.of()))));
    assertTrue(service.visibleFor(null).isEmpty());
  }

  @Test
  @DisplayName("a null registry or hierarchy is rejected")
  void nullArgumentsRejected() {
    assertThrows(NullPointerException.class,
        () -> new OperationVisibilityService(null));
    assertThrows(NullPointerException.class,
        () -> new OperationVisibilityService(null, NoopRoleHierarchy.INSTANCE));
    assertThrows(NullPointerException.class,
        () -> new OperationVisibilityService(new SecuredOperationRegistry(), null));
  }
}
