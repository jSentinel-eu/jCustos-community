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

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosEnforcerTest.HeapSubjectStore;
import eu.jsentinel.jcustos.authorization.api.permissions.HasPermissions;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.HasRoles;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exit review RF03 (CWE-778): a refused {@link PermissionGuard} check is recorded under the id
 * of the subject that was <em>checked</em>. Up to RF03 every subject that was not a
 * {@link JCustosSubject} was recorded under the id of the subject bound through
 * {@link CurrentSubject} - an administrator checking another user was blamed for that user's
 * missing permission. Everything here is real: an application user type that carries its own
 * roles and permissions, a heap subject store, a lambda resolver and a collecting audit
 * service; no mocking framework.
 */
@DisplayName("RF03 — PermissionGuard attributes a denial to the subject checked")
class PermissionGuardAuditAttributionTest {

  private static final PermissionName DELETE = new PermissionName("doc:delete");
  private static final RoleName AUDITOR = new RoleName("AUDITOR");

  /** An application user that is its own roles and permissions view, but no JCustosSubject. */
  static final class AppUser implements HasRoles, HasPermissions {
    final String name;
    final Set<RoleName> roles;
    final Set<PermissionName> permissions;

    AppUser(String name, Set<RoleName> roles, Set<PermissionName> permissions) {
      this.name = name;
      this.roles = roles;
      this.permissions = permissions;
    }

    @Override
    public Set<RoleName> roleNames() {
      return roles;
    }

    @Override
    public Set<PermissionName> permissionNames() {
      return permissions;
    }

    @Override
    public String toString() {
      return name;
    }
  }

  static final class AppAuthn implements AuthenticationService<String, AppUser> {
    @Override
    public boolean checkCredentials(String credentials) {
      return false;
    }

    @Override
    public AppUser loadSubject(String credentials) {
      return null;
    }

    @Override
    public Class<AppUser> subjectType() {
      return AppUser.class;
    }
  }

  /** A real, minimal audit service that keeps what it receives. */
  static final class CollectingAuditService implements JCustosAuditService {
    final List<AuditEvent> events = new ArrayList<>();

    @Override
    public void publish(AuditEvent event) {
      events.add(event);
    }

    @Override
    public List<AuditEvent> query(AuditQuery query) {
      return List.copyOf(events);
    }
  }

  private final AppUser admin = new AppUser("alice", Set.of(AUDITOR), Set.of(DELETE));
  private final AppUser other = new AppUser("bob", Set.of(), Set.of());
  private final AtomicInteger resolverCalls = new AtomicInteger();

  private HeapSubjectStore store;
  private CollectingAuditService audit;

  @BeforeEach
  void setUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosServiceResolver.setAuthenticationService(new AppAuthn());
    JCustosServiceResolver.<AppUser>setSubjectIdResolver(user -> {
      resolverCalls.incrementAndGet();
      return SubjectId.of("id-" + user.name);
    });
    store = new HeapSubjectStore();
    SubjectStores.setSubjectStore(store);
    audit = new CollectingAuditService();
    JCustosServiceResolver.setJCustosAuditService(audit);
    store.setCurrentSubject(admin, AppUser.class);
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("requirePermission on another user: the event names that user, not the bound caller")
  void requirePermissionOnAnotherUser() {
    AccessDenied denied = deniedBy(() -> PermissionGuard.requirePermission(other, DELETE));

    assertEquals("id-bob", denied.subjectId());
    assertEquals("PermissionGuard:doc:delete", denied.route());
    assertEquals(MethodSecurityAudit.REASON_MISSING_PERMISSION, denied.reason());
  }

  @Test
  @DisplayName("requireRole on another user: the event names that user, not the bound caller")
  void requireRoleOnAnotherUser() {
    AccessDenied denied = deniedBy(() -> PermissionGuard.requireRole(other, AUDITOR));

    assertEquals("id-bob", denied.subjectId());
    assertEquals("PermissionGuard:role:AUDITOR", denied.route());
    assertEquals(MethodSecurityAudit.REASON_MISSING_ROLE, denied.reason());
  }

  @Test
  @DisplayName("the bound subject checking itself is still recorded under its own id")
  void boundSubjectCheckingItself() {
    AccessDenied denied = deniedBy(() -> PermissionGuard.requirePermission(admin,
        new PermissionName("doc:archive")));

    assertEquals("id-alice", denied.subjectId());
  }

  @Test
  @DisplayName("a view that is neither of the subject type nor the bound subject: no id, resolver not asked")
  void foreignViewHasNoId() {
    HasPermissions view = () -> List.of();

    AccessDenied denied = deniedBy(() -> PermissionGuard.requirePermission(view, DELETE));

    assertNull(denied.subjectId());
    assertEquals(0, resolverCalls.get(), "the resolver maps the subject type only");
  }

  @Test
  @DisplayName("without a resolver: another user has no id, the bound subject keeps its identity handle")
  void withoutResolver() {
    JCustosServiceResolver.setSubjectIdResolver(null);

    AccessDenied onOther = deniedBy(() -> PermissionGuard.requireRole(other, AUDITOR));
    assertNull(onOther.subjectId(), "the bound caller's handle must not be used for another user");

    AccessDenied onSelf = deniedBy(() -> PermissionGuard.requireRole(admin,
        new RoleName("OPS")));
    assertEquals(CurrentSubject.subjectIdOf(admin), onSelf.subjectId());
    assertTrue(onSelf.subjectId().startsWith(AppUser.class.getSimpleName() + "@"),
        onSelf.subjectId());
    assertNotEquals("alice", onSelf.subjectId(), "never the subject's toString()");
  }

  private AccessDenied deniedBy(Executable call) {
    audit.events.clear();
    assertThrows(AccessDeniedException.class, call);
    assertEquals(1, audit.events.size(), "exactly one audit event expected: " + audit.events);
    return assertInstanceOf(AccessDenied.class, audit.events.getFirst());
  }
}
