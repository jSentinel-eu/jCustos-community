/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.vaadin.routes;

import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.components.SessionManagementScope;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("SessionManagementAccess (JS-SEC-068)")
class SessionManagementAccessTest {

  private static final PermissionName ADMIN_SESSIONS = new PermissionName("admin:sessions");
  private static final RoleName ADMIN = new RoleName("ADMIN");

  private final SessionManagementAccess evaluator = new SessionManagementAccess();

  /** The subject of a navigation is bound to the session; its tenant decides the scope (SC019). */
  @BeforeEach
  void signedIn() {
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    InMemorySubjectStore subjects = new InMemorySubjectStore();
    subjects.setCurrentSubject("alice", String.class);
    SubjectStores.setSubjectStore(subjects);
  }

  @AfterEach
  void reset() {
    SessionManagementContext.reset();
    SubjectStores.reset();
    JCustosServiceResolver.resetAll();
  }

  private static AccessContext context(Optional<JCustosSubject> subject) {
    return new AccessContext(subject, "vaadin-route", "session-management", "navigate", Map.of());
  }

  private static JCustosSubject subject(Set<RoleName> roles, Set<PermissionName> permissions) {
    return new JCustosSubject("alice", "Alice", roles, permissions);
  }

  @Test
  @DisplayName("no published requirement → Forbidden, never open")
  void noRequirementForbidden() {
    AuthorizationDecision decision = evaluator.evaluate(
        context(Optional.of(subject(Set.of(ADMIN), Set.of(ADMIN_SESSIONS)))), null);
    AuthorizationDecision.Forbidden forbidden = assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
    assertEquals(SessionManagementAccess.REASON_NO_REQUIREMENT, forbidden.reason());
  }

  @Test
  @DisplayName("requirement published, no subject → Unauthenticated")
  void noSubjectUnauthenticated() {
    SessionManagementContext.publish(new InMemorySessionStore(), null, Requirement.permission(ADMIN_SESSIONS));
    AuthorizationDecision decision = evaluator.evaluate(context(Optional.empty()), null);
    AuthorizationDecision.Unauthenticated unauthenticated =
        assertInstanceOf(AuthorizationDecision.Unauthenticated.class, decision);
    assertEquals(SessionManagementAccess.REASON_UNAUTHENTICATED, unauthenticated.reason());
  }

  @Test
  @DisplayName("subject without the permission → Forbidden")
  void subjectWithoutPermissionForbidden() {
    SessionManagementContext.publish(new InMemorySessionStore(), null, Requirement.permission(ADMIN_SESSIONS));
    AuthorizationDecision decision = evaluator.evaluate(
        context(Optional.of(subject(Set.of(ADMIN), Set.of()))), null);
    AuthorizationDecision.Forbidden forbidden = assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
    assertEquals(SessionManagementAccess.REASON_NOT_MET, forbidden.reason());
  }

  @Test
  @DisplayName("subject holding the permission → Granted")
  void subjectWithPermissionGranted() {
    SessionManagementContext.publish(new InMemorySessionStore(), null, Requirement.permission(ADMIN_SESSIONS));
    AuthorizationDecision decision = evaluator.evaluate(
        context(Optional.of(subject(Set.of(), Set.of(ADMIN_SESSIONS)))), null);
    assertInstanceOf(AuthorizationDecision.Granted.class, decision);
  }

  @Test
  @DisplayName("SC063: a terminal wildcard and an inherited role meet the requirement, as on REST")
  void wildcardAndHierarchyGranted() {
    SessionManagementContext.publish(new InMemorySessionStore(), null, Requirement.permission(ADMIN_SESSIONS));
    assertInstanceOf(AuthorizationDecision.Granted.class, evaluator.evaluate(
            context(Optional.of(subject(Set.of(), Set.of(new PermissionName("admin:*"))))), null),
        "@RequiresPermission(\"admin:sessions\") admits admin:* - the route must not refuse it");
    assertInstanceOf(AuthorizationDecision.Forbidden.class, evaluator.evaluate(
            context(Optional.of(subject(Set.of(), Set.of(new PermissionName("adm:*"))))), null),
        "adm:* does not cover admin:sessions");

    SessionManagementContext.reset();
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(new RoleName("SUPER_ADMIN")).inheritsFrom(ADMIN).build());
    SessionManagementContext.publish(new InMemorySessionStore(), null, Requirement.role(ADMIN));
    assertInstanceOf(AuthorizationDecision.Granted.class, evaluator.evaluate(
        context(Optional.of(subject(Set.of(new RoleName("SUPER_ADMIN")), Set.of()))), null));
  }

  @Test
  @DisplayName("SC019 tenant scope, tenant not resolvable → Forbidden with tenant-unresolved")
  void unresolvedTenantForbidden() {
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override public TenantId tenantFor(String subject) {
        return null;
      }
    });
    SessionManagementContext.publish(new InMemorySessionStore(), null, Requirement.permission(ADMIN_SESSIONS));
    AuthorizationDecision decision = evaluator.evaluate(
        context(Optional.of(subject(Set.of(), Set.of(ADMIN_SESSIONS)))), null);
    AuthorizationDecision.Forbidden forbidden = assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
    assertEquals(SessionManagementAccess.REASON_TENANT_UNRESOLVED, forbidden.reason());
    assertEquals("session-management:tenant-unresolved", SessionManagementAccess.REASON_TENANT_UNRESOLVED);
  }

  @Test
  @DisplayName("SC019 allTenants needs no tenant → Granted")
  void allTenantsNeedsNoTenant() {
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    SessionManagementContext.publish(new InMemorySessionStore(), null,
        Requirement.permission(ADMIN_SESSIONS), SessionManagementScope.allTenants());
    AuthorizationDecision decision = evaluator.evaluate(
        context(Optional.of(subject(Set.of(), Set.of(ADMIN_SESSIONS)))), null);
    assertInstanceOf(AuthorizationDecision.Granted.class, decision);
    assertSame(SessionManagementScope.allTenants(), SessionManagementContext.scope());
  }

  @Test
  @DisplayName("SC019 a second publish with another scope is refused (ER43)")
  void otherScopeConflicts() {
    InMemorySessionStore store = new InMemorySessionStore();
    SessionManagementContext.publish(store, null, Requirement.permission(ADMIN_SESSIONS));
    assertSame(SessionManagementScope.currentTenant(), SessionManagementContext.scope());
    assertThrows(IllegalStateException.class, () -> SessionManagementContext.publish(store, null,
        Requirement.permission(ADMIN_SESSIONS), SessionManagementScope.allTenants()));
    assertSame(SessionManagementScope.currentTenant(), SessionManagementContext.scope());
  }

  @Test
  @DisplayName("an empty requirement publishes nothing — the route stays closed")
  void emptyRequirementPublishesNothing() {
    SessionManagementContext.publish(new InMemorySessionStore(), null, Requirement.none());
    assertTrue(SessionManagementContext.requirement().isEmpty());
    AuthorizationDecision decision = evaluator.evaluate(
        context(Optional.of(subject(Set.of(ADMIN), Set.of(ADMIN_SESSIONS)))), null);
    assertInstanceOf(AuthorizationDecision.Forbidden.class, decision);
  }
}
