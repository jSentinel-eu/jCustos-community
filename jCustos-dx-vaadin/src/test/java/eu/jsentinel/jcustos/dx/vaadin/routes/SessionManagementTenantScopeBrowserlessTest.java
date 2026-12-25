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

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.components.SecuredVisibility.Requirement;
import eu.jsentinel.jcustos.components.SessionManagementScope;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC019 (CWE-639, CWE-668): the {@code /session-management} route of the DX bootstrap shows
 * the acme administrator the acme sessions only, and revokes only those. Real bootstrap, real
 * {@link InMemorySessionStore}, real {@link SubjectIdResolver} with a tenant per account
 * ({@code acme-*} to {@code acme}, every other account to {@code beta}), the real access
 * evaluator; the subject directory is the {@code jCustos-test} fixture. Until 00.86.00 the
 * grid held the beta session as well and its Revoke button ended it.
 */
@DisplayName("SC019 - /session-management is limited to the administrator's tenant")
class SessionManagementTenantScopeBrowserlessTest extends BrowserlessTest {

  private static final PermissionName ADMIN_SESSIONS = new PermissionName("admin:sessions");
  private static final TenantId ACME = new TenantId("acme");
  private static final TenantId BETA = new TenantId("beta");
  private static final Instant T0 = Instant.parse("2026-12-22T08:00:00Z");

  private final InMemorySessionStore store = new InMemorySessionStore();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final AtomicBoolean tenantResolvable = new AtomicBoolean(true);

  private JCustosRuntime install(UnaryOperator<VaadinJCustosBootstrap> view) {
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    SubjectStores.reset();
    FakeAuthorizationService<String> authz = new FakeAuthorizationService<>();
    authz.putPermissions("acme-admin", Set.of(ADMIN_SESSIONS));
    JCustosRuntime runtime = view.apply(VaadinSecurity.bootstrap()
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(authz)
            .sessions(s -> s.storeBacked(store)))
        .install();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setSubjectIdResolver(new SubjectIdResolver<String>() {
      @Override public SubjectId resolve(String subject) {
        return SubjectId.of(subject);
      }

      @Override public TenantId tenantFor(String subject) {
        if (!tenantResolvable.get()) {
          return null;
        }
        return subject.startsWith("acme-") ? ACME : BETA;
      }
    });
    SubjectStores.subjectStore().setCurrentSubject("acme-admin", String.class);
    return runtime;
  }

  @BeforeEach
  void records() {
    store.save(record("sid-acme-1", "acme-admin", ACME));
    store.save(record("sid-acme-2", "acme-user", ACME));
    store.save(record("sid-beta-1", "beta-ceo", BETA));
  }

  @AfterEach
  void resetSecurity() {
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    SubjectStores.reset();
  }

  private static SessionRecord record(String sid, String subject, TenantId tenant) {
    return new SessionRecord(new SessionId(sid), SubjectId.of(subject), tenant, T0, T0,
        JCustosVersion.INITIAL, SessionStatus.ACTIVE);
  }

  private Set<String> rows(SessionManagementRoute view) {
    var grid = test(view.grid());
    return IntStream.range(0, grid.size()).mapToObj(i -> grid.getRow(i).sessionId().value())
        .collect(Collectors.toSet());
  }

  private static boolean hasWarning(JCustosRuntime runtime, String code) {
    return runtime.warnings().stream().map(JCustosBootstrapWarning::code).anyMatch(code::equals);
  }

  @Test
  @DisplayName("the default route lists the two acme sessions, revokes acme-user and leaves beta alone")
  void defaultRouteIsTenantScoped() {
    JCustosRuntime runtime = install(b -> b.sessionManagementView(Requirement.permission(ADMIN_SESSIONS)));
    SessionManagementRoute view = navigate(SessionManagementRoute.class);

    assertEquals(Set.of("sid-acme-1", "sid-acme-2"), rows(view));
    assertFalse(hasWarning(runtime, "session-management-view-all-tenants"));

    var grid = test(view.grid());
    int acmeUser = IntStream.range(0, grid.size())
        .filter(i -> grid.getRow(i).sessionId().value().equals("sid-acme-2")).findFirst().orElseThrow();
    test((Button) grid.renderCellComponent(acmeUser, "action")).click();

    assertEquals(SessionStatus.REVOKED,
        store.findById(new SessionId("sid-acme-2")).orElseThrow().status());
    assertEquals(SessionStatus.ACTIVE,
        store.findById(new SessionId("sid-beta-1")).orElseThrow().status());
  }

  @Test
  @DisplayName("allTenants lists all three sessions and is reported as a warning")
  void allTenantsIsExplicitAndReported() {
    JCustosRuntime runtime = install(b -> b.sessionManagementView(
        Requirement.permission(ADMIN_SESSIONS), SessionManagementScope.allTenants()));
    SessionManagementRoute view = navigate(SessionManagementRoute.class);

    assertEquals(Set.of("sid-acme-1", "sid-acme-2", "sid-beta-1"), rows(view));
    JCustosBootstrapWarning warning = runtime.warnings().stream()
        .filter(w -> w.code().equals("session-management-view-all-tenants")).findFirst().orElseThrow();
    assertEquals(Severity.WARNING, warning.severity());
  }

  @Test
  @DisplayName("an unresolvable tenant refuses the navigation with tenant-unresolved")
  void unresolvableTenantRefusesNavigation() {
    install(b -> b.sessionManagementView(Requirement.permission(ADMIN_SESSIONS)));
    tenantResolvable.set(false);

    UI.getCurrent().navigate(SessionManagementRoute.ROUTE_NAME);

    assertFalse(getCurrentView() instanceof SessionManagementRoute,
        "the route must not be shown; was " + getCurrentView().getClass().getSimpleName());
    assertTrue(audit.all(AccessDenied.class).stream()
            .anyMatch(d -> d.reason().contains(SessionManagementAccess.REASON_TENANT_UNRESOLVED)),
        "the refusal names the reason: " + audit.all(AccessDenied.class));
  }
}
