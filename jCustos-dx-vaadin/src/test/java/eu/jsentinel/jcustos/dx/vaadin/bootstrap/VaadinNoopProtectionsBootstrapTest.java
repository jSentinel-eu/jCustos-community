package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL121 (CWE-778, CWE-613): {@code VaadinSecurity.bootstrap()} reports an audit trail and a
 * session lifetime that are switched off through a no-op - {@code audit/noop-service} and
 * {@code sessions/noop-policy}, a WARNING and an ERROR in PRODUCTION and STRICT. Until 00.87.00
 * both started STRICT without a finding. Real bootstraps, real services; no mocks.
 */
@DisplayName("SL121 - VaadinSecurity.bootstrap() reports a no-op audit service and a no-op session policy")
class VaadinNoopProtectionsBootstrapTest {

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    VaadinSessionRevocation.useSessionStore(null);
    VaadinAuthenticationAssurance.reset();
    SubjectStores.reset();
  }

  private static VaadinJCustosBootstrap bootstrap(JCustosBootstrapMode mode) {
    return VaadinSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class));
  }

  private static Optional<JCustosBootstrapWarning> finding(List<JCustosBootstrapWarning> warnings,
                                                           String code) {
    return warnings.stream().filter(w -> code.equals(w.code())).findFirst();
  }

  @Test
  @DisplayName("STRICT with .securityAuditService(NoopJCustosAuditService) is refused with audit/noop-service")
  void strictNoopAudit_isRefused() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(JCustosBootstrapMode.STRICT)
            .audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))
            .install());

    assertEquals(Optional.of(Severity.ERROR),
        finding(refused.warnings(), "audit/noop-service").map(JCustosBootstrapWarning::severity),
        refused.warnings().toString());
  }

  @Test
  @DisplayName("STRICT with .storeBacked(...).policy(NoopSessionPolicy) is refused with sessions/noop-policy")
  void strictNoopSessionPolicy_isRefused() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(JCustosBootstrapMode.STRICT)
            .audit(a -> a.logging())
            .sessions(s -> s.storeBacked(new InMemorySessionStore())
                .policy(NoopSessionPolicy.instance()))
            .install());

    assertEquals(Optional.of(Severity.ERROR),
        finding(refused.warnings(), "sessions/noop-policy").map(JCustosBootstrapWarning::severity),
        refused.warnings().toString());
  }

  @Test
  @DisplayName("DEVELOPMENT starts with both opt-outs and reports them as WARNINGs")
  void developmentStartsWithWarnings() {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT)
        .audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))
        .sessions(s -> s.storeBacked(new InMemorySessionStore())
            .policy(NoopSessionPolicy.instance()))
        .install();

    assertEquals(Optional.of(Severity.WARNING),
        finding(runtime.warnings(), "audit/noop-service").map(JCustosBootstrapWarning::severity));
    assertEquals(Optional.of(Severity.WARNING),
        finding(runtime.warnings(), "sessions/noop-policy").map(JCustosBootstrapWarning::severity));
  }

  @Test
  @DisplayName("counter-check: logging audit and the secure default session policy - neither finding")
  void secureDefaults_noFinding() {
    // DEVELOPMENT, so the gates of an incomplete Vaadin test setup do not refuse the start
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT)
        .audit(a -> a.logging())
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();

    assertTrue(finding(runtime.warnings(), "audit/noop-service").isEmpty());
    assertTrue(finding(runtime.warnings(), "sessions/noop-policy").isEmpty());
    assertEquals(Optional.of(Severity.INFO), finding(runtime.warnings(),
        "sessions/no-timeout-policy").map(JCustosBootstrapWarning::severity));
  }
}
