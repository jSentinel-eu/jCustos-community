package eu.jsentinel.jcustos.dx.rest.bootstrap;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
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

/**
 * SL121 (CWE-778): {@code RestSecurity.bootstrap()} with
 * {@code .audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))} reports
 * {@code audit/noop-service} - refused in STRICT, an ERROR in PRODUCTION, a WARNING in
 * DEVELOPMENT. Until 00.87.00 the explicit no-op passed STRICT, while the same gap without
 * {@code .audit(...)} was refused as {@code audit/noop-fallback}. Real bootstraps; no mocks.
 */
@DisplayName("SL121 - RestSecurity.bootstrap() reports an explicit NoopJCustosAuditService")
class RestNoopAuditServiceBootstrapTest {

  private static final String AUDIT_NOOP_SERVICE = "audit/noop-service";
  private static final RestSubjectResolver ANONYMOUS = request -> Optional.empty();

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  private static RestJCustosBootstrap noopAudit(JCustosBootstrapMode mode) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(ANONYMOUS)
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .sessions(s -> s.lifetimeBoundByToken())
        .audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE));
  }

  private static Optional<Severity> severity(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> AUDIT_NOOP_SERVICE.equals(w.code()))
        .map(JCustosBootstrapWarning::severity).findFirst();
  }

  @Test
  @DisplayName("STRICT refuses to start")
  void strict_refuses() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> noopAudit(JCustosBootstrapMode.STRICT).install());

    assertEquals(Optional.of(Severity.ERROR), severity(refused.warnings()),
        refused.warnings().toString());
  }

  @Test
  @DisplayName("PRODUCTION reports an ERROR, DEVELOPMENT a WARNING; the source stays bootstrap-explicit")
  void productionAndDevelopment() {
    JCustosRuntime production = noopAudit(JCustosBootstrapMode.PRODUCTION).install();
    assertEquals(Optional.of(Severity.ERROR), severity(production.warnings()));
    RegisteredJCustosService audit = production.services().stream()
        .filter(s -> s.spi() == JCustosAuditService.class).findFirst().orElseThrow();
    assertEquals(NoopJCustosAuditService.class, audit.impl());

    JCustosServiceResolver.resetAll();
    JCustosRuntime development = noopAudit(JCustosBootstrapMode.DEVELOPMENT).install();
    assertEquals(Optional.of(Severity.WARNING), severity(development.warnings()));
  }
}
