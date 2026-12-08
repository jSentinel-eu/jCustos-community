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
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionDecision;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicyDecision;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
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
 * SB28 (CWE-684, CWE-613, CWE-636): a custom {@code .sessions(s -> s.policy(...))} that
 * implements only the abstract {@code beforeNavigation} inherits an {@code evaluate} that keeps
 * every session {@code Active}, and as a custom policy it replaces the secure default. The
 * bootstrap reports it as {@code sessions/policy-without-evaluate}: an ERROR in PRODUCTION and
 * STRICT, so STRICT refuses to boot, and a WARNING otherwise. Real bootstrap, real policies.
 */
@DisplayName("RestSecurity.bootstrap().sessions(s -> s.policy(...)) - a policy without evaluate (SB28)")
class RestSessionPolicyWithoutEvaluateBootstrapTest {

  private static final String CODE = "sessions/policy-without-evaluate";

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  private static RestJCustosBootstrap bootstrap(JCustosBootstrapMode mode, SessionPolicy<?> policy) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        // SB60: a lambda resolver would itself be reported as rest/session-lifetime-inert
        .subjectResolver(new MetadataResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .sessions(s -> s.policy(policy));
  }

  @Test
  @DisplayName("STRICT refuses to boot with the finding as ERROR, naming the policy")
  void strict_refusesToBoot() {
    JCustosBootstrapException failure = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(JCustosBootstrapMode.STRICT, new BeforeNavigationOnlyPolicy()).install());

    JCustosBootstrapWarning finding = failure.warnings().stream()
        .filter(w -> CODE.equals(w.code())).findFirst().orElseThrow();
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.message().contains(BeforeNavigationOnlyPolicy.class.getName()),
        finding.message());
    assertTrue(finding.message().contains("evaluate(SessionMetadata)"), finding.message());
  }

  @Test
  @DisplayName("PRODUCTION reports the finding as ERROR")
  void production_reportsError() {
    JCustosRuntime runtime =
        bootstrap(JCustosBootstrapMode.PRODUCTION, new BeforeNavigationOnlyPolicy()).install();

    assertEquals(Optional.of(Severity.ERROR), finding(runtime.warnings()));
  }

  @Test
  @DisplayName("DEVELOPMENT boots and reports the same finding as WARNING")
  void development_reportsWarning() {
    JCustosRuntime runtime =
        bootstrap(JCustosBootstrapMode.DEVELOPMENT, new BeforeNavigationOnlyPolicy()).install();

    assertEquals(Optional.of(Severity.WARNING), finding(runtime.warnings()));
  }

  @Test
  @DisplayName("control: TimeoutSessionPolicy and a policy delegating evaluate to it boot STRICT without the finding")
  void enforcingPolicies_noFinding() {
    JCustosRuntime timeout = bootstrap(JCustosBootstrapMode.STRICT,
        TimeoutSessionPolicy.secureDefault("/login")).install();
    JCustosServiceResolver.resetAll();
    JCustosRuntime delegating = bootstrap(JCustosBootstrapMode.STRICT,
        new DelegatingToTimeout()).install();

    assertEquals(Optional.empty(), finding(timeout.warnings()));
    assertEquals(Optional.empty(), finding(delegating.warnings()));
  }

  @Test
  @DisplayName("control: an explicit NoopSessionPolicy is the deliberate opt-out and not this finding")
  void noop_isNotThisFinding() {
    JCustosRuntime runtime =
        bootstrap(JCustosBootstrapMode.DEVELOPMENT, NoopSessionPolicy.instance()).install();

    assertEquals(Optional.empty(), finding(runtime.warnings()));
  }

  private static Optional<Severity> finding(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code()))
        .map(JCustosBootstrapWarning::severity).findFirst();
  }

  /**
   * Resolves no subject, but overrides resolveSessionMetadata, so the bootstrap does not
   * report rest/session-lifetime-inert and the policy is the only finding.
   */
  static final class MetadataResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.empty();
    }

    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      return Optional.empty();
    }
  }

  /** Written after the class contract of SessionPolicy: the timeout lives in beforeNavigation. */
  static final class BeforeNavigationOnlyPolicy implements SessionPolicy<Object> {
    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      return new SessionDecision.Invalidate("idle", "/login");
    }
  }

  /** One of the documented remedies: delegate the lifetime check to the shipped policy. */
  static final class DelegatingToTimeout implements SessionPolicy<Object> {
    private final TimeoutSessionPolicy<Object> delegate = TimeoutSessionPolicy.secureDefault("/login");

    @Override
    public SessionDecision beforeNavigation(SessionContext<Object> context) {
      return SessionDecision.Continue.INSTANCE;
    }

    @Override
    public SessionPolicyDecision evaluate(SessionMetadata metadata) {
      return delegate.evaluate(metadata);
    }
  }
}
