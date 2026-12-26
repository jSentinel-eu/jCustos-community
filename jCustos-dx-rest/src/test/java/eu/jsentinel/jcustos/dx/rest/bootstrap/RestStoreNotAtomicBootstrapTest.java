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
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LegacyLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptKey;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL014 (CWE-367, CWE-307) through the real REST adapter: {@code RestSecurity.bootstrap()} with a
 * {@link StoreBackedLoginAttemptPolicy} over a store that extends {@link LegacyLoginAttemptStore}
 * reports {@code bruteforce/store-not-atomic} - STRICT refuses to boot with it as ERROR, PRODUCTION
 * boots and reports it as WARNING (decision SL014-D1) - and the shipped atomic store is not
 * reported. Real bootstrap, real stores.
 */
@DisplayName("RestSecurity.bootstrap() - a login-attempt store without atomic attempt operations (SL014)")
class RestStoreNotAtomicBootstrapTest {

  private static final String CODE = StoreBackedLoginAttemptPolicy.STORE_NOT_ATOMIC_CODE;

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  private static RestJCustosBootstrap bootstrap(JCustosBootstrapMode mode,
                                                LoginAttemptPolicy policy) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new RestSessionPolicyWithoutEvaluateBootstrapTest.MetadataResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .sessions(s -> s.policy(TimeoutSessionPolicy.secureDefault("/login")))
        .bruteForce(policy);
  }

  @Test
  @DisplayName("STRICT refuses to boot with the finding as ERROR")
  void strict_refusesToBoot() {
    JCustosBootstrapException failure = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(JCustosBootstrapMode.STRICT,
            new StoreBackedLoginAttemptPolicy(new CountersOnlyStore())).install());

    JCustosBootstrapWarning finding = failure.warnings().stream()
        .filter(w -> CODE.equals(w.code())).findFirst().orElseThrow();
    assertEquals(Severity.ERROR, finding.severity());
    assertTrue(finding.suggestedFix().contains("AtomicLoginAttemptStoreContract"),
        finding.suggestedFix());
  }

  @Test
  @DisplayName("PRODUCTION boots and reports the finding as WARNING (SL014-D1)")
  void production_reportsWarning() {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.PRODUCTION,
        new StoreBackedLoginAttemptPolicy(new CountersOnlyStore())).install();

    assertEquals(Optional.of(Severity.WARNING), finding(runtime.warnings()));
  }

  @Test
  @DisplayName("control: the shipped in-memory store boots STRICT without the finding")
  void atomicStore_noFinding() {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.STRICT,
        new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore())).install();

    assertEquals(Optional.empty(), finding(runtime.warnings()));
  }

  private static Optional<Severity> finding(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code()))
        .map(JCustosBootstrapWarning::severity).findFirst();
  }

  /** A store of one's own that keeps only the counter methods (SL014). */
  private static final class CountersOnlyStore extends LegacyLoginAttemptStore {
    private final InMemoryLoginAttemptStore counters = new InMemoryLoginAttemptStore();

    @Override
    public void recordFailure(LoginAttemptKey key, Instant at) {
      counters.recordFailure(key, at);
    }

    @Override
    public int failureCount(LoginAttemptKey key) {
      return counters.failureCount(key);
    }

    @Override
    public Optional<Instant> lastFailureAt(LoginAttemptKey key) {
      return counters.lastFailureAt(key);
    }

    @Override
    public void reset(LoginAttemptKey key) {
      counters.reset(key);
    }
  }
}
