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
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC042 (00.87.00, CWE-488, CWE-668): a token credential store that holds one credential for the
 * whole process is reported by the bootstrap - ERROR in STRICT, where it is not installed and the
 * start is refused, WARNING in PRODUCTION, INFO in DEVELOPMENT. Real bootstrap, no mocks.
 */
@DisplayName("SC042 - the bootstrap reports a process-wide token credential store")
class StandaloneProcessWideStoreBootstrapTest {

  private static final String PROCESS_WIDE = "propagation/store-process-wide";

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  private static StandaloneJCustosBootstrap hardened(JCustosBootstrapMode mode) {
    return StandaloneSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
        .bruteForce(new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore()));
  }

  private static boolean reported(List<JCustosBootstrapWarning> warnings, Severity severity) {
    return warnings.stream()
        .anyMatch(w -> PROCESS_WIDE.equals(w.code()) && w.severity() == severity);
  }

  @Test
  @DisplayName("STRICT refuses the in-memory store and does not install it")
  // the hardened configuration starts in STRICT with the thread-bound store (see below), so the
  // process-wide store is the only reason for the refusal
  void strictRefuses() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> hardened(JCustosBootstrapMode.STRICT)
            .propagation(p -> p.credentialStore(new InMemoryTokenCredentialStore()))
            .install());
    assertTrue(reported(refused.warnings(), Severity.ERROR), refused.warnings().toString());
    assertTrue(refused.warnings().stream()
            .filter(w -> w.severity() == Severity.ERROR)
            .allMatch(w -> PROCESS_WIDE.equals(w.code())), refused.warnings().toString());
    Optional<?> installed = JCustosServiceResolver.findTokenCredentialStore();
    assertFalse(installed.filter(InMemoryTokenCredentialStore.class::isInstance).isPresent(),
        "the process-wide store is left behind: " + installed);
  }

  @Test
  @DisplayName("PRODUCTION starts and lists the finding as WARNING")
  void productionWarns() {
    JCustosRuntime runtime = hardened(JCustosBootstrapMode.PRODUCTION)
        .propagation(p -> p.credentialStore(new InMemoryTokenCredentialStore()))
        .install();
    assertTrue(reported(runtime.warnings(), Severity.WARNING), runtime.log());
  }

  @Test
  @DisplayName("DEVELOPMENT starts and lists the finding as INFO")
  void developmentInforms() {
    JCustosRuntime runtime = hardened(JCustosBootstrapMode.DEVELOPMENT)
        .propagation(p -> p.credentialStore(new InMemoryTokenCredentialStore()))
        .install();
    assertTrue(reported(runtime.warnings(), Severity.INFO), runtime.log());
  }

  @Test
  @DisplayName("STRICT with the thread-bound standalone store starts without the finding")
  void strictWithThreadLocalStoreStarts() {
    JCustosRuntime runtime = hardened(JCustosBootstrapMode.STRICT)
        .propagation(p -> p.credentialStore(new ThreadLocalTokenCredentialStore()))
        .install();
    assertFalse(runtime.warnings().stream()
            .anyMatch(w -> PROCESS_WIDE.equals(w.code())),
        runtime.log());
  }
}
