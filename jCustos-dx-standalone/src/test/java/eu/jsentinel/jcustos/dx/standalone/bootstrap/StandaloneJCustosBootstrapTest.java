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

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptStore;
import eu.jsentinel.jcustos.bruteforce.StoreBackedLoginAttemptPolicy;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StandaloneJCustosBootstrapTest {

  @TempDir
  Path storageDirectory;

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
    JCustosServiceResolver.setLoginAttemptPolicy(null);
    // R008 wires SubjectStores; clear the cached override so each test starts
    // from the SPI default and overrides don't leak between tests.
    SubjectStores.reset();
  }

  @Test
  void defaultSubjectStoreIsThreadLocal() {
    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .install();

    RegisteredJCustosService storeEntry = runtime.services().stream()
        .filter(s -> s.spi() == SubjectStore.class)
        .findFirst().orElseThrow();
    assertEquals(ThreadLocalSubjectStore.class, storeEntry.impl());
    // SL172: the store the resolver hands out, found through META-INF/services - not a stand-in
    // the bootstrap instantiated for the report
    assertFalse(storeEntry.defaulted(), "the registered ThreadLocalSubjectStore is not a default");
    assertEquals("spi-registered", storeEntry.source());
    assertSame(SubjectStores.subjectStore().getClass(), storeEntry.impl());
  }

  @Test
  void customSubjectStoreOverridesDefault() {
    InMemorySubjectStore customStore = new InMemorySubjectStore();
    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectStore(customStore)
        .install();

    RegisteredJCustosService storeEntry = runtime.services().stream()
        .filter(s -> s.spi() == SubjectStore.class)
        .findFirst().orElseThrow();
    assertEquals(InMemorySubjectStore.class, storeEntry.impl());
    assertFalse(storeEntry.defaulted());
    assertEquals("bootstrap-explicit", storeEntry.source());
  }

  @Test
  void customSubjectStoreIsTheStoreTheResolverReturns() {
    // R008: the bug was that the custom store was reported but never wired,
    // so SubjectStores kept returning the SPI default ThreadLocalSubjectStore.
    InMemorySubjectStore customStore = new InMemorySubjectStore();
    StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectStore(customStore)
        .install();

    assertSame(customStore, SubjectStores.subjectStore(),
        "the custom store must be the one the resolver returns after install()");
  }

  @Test
  void defaultSubjectStoreResolvesToTheSpiThreadLocal() {
    // No explicit store: the resolver must fall back to the SPI default, not
    // a leaked override (caller-wins-else-default).
    StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .install();

    assertEquals(ThreadLocalSubjectStore.class, SubjectStores.subjectStore().getClass(),
        "without an explicit store the resolver must return the SPI ThreadLocalSubjectStore");
  }

  @Test
  void warningsEmptyOnHappyPath() {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosRuntime runtime = StandaloneSecurity.bootstrap()
          // SL120: without .mode(...) the bootstrap reports bootstrap/mode-defaulted, and
          // allow-by-omission is reported in every mode
          .mode(JCustosBootstrapMode.PRODUCTION)
          .denyByDefault(true)
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(new FakeAuthorizationService<String>())
          .audit(a -> a.logging()) // JS-SEC-080: without an audit trail the bootstrap now reports audit/noop-fallback
          // JS-SEC-124: without a LogoutService the bootstrap now reports logout/missing-service
          .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
          // SB80: with the in-memory default the bootstrap reports bruteforce/in-memory-standalone;
          // an application passes a persistent LoginAttemptStore here (RF02: an
          // InMemoryLoginAttemptStore is reported as well)
          .bruteForce(new StoreBackedLoginAttemptPolicy(storage.loginAttemptStore()))
          .install();

      assertNotNull(runtime);
      assertTrue(runtime.warnings().isEmpty(), runtime.warnings().toString());
    }
  }

  @Test
  void inMemoryThrottleIsReportedInTheBootstrapLog() {
    // SB80 (CWE-307): a CLI started once per login never reaches the threshold of an in-memory
    // throttle; the finding appears in DEVELOPMENT (INFO) and in STRICT (WARNING, still boots)
    for (JCustosBootstrapMode mode
        : List.of(JCustosBootstrapMode.DEVELOPMENT, JCustosBootstrapMode.STRICT)) {
      JCustosServiceResolver.resetAll();
      SubjectStores.reset();
      JCustosRuntime runtime = StandaloneSecurity.bootstrap()
          .mode(mode)
          .denyByDefault(true)
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(new FakeAuthorizationService<String>())
          .audit(a -> a.logging())
          .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
          .install();
      assertTrue(runtime.log().contains("bruteforce/in-memory-standalone"),
          mode + ": " + runtime.log());
    }

    // RF02 (CWE-307): a store-backed policy over an InMemoryLoginAttemptStore keeps its counters
    // on the heap as well - reported in STRICT (WARNING, still boots)
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosRuntime processScoped = StandaloneSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
        .bruteForce(new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore()))
        .install();
    assertEquals(1, processScoped.warnings().stream()
        .filter(w -> "bruteforce/in-memory-standalone".equals(w.code())
            && w.severity() == Severity.WARNING)
        .count(), processScoped.log());

    // a policy over a persistent store - the Eclipse-Store adapter - stays quiet
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDirectory)) {
      JCustosRuntime persistent = StandaloneSecurity.bootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .denyByDefault(true)
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(new FakeAuthorizationService<String>())
          .audit(a -> a.logging())
          .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
          .bruteForce(new StoreBackedLoginAttemptPolicy(storage.loginAttemptStore()))
          .install();
      assertFalse(persistent.log().contains("bruteforce/in-memory-standalone"), persistent.log());
    }
  }

  @Test
  void unboundedInMemoryAuditStoreRefusesStrictAndWarnsInProduction() {
    // SB66 (CWE-770): an unbounded InMemoryAuditEventStore keeps every audit event, many of them
    // triggered without a login, on the heap; STRICT refuses the start, PRODUCTION warns and boots
    JCustosServiceResolver.resetAll();
    JCustosBootstrapException strict = assertThrows(JCustosBootstrapException.class,
        () -> hardenedBootstrap(JCustosBootstrapMode.STRICT)
            .audit(a -> a.storeBacked(new InMemoryAuditEventStore()))
            .install());
    assertTrue(strict.warnings().stream().anyMatch(w -> "audit/in-memory-store-unbounded".equals(w.code())
        && w.severity() == Severity.ERROR), strict.warnings().toString());

    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosRuntime production = hardenedBootstrap(JCustosBootstrapMode.PRODUCTION)
        .audit(a -> a.storeBacked(new InMemoryAuditEventStore()))
        .install();
    assertTrue(production.warnings().stream().anyMatch(w -> "audit/in-memory-store-unbounded".equals(w.code())
        && w.severity() == Severity.WARNING), production.log());

    // with an explicit capacity STRICT boots without the finding
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    JCustosRuntime bounded = hardenedBootstrap(JCustosBootstrapMode.STRICT)
        .audit(a -> a.storeBacked(new InMemoryAuditEventStore(1000)))
        .install();
    assertFalse(bounded.log().contains("audit/in-memory-store-unbounded"), bounded.log());
  }

  private static StandaloneJCustosBootstrap hardenedBootstrap(JCustosBootstrapMode mode) {
    return StandaloneSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .logout(new SubjectClearingLogoutService<>(SubjectStores.subjectStore(), String.class))
        .bruteForce(new StoreBackedLoginAttemptPolicy(new InMemoryLoginAttemptStore()));
  }

  // ── V00.74 A2.3 threadPropagation / interactiveLogin ───────────

  @Test
  void threadPropagation_publishesStrategyAndRuntimeEntry() {
    StandaloneThreadPropagationContext.reset();
    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();

    ThreadPropagationStrategy s = StandaloneThreadPropagationContext.strategy().orElseThrow();
    assertEquals(ThreadPropagationMode.INHERIT_ON_SUBMIT, s.mode());
    assertTrue(runtime.services().stream()
        .anyMatch(r -> StandaloneThreadPropagationContext.class.equals(r.spi())
            && ThreadPropagationStrategy.class.equals(r.impl())
            && r.source().startsWith("bootstrap-thread-propagation=INHERIT_ON_SUBMIT")));
  }

  @Test
  void threadPropagation_inheritOnSubmit_bindsSubjectOnWorker() throws Exception {
    StandaloneThreadPropagationContext.reset();
    // SB59: propagation needs a thread-confined store. With the shared
    // InMemorySubjectStore the worker saw the subject without any
    // propagation, so the test proved nothing; the ThreadLocalSubjectStore
    // makes the worker's view depend on the wrapper.
    StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectStore(new ThreadLocalSubjectStore())
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();

    // R13: bind the subject under the application's subject type (String here),
    // exactly the way StandaloneLoginFlow#login does — NOT under
    // JCustosSubject.class. Before the fix the propagation captured under
    // JCustosSubject.class and so missed real logins, leaving the worker
    // unbound ("<unbound>") even though the feature looked wired.
    SubjectStores.subjectStore().setCurrentSubject("alice", String.class);

    var pool = java.util.concurrent.Executors.newSingleThreadExecutor();
    try {
      java.util.concurrent.Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
      java.util.concurrent.CompletableFuture<String> observed = new java.util.concurrent.CompletableFuture<>();
      wrapped.execute(() -> observed.complete(
          SubjectStores.findSubjectStore()
              .flatMap(st -> st.currentSubject(String.class))
              .orElse("<unbound>")));
      assertEquals("alice", observed.get(2, java.util.concurrent.TimeUnit.SECONDS),
          "the worker must see the subject bound under the application subject type");
    } finally {
      pool.shutdownNow();
      SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    }
  }

  @Test
  void threadPropagation_inheritOnSubmit_clearsWorkerBinding() throws Exception {
    // A worker with no prior binding must be left clean (deleteCurrentSubject)
    // after a propagated task. This requires per-thread semantics, so use the
    // real ThreadLocalSubjectStore (the SPI default) — not the shared
    // InMemorySubjectStore, where every thread sees the same binding.
    StandaloneThreadPropagationContext.reset();
    StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectStore(new ThreadLocalSubjectStore())
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();
    SubjectStores.subjectStore().setCurrentSubject("submitter", String.class);

    var pool = java.util.concurrent.Executors.newSingleThreadExecutor();
    try {
      java.util.concurrent.Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
      // run once so the single worker thread has executed a propagated task
      java.util.concurrent.CompletableFuture<String> first = new java.util.concurrent.CompletableFuture<>();
      wrapped.execute(() -> first.complete(
          SubjectStores.findSubjectStore().flatMap(st -> st.currentSubject(String.class)).orElse("<unbound>")));
      assertEquals("submitter", first.get(2, java.util.concurrent.TimeUnit.SECONDS));
      // the worker thread must be clean again (no prior binding -> deleted)
      java.util.concurrent.CompletableFuture<String> after = new java.util.concurrent.CompletableFuture<>();
      pool.execute(() -> after.complete(
          SubjectStores.findSubjectStore().flatMap(st -> st.currentSubject(String.class)).orElse("<clean>")));
      assertEquals("<clean>", after.get(2, java.util.concurrent.TimeUnit.SECONDS),
          "the worker's binding must be cleared after a propagated task with no prior binding");
    } finally {
      pool.shutdownNow();
      SubjectStores.subjectStore().deleteCurrentSubject(String.class);
    }
  }

  @Test
  void threadPropagation_default_passthrough() {
    StandaloneThreadPropagationContext.reset();
    java.util.concurrent.Executor pool = java.util.concurrent.Executors.newSingleThreadExecutor();
    java.util.concurrent.Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    assertEquals(pool, wrapped, "without published strategy, wrap() must be a pass-through");
  }

  @Test
  void interactiveLogin_publishesConfigurationAndRuntimeEntry() {
    StandaloneInteractiveLoginContext.reset();
    InteractiveLoginPrompt prompt = msg -> new InteractiveLoginPrompt.Credentials(
        "alice", new char[]{'s', 'e', 'c'});
    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .interactiveLogin(l -> l.prompt(prompt).maxAttempts(3))
        .install();

    InteractiveLoginConfiguration cfg = StandaloneInteractiveLoginContext.configuration().orElseThrow();
    assertEquals(prompt, cfg.prompt());
    assertEquals(3, cfg.maxAttempts());
    assertTrue(runtime.services().stream()
        .anyMatch(r -> StandaloneInteractiveLoginContext.class.equals(r.spi())
            && InteractiveLoginConfiguration.class.equals(r.impl())));
  }

  @Test
  void interactiveLogin_missingPromptRejected() {
    org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
        () -> StandaloneSecurity.bootstrap()
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .interactiveLogin(l -> l.maxAttempts(2))
            .install());
  }

  @Test
  void interactiveLogin_negativeMaxAttemptsRejected() {
    org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
        () -> StandaloneSecurity.bootstrap().interactiveLogin(l -> l.maxAttempts(-1)));
  }

  // ── V00.74.20 P015 mutation-lift: assert resolver state after install() ────

  @Test
  void install_publishesAuthnAuthzToServiceResolver() {
    AuthenticationService<String, String> authn = FakeAuthenticationService.forType(String.class);
    AuthorizationService<String> authz = new FakeAuthorizationService<>();

    JCustosRuntime runtime = StandaloneSecurity.bootstrap()
        .authentication(authn)
        .authorization(authz)
        .install();

    assertNotNull(runtime);
    // Kills the VoidMethodCallMutator that drops the
    // JCustosServiceResolver.setAuthenticationService(...) call inside
    // StandaloneJCustosBootstrapImpl.install() — if the call is gone,
    // the global resolver returns its empty default and these
    // assertions fail.
    assertEquals(authn, JCustosServiceResolver.authenticationService(),
        "install() must publish the AuthenticationService to JCustosServiceResolver");
    assertEquals(authz, JCustosServiceResolver.authorizationService(),
        "install() must publish the AuthorizationService to JCustosServiceResolver");
  }
}
