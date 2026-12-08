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
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneJCustosBootstrapImpl.THREAD_PROPAGATION_WITH_SHARED_STORE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB59 (00.84.30, CWE-362, CWE-613): {@code inheritOnSubmit()} must not rebind or restore the
 * subject in a store that all threads share. Before the fix the wrapper restored the logged-out
 * user after the task (A) and replaced the identity of the next user while the task ran (B).
 * Real classes only: a shared {@link ConcurrentHashMap} store, the real {@link StandaloneLoginFlow}
 * with {@link FakeAuthenticationService}, a single-thread executor and latches.
 */
class StandaloneSharedStorePropagationTest {

  private static final long WAIT_SECONDS = 5;

  /** One entry per process: every thread sees the same login state. Not thread-confined. */
  static final class SharedSubjectStore implements SubjectStore {
    private final Map<Class<?>, Object> entries = new ConcurrentHashMap<>();

    @Override
    public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(entries.get(subjectType)));
    }

    @Override
    public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      entries.put(subjectType, subject);
    }

    @Override
    public <T> void deleteCurrentSubject(Class<T> subjectType) {
      entries.remove(subjectType);
    }
  }

  private final SharedSubjectStore sharedStore = new SharedSubjectStore();
  private final FakeAuthenticationService<String, String> authentication =
      FakeAuthenticationService.<String, String>forType(String.class)
          .register("alice-secret", "alice")
          .register("bob-secret", "bob");
  private final StandaloneLoginFlow<String, String> loginFlow =
      new StandaloneLoginFlow<>(authentication, Clock.systemUTC());
  private ExecutorService pool;

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    StandaloneThreadPropagationContext.reset();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    if (pool != null) {
      pool.shutdownNow();
      pool = null;
    }
  }

  private JCustosRuntime installWith(SubjectStore store, JCustosBootstrapMode mode) {
    return bootstrap(store, mode).threadPropagation(t -> t.inheritOnSubmit()).install();
  }

  /** A configuration that STRICT accepts apart from the finding under test. */
  private StandaloneJCustosBootstrap bootstrap(SubjectStore store, JCustosBootstrapMode mode) {
    return StandaloneSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(store, String.class))
        .authentication(authentication)
        .authorization(new FakeAuthorizationService<String>())
        .subjectStore(store);
  }

  private Optional<String> currentUser() {
    return SubjectStores.subjectStore().currentSubject(String.class);
  }

  private void login(String user) {
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        loginFlow.login(user + "-secret", user));
  }

  /** Waits until every task submitted to the single worker before this call has finished. */
  private void drain() throws Exception {
    CompletableFuture<Void> done = new CompletableFuture<>();
    pool.execute(() -> done.complete(null));
    done.get(WAIT_SECONDS, TimeUnit.SECONDS);
  }

  @Test
  void logoutStaysEffectiveWhilePropagatedTaskRuns() throws Exception {
    installWith(sharedStore, JCustosBootstrapMode.DEVELOPMENT);
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    login("alice");

    CountDownLatch started = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    wrapped.execute(() -> {
      started.countDown();
      await(release);
    });
    assertTrue(started.await(WAIT_SECONDS, TimeUnit.SECONDS));

    loginFlow.logout();
    assertEquals(Optional.empty(), currentUser());
    release.countDown();
    drain();

    assertEquals(Optional.empty(), currentUser(),
        "the end of a propagated task must not restore the logged-out subject (SB59 A)");
  }

  @Test
  void queuedTaskDoesNotSwapInTheEarlierUser() throws Exception {
    installWith(sharedStore, JCustosBootstrapMode.DEVELOPMENT);
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    login("alice");

    CountDownLatch gate = new CountDownLatch(1);
    pool.execute(() -> await(gate));
    CountDownLatch aliceTaskRunning = new CountDownLatch(1);
    CountDownLatch aliceTaskFinish = new CountDownLatch(1);
    CompletableFuture<String> seenByTask = new CompletableFuture<>();
    wrapped.execute(() -> {
      seenByTask.complete(currentUser().orElse("<none>"));
      aliceTaskRunning.countDown();
      await(aliceTaskFinish);
    });

    loginFlow.logout();
    login("bob");
    assertEquals(Optional.of("bob"), currentUser());
    gate.countDown();

    assertTrue(aliceTaskRunning.await(WAIT_SECONDS, TimeUnit.SECONDS));
    assertEquals(Optional.of("bob"), currentUser(),
        "while alice's task runs, bob's thread must still see bob (SB59 B)");
    assertEquals("bob", seenByTask.get(WAIT_SECONDS, TimeUnit.SECONDS),
        "a shared store is not rebound; the task sees the shared login state");
    aliceTaskFinish.countDown();
    drain();

    assertEquals(Optional.of("bob"), currentUser());
  }

  @Test
  void bootstrapWarnsInDevelopmentForSharedStore() {
    JCustosRuntime runtime = installWith(sharedStore, JCustosBootstrapMode.DEVELOPMENT);

    List<JCustosBootstrapWarning> findings = runtime.warnings().stream()
        .filter(w -> THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code()))
        .toList();
    assertEquals(1, findings.size(), () -> "warnings: " + runtime.warnings());
    JCustosBootstrapWarning finding = findings.getFirst();
    assertEquals("standalone/thread-propagation-with-shared-store", finding.code());
    assertEquals(Severity.WARNING, finding.severity());
    assertTrue(finding.message().contains(SharedSubjectStore.class.getName()), finding.message());
    assertTrue(finding.suggestedFix().contains("ThreadLocalSubjectStore"), finding.suggestedFix());
  }

  @Test
  void bootstrapRefusesSharedStoreInStrict() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> installWith(sharedStore, JCustosBootstrapMode.STRICT));

    assertTrue(refused.warnings().stream()
            .anyMatch(w -> THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code())
                && w.severity() == Severity.ERROR),
        () -> "warnings: " + refused.warnings());
  }

  @Test
  void bootstrapReportsInMemorySubjectStoreToo() {
    JCustosRuntime runtime = installWith(new InMemorySubjectStore(), JCustosBootstrapMode.DEVELOPMENT);

    assertTrue(runtime.warnings().stream()
        .anyMatch(w -> THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code())));
  }

  @Test
  void sharedStoreWithoutInheritanceIsNotReported() {
    JCustosRuntime runtime = bootstrap(sharedStore, JCustosBootstrapMode.STRICT)
        .threadPropagation(t -> t.none())
        .install();

    assertFalse(runtime.warnings().stream()
        .anyMatch(w -> THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code())));
  }

  @Test
  void threadLocalStoreStillPropagatesWithoutFinding() throws Exception {
    JCustosRuntime runtime = installWith(new ThreadLocalSubjectStore(), JCustosBootstrapMode.STRICT);
    assertFalse(runtime.warnings().stream()
        .anyMatch(w -> THREAD_PROPAGATION_WITH_SHARED_STORE.equals(w.code())));

    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    login("alice");

    CompletableFuture<String> seenByTask = new CompletableFuture<>();
    wrapped.execute(() -> seenByTask.complete(currentUser().orElse("<none>")));
    assertEquals("alice", seenByTask.get(WAIT_SECONDS, TimeUnit.SECONDS));

    CompletableFuture<String> workerAfter = new CompletableFuture<>();
    pool.execute(() -> workerAfter.complete(currentUser().orElse("<clean>")));
    assertEquals("<clean>", workerAfter.get(WAIT_SECONDS, TimeUnit.SECONDS),
        "the worker entry must be cleared after the task");
    assertEquals(Optional.of("alice"), currentUser(), "the submitter keeps its own entry");
    loginFlow.logout();
  }

  @Test
  void threadConfinementOfTheShippedStores() {
    assertTrue(new ThreadLocalSubjectStore().threadConfined());
    assertFalse(new InMemorySubjectStore().threadConfined());
    assertFalse(sharedStore.threadConfined(), "the interface default is the safe answer");
  }

  private static void await(CountDownLatch latch) {
    try {
      if (!latch.await(WAIT_SECONDS, TimeUnit.SECONDS)) {
        throw new IllegalStateException("latch timed out");
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }
}
