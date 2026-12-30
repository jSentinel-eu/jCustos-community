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
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PIT V00.87.00: the branches of {@code StandaloneThreadPropagationContext.wrap} that the SC017
 * and RF10 tests do not reach - an anonymous task and a shared store on the submitting thread, a
 * task that throws on the submitting thread (the {@code finally} paths, also after a logout), a
 * restore that fails there, the binding and token slot of a deferred anonymous run, a
 * thread-confined store other than {@link ThreadLocalSubjectStore} on a worker, and the
 * once-per-process warnings with {@code reset()}. Real stores, the real {@link StandaloneLoginFlow}, JDK executors and an
 * executor that defers its tasks to a list; the log lines are read from {@code System.err},
 * where the test binding slf4j-simple writes them. No mocking framework.
 */
@DisplayName("StandaloneThreadPropagationContext.wrap - remaining branches (PIT V00.87.00)")
class StandaloneThreadPropagationBranchesTest {

  private static final long WAIT_SECONDS = 5;
  private static final String NONE = "<none>";
  private static final String SHARED_STORE_WARNING = "is not thread-confined; tasks run without";
  private static final String FOREIGN_BINDING_WARNING = "outside a propagated task";

  private final FakeAuthenticationService<String, String> authentication =
      FakeAuthenticationService.<String, String>forType(String.class)
          .register("alice-secret", "alice")
          .register("bob-secret", "bob");
  private final StandaloneLoginFlow<String, String> flow =
      new StandaloneLoginFlow<>(authentication, Clock.systemUTC());
  private ExecutorService pool;

  /**
   * A thread-confined store that is not a {@link ThreadLocalSubjectStore}. Once
   * {@link #failNextSet} is armed, the next {@code setCurrentSubject} throws, as a store whose
   * backing write fails would.
   */
  private static final class OwnThreadConfinedStore implements SubjectStore {
    private final ThreadLocal<Map<Class<?>, Object>> entries = ThreadLocal.withInitial(HashMap::new);
    private final AtomicBoolean failNextSet = new AtomicBoolean();

    @Override
    public <T> Optional<T> currentSubject(Class<T> subjectType) {
      return Optional.ofNullable(subjectType.cast(entries.get().get(subjectType)));
    }

    @Override
    public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
      if (failNextSet.getAndSet(false)) {
        throw new IllegalStateException("store write failed");
      }
      entries.get().put(subjectType, subject);
    }

    @Override
    public <T> void deleteCurrentSubject(Class<T> subjectType) {
      entries.get().remove(subjectType);
    }

    @Override
    public boolean threadConfined() {
      return true;
    }
  }

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    if (pool != null) {
      pool.shutdownNow();
      pool = null;
    }
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    StandaloneThreadPropagationContext.reset();
  }

  private void install(SubjectStore store) {
    StandaloneSecurity.bootstrap()
        .authentication(authentication)
        .authorization(new FakeAuthorizationService<String>())
        .subjectStore(store)
        .threadPropagation(t -> t.inheritOnSubmit())
        .install();
  }

  private static String currentSubject() {
    return SubjectStores.findSubjectStore()
        .flatMap(s -> s.currentSubject(String.class))
        .orElse(NONE);
  }

  private static void bindHere(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  private static void unbindHere() {
    SubjectStores.subjectStore().deleteCurrentSubject(String.class);
  }

  /** A step whose log output is captured; it may throw. */
  @FunctionalInterface
  private interface Step {
    void run() throws Exception;
  }

  private static String stdErrWhile(Step step) throws Exception {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      step.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static long linesWith(String log, String text) {
    return log.lines().filter(line -> line.contains(text)).count();
  }

  private <V> V onRawWorker(java.util.concurrent.Callable<V> task) throws Exception {
    return pool.submit(task).get(WAIT_SECONDS, TimeUnit.SECONDS);
  }

  private static void runAndWait(Executor executor, Runnable task) throws Exception {
    CompletableFuture<Void> done = new CompletableFuture<>();
    executor.execute(() -> {
      try {
        task.run();
      } finally {
        done.complete(null);
      }
    });
    done.get(WAIT_SECONDS, TimeUnit.SECONDS);
  }

  @Test
  @DisplayName("an anonymous submitter's task runs on the submitting thread and binds nothing")
  void anonymousTaskOnTheSubmitter_runs() {
    install(new ThreadLocalSubjectStore());
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    AtomicBoolean ran = new AtomicBoolean();
    List<String> seen = new ArrayList<>();

    wrapped.execute(() -> {
      ran.set(true);
      seen.add(currentSubject());
    });

    assertTrue(ran.get(), "the task of an anonymous submitter must run");
    assertEquals(List.of(NONE), seen);
    assertEquals(NONE, currentSubject());
  }

  @Test
  @DisplayName("on the submitting thread a shared store is left alone, and the warning is logged once")
  void sharedStoreOnTheSubmitter_isLeftAloneAndWarnedOnce() throws Exception {
    InMemorySubjectStore shared = new InMemorySubjectStore();
    install(shared);
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    bindHere("erin");
    List<String> seen = new ArrayList<>();

    String log = stdErrWhile(() -> {
      wrapped.execute(() -> {
        seen.add(currentSubject());
        bindHere("frank");
      });
      wrapped.execute(() -> seen.add(currentSubject()));
    });

    assertEquals(List.of("erin", "frank"), seen,
        "a shared store is neither rebound nor restored: the task's own change stays");
    assertEquals("frank", currentSubject());
    assertEquals(1, linesWith(log, SHARED_STORE_WARNING), log);
    unbindHere();
  }

  @Test
  @DisplayName("reset() lets the shared-store warning be logged again")
  void resetRearmsTheSharedStoreWarning() throws Exception {
    install(new InMemorySubjectStore());
    bindHere("erin");
    String first = stdErrWhile(() ->
        StandaloneThreadPropagationContext.wrap(Runnable::run).execute(() -> { }));
    assertEquals(1, linesWith(first, SHARED_STORE_WARNING), first);

    StandaloneThreadPropagationContext.reset();
    StandaloneThreadPropagationContext.publish(
        new ThreadPropagationStrategy(ThreadPropagationMode.INHERIT_ON_SUBMIT));
    String second = stdErrWhile(() ->
        StandaloneThreadPropagationContext.wrap(Runnable::run).execute(() -> { }));
    assertEquals(1, linesWith(second, SHARED_STORE_WARNING),
        "after reset() the warning is logged once more: " + second);
    unbindHere();
  }

  @Test
  @DisplayName("on a worker a shared store is warned about only for a submitter with a subject")
  void sharedStoreOnAWorker_warnsOnlyForABoundSubmitter() throws Exception {
    install(new InMemorySubjectStore());
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);

    String anonymous = stdErrWhile(() -> runAndWait(wrapped, () -> { }));
    assertEquals(0, linesWith(anonymous, SHARED_STORE_WARNING),
        "an anonymous submitter needs no warning: " + anonymous);

    bindHere("erin");
    try {
      String bound = stdErrWhile(() -> runAndWait(wrapped, () -> { }));
      assertEquals(1, linesWith(bound, SHARED_STORE_WARNING), bound);
    } finally {
      unbindHere();
    }
  }

  @Test
  @DisplayName("a task that throws on the submitting thread still gets the submitter's entry back")
  void throwingTaskOnTheSubmitter_restoresTheEntry() {
    install(new ThreadLocalSubjectStore());
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    bindHere("erin");
    try {
      assertThrows(IllegalStateException.class, () -> wrapped.execute(() -> {
        bindHere("frank");
        throw new IllegalStateException("task failed");
      }));
      assertEquals("erin", currentSubject(),
          "the finally path must restore the submitter's own entry");
    } finally {
      unbindHere();
    }
  }

  @Test
  @DisplayName("a task that logs out and throws on the submitting thread does not get the entry back")
  void throwingTaskAfterLogoutOnTheSubmitter_isNotUndone() {
    install(new ThreadLocalSubjectStore());
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    flow.login("alice-secret", "alice");
    try {
      assertThrows(IllegalStateException.class, () -> wrapped.execute(() -> {
        flow.logout();
        throw new IllegalStateException("task failed");
      }));
      assertEquals(NONE, currentSubject(),
          "a logout inside the failed task must stay in force");
    } finally {
      unbindHere();
    }
  }

  @Test
  @DisplayName("a live subject keeps its token during a run on the submitting thread")
  void liveSubjectOnTheSubmitter_keepsItsToken() {
    install(new ThreadLocalSubjectStore());
    ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    bindHere("erin");
    tokens.bind(new BearerToken("synthetic-erin-token"));
    List<Optional<String>> seen = new ArrayList<>();
    try {
      wrapped.execute(() -> seen.add(tokens.current().map(TokenCredential::value)));
      assertEquals(List.of(Optional.of("synthetic-erin-token")), seen,
          "the subject is bound, so the task runs with the thread's token");
      assertEquals(Optional.of("synthetic-erin-token"), tokens.current().map(TokenCredential::value));
    } finally {
      tokens.clear();
      unbindHere();
    }
  }

  @Test
  @DisplayName("a deferred anonymous run that throws gives the thread its later entry and token back")
  void throwingDeferredRunAfterLogout_restoresTheLaterState() {
    install(new ThreadLocalSubjectStore());
    ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    List<Runnable> deferred = new ArrayList<>();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(deferred::add);
    List<Optional<String>> seenToken = new ArrayList<>();
    try {
      flow.login("bob-secret", "bob");
      wrapped.execute(() -> {
        seenToken.add(tokens.current().map(TokenCredential::value));
        throw new IllegalStateException("task failed");
      });
      flow.logout();
      bindHere("carol");
      tokens.bind(new BearerToken("synthetic-carol-token"));

      assertThrows(IllegalStateException.class, () -> deferred.get(0).run());

      assertEquals(List.of(Optional.empty()), seenToken,
          "the anonymous run must not carry the token of the thread's later user");
      assertEquals("carol", currentSubject());
      assertEquals(Optional.of("synthetic-carol-token"), tokens.current().map(TokenCredential::value),
          "the finally path must give the thread its later token back");
    } finally {
      tokens.clear();
      unbindHere();
    }
  }

  @Test
  @DisplayName("a deferred anonymous run whose task logs out leaves no token behind")
  void deferredRunThatLogsOut_clearsTheTokenSlot() {
    install(new ThreadLocalSubjectStore());
    ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    List<Runnable> deferred = new ArrayList<>();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(deferred::add);
    try {
      flow.login("bob-secret", "bob");
      wrapped.execute(() -> {
        flow.logout();
        tokens.bind(new BearerToken("synthetic-task-token"));
      });
      flow.logout();
      bindHere("carol");
      tokens.bind(new BearerToken("synthetic-carol-token"));

      deferred.get(0).run();

      assertEquals(NONE, currentSubject(), "the logout in the task ends carol's entry, too");
      assertEquals(Optional.empty(), tokens.current().map(TokenCredential::value),
          "neither the task's token nor carol's earlier one may stay after a logout in the task");
    } finally {
      tokens.clear();
      unbindHere();
    }
  }

  @Test
  @DisplayName("a thread-confined store of the application's own is cleared under the subject type")
  void ownThreadConfinedStore_isClearedOnTheWorker() throws Exception {
    install(new OwnThreadConfinedStore());
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    onRawWorker(() -> {
      bindHere("dave");
      return null;
    });

    List<String> seen = new ArrayList<>();
    runAndWait(wrapped, () -> seen.add(currentSubject()));

    assertEquals(List.of(NONE), seen, "the worker's leftover entry is removed before the task");
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationBranchesTest::currentSubject));

    bindHere("erin");
    try {
      runAndWait(wrapped, () -> seen.add(currentSubject()));
    } finally {
      unbindHere();
    }
    assertEquals(List.of(NONE, "erin"), seen);
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationBranchesTest::currentSubject),
        "the worker is left without the submitter's subject");
  }

  @Test
  @DisplayName("a subject found on a worker outside a propagated task is warned about once")
  void foreignBindingOnAWorker_isWarnedOnce() throws Exception {
    install(new ThreadLocalSubjectStore());
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);

    String clean = stdErrWhile(() -> runAndWait(wrapped, () -> { }));
    assertEquals(0, linesWith(clean, FOREIGN_BINDING_WARNING),
        "a worker without a binding is no finding: " + clean);

    String log = stdErrWhile(() -> {
      onRawWorker(() -> {
        bindHere("dave");
        return null;
      });
      runAndWait(wrapped, () -> { });
      onRawWorker(() -> {
        bindHere("dave");
        return null;
      });
      runAndWait(wrapped, () -> { });
    });
    assertEquals(1, linesWith(log, FOREIGN_BINDING_WARNING), log);

    StandaloneThreadPropagationContext.reset();
    StandaloneThreadPropagationContext.publish(
        new ThreadPropagationStrategy(ThreadPropagationMode.INHERIT_ON_SUBMIT));
    Executor again = StandaloneThreadPropagationContext.wrap(pool);
    String afterReset = stdErrWhile(() -> {
      onRawWorker(() -> {
        bindHere("dave");
        return null;
      });
      runAndWait(again, () -> { });
    });
    assertEquals(1, linesWith(afterReset, FOREIGN_BINDING_WARNING),
        "after reset() the warning is logged once more: " + afterReset);
  }

  @Test
  @DisplayName("without an AuthenticationService a leftover binding is cleared without a warning")
  void foreignBindingWithoutSubjectType_isNotWarned() throws Exception {
    SubjectStores.setSubjectStore(new ThreadLocalSubjectStore());
    StandaloneThreadPropagationContext.publish(
        new ThreadPropagationStrategy(ThreadPropagationMode.INHERIT_ON_SUBMIT));
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    onRawWorker(() -> {
      bindHere("dave");
      return null;
    });

    String log = stdErrWhile(() -> runAndWait(wrapped, () -> { }));

    assertEquals(0, linesWith(log, FOREIGN_BINDING_WARNING), log);
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationBranchesTest::currentSubject));
  }

  @Test
  @DisplayName("a deferred anonymous run leaves no binding of its task behind")
  void deferredAnonymousRun_removesTheTaskBinding() {
    install(new ThreadLocalSubjectStore());
    List<Runnable> deferred = new ArrayList<>();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(deferred::add);
    try {
      flow.login("bob-secret", "bob");
      wrapped.execute(() -> bindHere("frank"));
      flow.logout();

      deferred.get(0).run();

      assertEquals(NONE, currentSubject(),
          "the thread had no entry before the run, so the task's binding is removed");
    } finally {
      unbindHere();
    }
  }

  @Test
  @DisplayName("a restore that fails on the submitting thread leaves a bound subject's token alone")
  void failingRestoreOnTheSubmitter_keepsTheTaskToken() {
    OwnThreadConfinedStore store = new OwnThreadConfinedStore();
    install(store);
    ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    bindHere("erin");
    tokens.bind(new BearerToken("synthetic-erin-token"));
    try {
      IllegalStateException failed = assertThrows(IllegalStateException.class,
          () -> wrapped.execute(() -> {
            tokens.bind(new BearerToken("synthetic-task-token"));
            store.failNextSet.set(true);
          }));
      assertEquals("store write failed", failed.getMessage());
      assertEquals(Optional.of("synthetic-task-token"), tokens.current().map(TokenCredential::value),
          "the run was not anonymous, so its token slot is not restored");
    } finally {
      tokens.clear();
      store.deleteCurrentSubject(String.class);
    }
  }

  @Test
  @DisplayName("a restore that fails after a throwing task leaves a bound subject's token alone")
  void failingRestoreAfterAThrowingTask_keepsTheTaskToken() {
    OwnThreadConfinedStore store = new OwnThreadConfinedStore();
    install(store);
    ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    bindHere("erin");
    tokens.bind(new BearerToken("synthetic-erin-token"));
    try {
      IllegalStateException failed = assertThrows(IllegalStateException.class,
          () -> wrapped.execute(() -> {
            tokens.bind(new BearerToken("synthetic-task-token"));
            store.failNextSet.set(true);
            throw new IllegalStateException("task failed");
          }));
      assertEquals("store write failed", failed.getMessage());
      assertEquals(Optional.of("synthetic-task-token"), tokens.current().map(TokenCredential::value),
          "the run was not anonymous, so its token slot is not restored");
    } finally {
      tokens.clear();
      store.deleteCurrentSubject(String.class);
    }
  }
}
