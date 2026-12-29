/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC017 (00.87.00, CWE-613, CWE-488): with {@code inheritOnSubmit()} and a pooled executor, a
 * propagated task runs with exactly the submitter's state and leaves the pooled worker without a
 * binding. Before the fix an anonymous submitter's task saw (and kept) whatever the worker still
 * held, the {@code finally} re-installed a foreign entry after every task, and a logout inside a
 * task was undone. Real classes only: {@link ThreadLocalSubjectStore}, the real
 * {@link StandaloneLoginFlow} with {@link FakeAuthenticationService}, JDK executors and latches;
 * the raw pool reads the worker's state without the wrapper.
 *
 * <p>RF10 (00.87.00, CWE-613): a task that waits in the queue across the submitter's logout runs
 * anonymously, on a pooled worker and on the submitting thread alike, and is logged as
 * {@code standalone/thread-propagation-after-logout} without naming the subject; a task submitted
 * after a new login runs as the new user; a logout inside a task run on the submitting thread is
 * not undone afterwards. The log lines are read from {@code System.err}, where the test binding
 * slf4j-simple writes them.
 */
@DisplayName("StandaloneThreadPropagationContext.wrap - pooled workers keep no subject (SC017)")
class StandaloneThreadPropagationWorkerHygieneTest {

  private static final long WAIT_SECONDS = 5;
  private static final String NONE = "<none>";
  /** RF10: the key of the WARN line for a task that runs after its submitter's logout. */
  private static final String LOGGED_OUT_KEY = "standalone/thread-propagation-after-logout";

  private final FakeAuthenticationService<String, String> authentication =
      FakeAuthenticationService.<String, String>forType(String.class)
          .register("alice-secret", "alice")
          .register("bob-secret", "bob");
  private final StandaloneLoginFlow<String, String> flow =
      new StandaloneLoginFlow<>(authentication, Clock.systemUTC());
  private ExecutorService pool;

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

  private void install() {
    StandaloneSecurity.bootstrap()
        .authentication(authentication)
        .authorization(new FakeAuthorizationService<String>())
        .subjectStore(new ThreadLocalSubjectStore())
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

  /**
   * Captures what the test binding slf4j-simple prints to the current {@code System.err} while
   * {@code step} runs. No mock: the real logger writes, only its target stream is swapped.
   */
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

  /** RF10: exactly one WARN line with the key; it names the subject type, never the subject. */
  private static void assertOneLoggedOutLine(String log, String subject) {
    List<String> lines = log.lines()
        .filter(line -> line.contains(LOGGED_OUT_KEY))
        .toList();
    assertEquals(1, lines.size(), "expected one '" + LOGGED_OUT_KEY + "' line in: " + log);
    String line = lines.get(0);
    assertTrue(line.contains("WARN"), line);
    assertTrue(line.contains(String.class.getName()), "the line names the subject type: " + line);
    assertFalse(line.contains(subject), "the line must not name the subject: " + line);
  }

  private <V> V onRawWorker(Callable<V> task) throws Exception {
    return pool.submit(task).get(WAIT_SECONDS, TimeUnit.SECONDS);
  }

  private static <V> V onWrapped(Executor wrapped, Callable<V> task) throws Exception {
    CompletableFuture<V> result = new CompletableFuture<>();
    wrapped.execute(() -> {
      try {
        result.complete(task.call());
      } catch (Exception | AssertionError failure) {
        result.completeExceptionally(failure);
      }
    });
    return result.get(WAIT_SECONDS, TimeUnit.SECONDS);
  }

  @Test
  @DisplayName("a login run in the background from an anonymous thread leaves no subject on the worker")
  void backgroundLoginFromAnonymousSubmitter_leavesTheWorkerClean() throws Exception {
    install();
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);

    StandaloneLoginFlow.LoginResult<String> result =
        onWrapped(wrapped, () -> flow.login("alice-secret", "alice"));
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class, result);
    assertEquals(NONE, currentSubject(), "the anonymous submitter stays anonymous");

    assertEquals(NONE, onWrapped(wrapped, StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "the next anonymous task must run anonymously, not as alice");
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "the pooled worker must not keep the subject the background login bound");
  }

  @Test
  @DisplayName("a foreign entry on the worker is neither visible to a propagated task nor put back after it")
  void foreignWorkerEntry_isNotReinstalled() throws Exception {
    install();
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    onRawWorker(() -> {
      bindHere("dave");
      return null;
    });

    bindHere("bob");
    try {
      assertEquals("bob", onWrapped(wrapped, StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
          "the task must run with the submitter's subject");
      assertEquals(NONE, onRawWorker(StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
          "the worker's earlier entry must not be re-installed after the task");
    } finally {
      unbindHere();
    }
    assertEquals(NONE, onWrapped(wrapped, StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "an anonymous submitter's task must not see any earlier worker entry");
  }

  @Test
  @DisplayName("an anonymous task does not see an entry the worker got outside a propagated task")
  void anonymousTask_doesNotSeeAForeignEntry() throws Exception {
    install();
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    onRawWorker(() -> {
      bindHere("dave");
      return null;
    });

    assertEquals(NONE, onWrapped(wrapped, StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "the task of an anonymous submitter must run anonymously");
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "the worker must be left without a binding");
  }

  @Test
  @DisplayName("a logout inside a propagated task stays effective on the worker")
  void logoutInsideTask_staysEffective() throws Exception {
    install();
    pool = Executors.newSingleThreadExecutor();
    onRawWorker(() -> {
      bindHere("alice");
      return null;
    });
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);

    bindHere("bob");
    try {
      onWrapped(wrapped, () -> {
        flow.logout();
        return null;
      });
    } finally {
      unbindHere();
    }
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "neither alice nor bob may be bound on the worker after a logout in the task");
  }

  @Test
  @DisplayName("on a direct executor the submitter keeps its own subject, whatever the task binds")
  void directExecutor_restoresTheSubmittersOwnEntry() throws Exception {
    install();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);

    bindHere("erin");
    try {
      String during = onWrapped(wrapped, () -> {
        String seen = currentSubject();
        bindHere("frank");
        return seen;
      });
      assertEquals("erin", during);
      assertEquals("erin", currentSubject(),
          "the submitting thread must get its own entry back after a task run on it");
    } finally {
      unbindHere();
    }
  }

  @Test
  @DisplayName("a caller-runs task on the submitting thread keeps the submitter's own subject")
  void callerRuns_restoresTheSubmittersOwnEntry() throws Exception {
    install();
    ThreadPoolExecutor callerRuns = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
        new SynchronousQueue<>(), new ThreadPoolExecutor.CallerRunsPolicy());
    pool = callerRuns;
    Executor wrapped = StandaloneThreadPropagationContext.wrap(callerRuns);
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch busy = new CountDownLatch(1);
    callerRuns.execute(() -> {
      busy.countDown();
      try {
        release.await(WAIT_SECONDS, TimeUnit.SECONDS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    });
    busy.await(WAIT_SECONDS, TimeUnit.SECONDS);

    bindHere("grace");
    try {
      Thread testThread = Thread.currentThread();
      Thread ranOn = onWrapped(wrapped, () -> {
        bindHere("mallory");
        return Thread.currentThread();
      });
      assertSame(testThread, ranOn, "the saturated pool must run the task on the submitter");
      assertEquals("grace", currentSubject(),
          "a task run on the submitting thread must restore the submitter's own entry");
    } finally {
      release.countDown();
      unbindHere();
    }
  }

  @Test
  @DisplayName("a token bound in a background task does not stay in the worker's per-thread slot")
  void backgroundTokenBinding_isClearedOnTheWorker() throws Exception {
    install();
    ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);

    onWrapped(wrapped, () -> {
      flow.bindToken(new BearerToken("synthetic-token"));
      return null;
    });
    assertEquals(Boolean.FALSE,
        onRawWorker(() -> JCustosServiceResolver.tokenCredentialStore().current().isPresent()),
        "the worker's token slot must be empty after the task");
  }

  @Test
  @DisplayName("RF10: a task that waits in the queue across the submitter's logout runs anonymously")
  void logoutWhileQueued_taskRunsAnonymously() throws Exception {
    install();
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    CountDownLatch release = new CountDownLatch(1);
    pool.execute(() -> {
      try {
        release.await(WAIT_SECONDS, TimeUnit.SECONDS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    });
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        flow.login("bob-secret", "bob"));
    CompletableFuture<String> seen = new CompletableFuture<>();
    wrapped.execute(() -> seen.complete(currentSubject()));

    String log = stdErrWhile(() -> {
      flow.logout();
      release.countDown();
      seen.get(WAIT_SECONDS, TimeUnit.SECONDS);
    });

    assertEquals(NONE, seen.get(WAIT_SECONDS, TimeUnit.SECONDS),
        "a task submitted before the logout must not run as the logged-out user");
    assertOneLoggedOutLine(log, "bob");
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationWorkerHygieneTest::currentSubject));

    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        flow.login("bob-secret", "bob"));
    try {
      assertEquals("bob", onWrapped(wrapped, StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
          "a task submitted after a new login runs as the new user");
    } finally {
      flow.logout();
    }
  }

  @Test
  @DisplayName("RF10: a task deferred on the submitting thread across a logout runs anonymously")
  void logoutBeforeADeferredRunOnTheSubmitter_taskRunsAnonymously() throws Exception {
    install();
    ThreadLocalTokenCredentialStore tokens = new ThreadLocalTokenCredentialStore();
    JCustosServiceResolver.setTokenCredentialStore(tokens);
    pool = Executors.newSingleThreadExecutor();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    CompletableFuture<String> seen = new CompletableFuture<>();
    CompletableFuture<Optional<String>> seenToken = new CompletableFuture<>();
    CompletableFuture<String> after = new CompletableFuture<>();
    CompletableFuture<Optional<String>> afterToken = new CompletableFuture<>();

    String log = stdErrWhile(() -> {
      onRawWorker(() -> {
        bindHere("bob");
        // runs later on this very thread: the submitter path of the wrapper
        wrapped.execute(() -> {
          seen.complete(currentSubject());
          seenToken.complete(tokens.current().map(TokenCredential::value));
        });
        pool.execute(() -> {
          after.complete(currentSubject());
          afterToken.complete(tokens.current().map(TokenCredential::value));
        });
        flow.logout();
        bindHere("carol");
        tokens.bind(new BearerToken("synthetic-carol-token"));
        return null;
      });
      after.get(WAIT_SECONDS, TimeUnit.SECONDS);
    });

    assertEquals(NONE, seen.get(WAIT_SECONDS, TimeUnit.SECONDS),
        "bob logged out before the deferred task ran");
    assertEquals(Optional.empty(), seenToken.get(WAIT_SECONDS, TimeUnit.SECONDS),
        "the anonymous task must not carry the token the thread holds since the logout");
    assertEquals("carol", after.get(WAIT_SECONDS, TimeUnit.SECONDS),
        "the thread's own later entry is restored after the task");
    assertEquals(Optional.of("synthetic-carol-token"),
        afterToken.get(WAIT_SECONDS, TimeUnit.SECONDS),
        "the thread's own later token is restored after the task");
    assertOneLoggedOutLine(log, "bob");
    onRawWorker(() -> {
      unbindHere();
      tokens.clear();
      return null;
    });
  }

  @Test
  @DisplayName("RF10: a logout inside a task run on the submitting thread is not undone afterwards")
  void directExecutor_logoutInTheTask_isNotUndone() throws Exception {
    install();
    Executor wrapped = StandaloneThreadPropagationContext.wrap(Runnable::run);
    assertInstanceOf(StandaloneLoginFlow.LoginResult.Success.class,
        flow.login("alice-secret", "alice"));
    try {
      onWrapped(wrapped, () -> {
        flow.logout();
        return null;
      });
      assertEquals(NONE, currentSubject(),
          "restoring the entry found before the task would sign alice in again");
    } finally {
      unbindHere();
    }
  }

  @Test
  @DisplayName("without an AuthenticationService the worker is still cleared (decision SC017-D1)")
  void withoutSubjectType_theWorkerIsStillCleared() throws Exception {
    SubjectStores.setSubjectStore(new ThreadLocalSubjectStore());
    StandaloneThreadPropagationContext.publish(
        new ThreadPropagationStrategy(ThreadPropagationMode.INHERIT_ON_SUBMIT));
    pool = Executors.newSingleThreadExecutor();
    onRawWorker(() -> {
      bindHere("dave");
      return null;
    });
    Executor wrapped = StandaloneThreadPropagationContext.wrap(pool);
    assertNotSame(pool, wrapped, "inheritOnSubmit must wrap the pool");

    assertEquals(NONE, onWrapped(wrapped, StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "the task must not see the worker's leftover entry");
    assertEquals(NONE, onRawWorker(StandaloneThreadPropagationWorkerHygieneTest::currentSubject),
        "the worker must be empty after the task");
  }
}
