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
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.standalone.StandaloneLoginFlow;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * SC017 (00.87.00, CWE-613, CWE-488): with {@code inheritOnSubmit()} and a pooled executor, a
 * propagated task runs with exactly the submitter's state and leaves the pooled worker without a
 * binding. Before the fix an anonymous submitter's task saw (and kept) whatever the worker still
 * held, the {@code finally} re-installed a foreign entry after every task, and a logout inside a
 * task was undone. Real classes only: {@link ThreadLocalSubjectStore}, the real
 * {@link StandaloneLoginFlow} with {@link FakeAuthenticationService}, JDK executors and latches;
 * the raw pool reads the worker's state without the wrapper.
 */
@DisplayName("StandaloneThreadPropagationContext.wrap - pooled workers keep no subject (SC017)")
class StandaloneThreadPropagationWorkerHygieneTest {

  private static final long WAIT_SECONDS = 5;
  private static final String NONE = "<none>";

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
