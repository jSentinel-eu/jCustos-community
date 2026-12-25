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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.standalone.ThreadLocalSubjectStore;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Static publication point + helper for the V00.74 thread-propagation
 * strategy collected by {@code StandaloneJCustosBootstrap}.
 *
 * <p>{@link #wrap(Executor)} returns an {@code Executor} that
 * captures the submitter's subject at {@code execute(Runnable)} time
 * and runs the task on the worker thread with exactly the submitter's
 * state: its subject, or no subject for an anonymous submitter. On
 * return the worker's entry is cleared; the previous entry is restored
 * only when the task ran on the submitting thread itself (a direct or
 * caller-runs executor). A pooled worker has no identity of its own
 * to restore (since 00.87.00, SC017). Without an explicit
 * {@code .threadPropagation(t -> t.inheritOnSubmit())}, the wrapper
 * is a pass-through (matches the V00.70 default: per-thread,
 * not-inherited).
 *
 * <p>Propagation requires a thread-confined {@link SubjectStore}
 * ({@link SubjectStore#threadConfined()}), such as the default
 * {@code ThreadLocalSubjectStore}. Since 00.84.30 (SB59) the wrapper
 * leaves a shared store untouched; see {@link #wrap(Executor)}.
 *
 * @since 00.74.00
 */
public final class StandaloneThreadPropagationContext {

  private static final AtomicReference<ThreadPropagationStrategy> STRATEGY = new AtomicReference<>();

  /** SB59: the shared-store warning is logged once per process (until {@link #reset()}). */
  private static final AtomicBoolean SHARED_STORE_WARNED = new AtomicBoolean();

  /** SC017: the foreign-binding warning is logged once per process (until {@link #reset()}). */
  private static final AtomicBoolean FOREIGN_BINDING_WARNED = new AtomicBoolean();

  private StandaloneThreadPropagationContext() {
    throw new AssertionError("no instances");
  }

  /**
   * Publishes the active propagation strategy.
   *
   * <p>R06 (V00.76.10): this holder is <strong>process-global</strong> (one per
   * JVM). Re-publishing an equal strategy is idempotent; publishing a different
   * one while one is already active throws rather than silently overwriting (the
   * multi-app-in-one-JVM hazard). Run one bootstrap per JVM or call
   * {@link #reset()} between intentional re-inits.
   *
   * @param strategy strategy; non-null
   * @throws IllegalStateException if a different strategy is already published
   */
  public static void publish(ThreadPropagationStrategy strategy) {
    Objects.requireNonNull(strategy, "strategy");
    ThreadPropagationStrategy existing = STRATEGY.get();
    if (existing != null && !existing.equals(strategy)) {
      throw new IllegalStateException(
          "StandaloneThreadPropagationContext already holds a different strategy. "
              + "This holder is process-global (one per JVM); use one bootstrap per "
              + "JVM, or call reset() between intentional re-inits.");
    }
    STRATEGY.set(strategy);
  }

  /** @return the active strategy, if configured */
  public static Optional<ThreadPropagationStrategy> strategy() {
    return Optional.ofNullable(STRATEGY.get());
  }

  /** Test helper: clears the holder (and the once-per-process warnings). */
  public static void reset() {
    STRATEGY.set(null);
    SHARED_STORE_WARNED.set(false);
    FOREIGN_BINDING_WARNED.set(false);
  }

  /**
   * Wraps {@code delegate} so submitted tasks inherit the
   * submitter's subject when the configured strategy is
   * {@link ThreadPropagationMode#INHERIT_ON_SUBMIT}; otherwise the
   * wrapper is a pass-through.
   *
   * <p><strong>Contract:</strong> propagation needs a thread-confined
   * {@link SubjectStore} ({@link SubjectStore#threadConfined()} returns
   * {@code true}), such as the default {@code ThreadLocalSubjectStore}.
   * Only then is the entry the wrapper binds on the worker thread, and the
   * one it restores afterwards, the worker's own. On a store that all
   * threads share, binding the submitter's subject would replace the
   * identity every other thread sees, and restoring the previous entry
   * would undo a logout that happened while the task ran (SB59, CWE-362,
   * CWE-613). Since 00.84.30 the wrapper therefore checks the active store
   * on the worker thread: if it is not thread-confined, the task runs
   * unchanged, without writing to the store, and a warning is logged once
   * per process. A shared store is visible on the worker anyway. The
   * standalone bootstrap reports the combination as
   * {@code standalone/thread-propagation-with-shared-store}.
   *
   * <p><strong>Worker hygiene (since 00.87.00, SC017):</strong> on a
   * thread other than the submitter's, the task runs with exactly the
   * submitter's state — the submitter's subject, or none when the
   * submitter is anonymous — and the worker is left without a subject
   * on return, also when the task bound one itself (a login run in the
   * background) or logged out. The shipped {@code ThreadLocalSubjectStore}
   * is cleared as a whole before and after the task, also when no
   * {@code AuthenticationService} is registered; the per-thread
   * {@code ThreadLocalTokenCredentialStore} slot is cleared likewise. A
   * subject found on a worker outside a propagated task is logged once
   * per process. When the task runs on the submitting thread (direct or
   * caller-runs executor), the submitter's own entry is restored.
   * A background login hands its subject back through
   * {@code LoginResult.Success}; bind it on the submitting thread.
   *
   * @param delegate underlying executor; non-null
   * @return wrapped executor
   */
  public static Executor wrap(Executor delegate) {
    Objects.requireNonNull(delegate, "delegate");
    ThreadPropagationStrategy current = STRATEGY.get();
    if (current == null || current.mode() != ThreadPropagationMode.INHERIT_ON_SUBMIT) {
      return delegate;
    }
    return new InheritingExecutor(delegate);
  }

  private record InheritingExecutor(Executor delegate) implements Executor {

    @Override
    public void execute(Runnable command) {
      Objects.requireNonNull(command, "command");
      // R13 (V00.76.10): the subject is bound in the store under the application's
      // subject type (AuthenticationService.subjectType(), e.g. User.class) — see
      // StandaloneLoginFlow#login — NOT under JCustosSubject.class. Capturing
      // and rebinding under JCustosSubject.class therefore always missed, so the
      // propagated worker ran with no subject: fail-closed, but the advertised
      // .threadPropagation(t -> t.inheritOnSubmit()) feature was silently dead.
      // Resolve the same type key the login flow uses.
      Class<?> subjectType = JCustosServiceResolver.findAuthenticationService()
          .map(AuthenticationService::subjectType)
          .orElse(null);
      Object captured = subjectType == null
          ? null
          : SubjectStores.findSubjectStore()
              .flatMap(s -> s.currentSubject(subjectType))
              .orElse(null);
      // SC017 (V00.87.00): remember the submitting thread. Only there is the entry found
      // before the task the thread's own, so only there may it be restored afterwards.
      Thread submitter = Thread.currentThread();
      delegate.execute(() -> {
        if (Thread.currentThread() == submitter) {
          runOnSubmitter(command, subjectType, captured);
        } else {
          runOnWorker(command, subjectType, captured);
        }
      });
    }

    /**
     * The task runs on the submitting thread (a direct executor such as
     * {@code Runnable::run}, or {@code ThreadPoolExecutor.CallerRunsPolicy}): the entry
     * found there is the submitter's own and is restored afterwards.
     */
    private static void runOnSubmitter(Runnable command, Class<?> subjectType, Object captured) {
      if (captured == null) {
        command.run();
        return;
      }
      SubjectStore store = SubjectStores.subjectStore();
      // SB59 (V00.84.30): rebinding and restoring is only correct when the entry
      // belongs to this thread. Leave a shared store alone.
      if (!store.threadConfined()) {
        warnSharedStoreOnce(store);
        command.run();
        return;
      }
      Object prior = store.currentSubject(subjectType).orElse(null);
      bind(store, captured, subjectType);
      try {
        command.run();
      } finally {
        if (prior != null) {
          bind(store, prior, subjectType);
        } else {
          store.deleteCurrentSubject(subjectType);
        }
      }
    }

    /**
     * SC017 (V00.87.00): the task runs on a worker thread. A pooled worker has no
     * identity of its own, so the task runs with exactly the submitter's state (its
     * subject, or none for an anonymous submitter) and the worker is left without a
     * binding on return. Restoring the worker's earlier entry re-installed the subject of
     * a user who had logged out since, kept a subject bound by the task itself (a login
     * run in the background) and undid a logout made inside the task (CWE-613, CWE-488).
     */
    private static void runOnWorker(Runnable command, Class<?> subjectType, Object captured) {
      SubjectStore store = SubjectStores.findSubjectStore().orElse(null);
      if (store == null) {
        command.run();
        return;
      }
      // SB59 (V00.84.30): a shared store is the process-wide login state, visible on this
      // thread anyway. Neither bind nor clear it.
      if (!store.threadConfined()) {
        if (captured != null) {
          warnSharedStoreOnce(store);
        }
        command.run();
        return;
      }
      warnForeignBindingOnce(store, subjectType);
      clearWorker(store, subjectType);
      if (captured != null) {
        bind(store, captured, subjectType);
      }
      try {
        command.run();
      } finally {
        clearWorker(store, subjectType);
      }
    }

    /**
     * Removes every subject and token binding of the current worker thread. The shipped
     * {@link ThreadLocalSubjectStore} is cleared as a whole, which also covers a missing
     * subject type (decision SC017-D1); any other thread-confined store loses the entry
     * under the application's subject type. The token slot is cleared only when it is the
     * per-thread {@link ThreadLocalTokenCredentialStore}: a store that all threads share
     * must not be emptied from a worker (the counterpart of SB59).
     */
    private static void clearWorker(SubjectStore store, Class<?> subjectType) {
      if (store instanceof ThreadLocalSubjectStore threadLocal) {
        threadLocal.clear();
      } else if (subjectType != null) {
        store.deleteCurrentSubject(subjectType);
      }
      JCustosServiceResolver.findTokenCredentialStore()
          .filter(ThreadLocalTokenCredentialStore.class::isInstance)
          .ifPresent(TokenCredentialStore::clear);
    }

    /**
     * SC017 diagnosis: a subject bound on a pooled worker outside a propagated task (for
     * example by binding it in a plain task without removing it) is logged once per process.
     */
    private static void warnForeignBindingOnce(SubjectStore store, Class<?> subjectType) {
      if (subjectType == null || store.currentSubject(subjectType).isEmpty()) {
        return;
      }
      if (FOREIGN_BINDING_WARNED.compareAndSet(false, true)) {
        HasLogger.staticLogger().warn(
            "A subject was bound on the pooled worker thread {} outside a propagated task; "
                + "the propagating executor clears it. Bind a subject on a worker inside the task "
                + "and remove it in a finally block, or submit through "
                + "StandaloneThreadPropagationContext.wrap(...).",
            Thread.currentThread().getName());
      }
    }

    private static void warnSharedStoreOnce(SubjectStore store) {
      if (SHARED_STORE_WARNED.compareAndSet(false, true)) {
        HasLogger.staticLogger().warn(
            "Thread propagation (inheritOnSubmit) is configured, but the active SubjectStore {} "
                + "is not thread-confined; tasks run without rebinding the subject. Use the "
                + "default ThreadLocalSubjectStore, or drop inheritOnSubmit() for a shared store.",
            store.getClass().getName());
      }
    }

    /** Bridges the {@code Class<?>} key to the store's {@code <T>} setter. */
    private static <T> void bind(SubjectStore store, Object subject, Class<T> type) {
      store.setCurrentSubject(type.cast(subject), type);
    }
  }
}
