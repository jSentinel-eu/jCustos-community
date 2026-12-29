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
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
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

  /** RF10: key of the warning logged each time a task runs without its submitter's subject
   * because a logout ended every thread's bindings after the task was submitted. */
  private static final String LOGGED_OUT_NOT_BOUND = "standalone/thread-propagation-after-logout";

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
   * <p><strong>Logout before the task (since 00.87.00, RF10, CWE-613):</strong>
   * with the shipped {@code ThreadLocalSubjectStore} the wrapper notes the
   * store's logout epoch ({@code ThreadLocalSubjectStore#epoch()}) together
   * with the submitter's subject. When a logout ended every thread's
   * bindings ({@code ThreadLocalSubjectStore#invalidateAll()}) before the
   * task runs - it was still waiting in the executor's queue - or the active
   * store has been replaced meanwhile, the submitter's subject is not bound:
   * the task runs anonymously and its checks are refused, rather than running
   * as the logged-out user. Each such run is logged as
   * {@code standalone/thread-propagation-after-logout} (decision RF10-D1);
   * the line names the subject type, never the subject. On the submitting
   * thread the per-thread token slot is empty during such a run and its
   * earlier token is restored afterwards. A logout of every thread while a
   * task runs on the submitting thread ends the earlier entry there, too: it
   * is not restored.
   *
   * <p><strong>Limits of the logout check:</strong> it relies on the logout
   * epoch, which only the default {@code ThreadLocalSubjectStore} with
   * {@code logoutEndsEveryThread()} {@code true} advances. With
   * {@code ThreadLocalSubjectStore.perThreadLogout()} a logout ends the
   * binding of the calling thread only and leaves the epoch unchanged, and a
   * custom thread-confined store has no epoch at all; in both cases a task
   * submitted before a logout still runs as the logged-out user. Such
   * applications cancel or re-check queued work on a logout themselves.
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
      // RF10 (V00.87.00): note the logout epoch BEFORE reading the subject, so a task that
      // waits in the queue across a logout does not run as the logged-out user. In this order
      // a logout between the two reads is caught either way: before the subject is read, the
      // store no longer returns the binding of the older epoch; after it, the noted epoch is
      // the older one and the run sees the new epoch.
      Capture capture = subjectType == null ? Capture.NONE : Capture.now();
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
          runOnSubmitter(command, subjectType, captured, capture);
        } else {
          runOnWorker(command, subjectType, captured, capture);
        }
      });
    }

    /**
     * RF10: the store and its logout epoch at submission. {@link #NONE} - for an anonymous
     * submitter and a store without an epoch - never reports a logout.
     */
    private record Capture(ThreadLocalSubjectStore store, long epoch) {

      private static final Capture NONE = new Capture(null, 0L);

      private static Capture now() {
        return SubjectStores.findSubjectStore()
            .filter(ThreadLocalSubjectStore.class::isInstance)
            .map(ThreadLocalSubjectStore.class::cast)
            .map(threadLocal -> new Capture(threadLocal, threadLocal.epoch()))
            .orElse(NONE);
      }

      /** Whether a logout of every thread, or a replaced store, lies between submission and now. */
      private boolean loggedOutSince(SubjectStore current) {
        return store != null && (current != store || store.epoch() != epoch);
      }
    }

    /**
     * The task runs on the submitting thread (a direct executor such as
     * {@code Runnable::run}, or {@code ThreadPoolExecutor.CallerRunsPolicy}): the entry
     * found there is the submitter's own and is restored afterwards.
     */
    private static void runOnSubmitter(Runnable command, Class<?> subjectType, Object captured,
                                       Capture capture) {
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
      long epochBefore = epochOf(store);
      Object prior = store.currentSubject(subjectType).orElse(null);
      Optional<TokenCredentialStore> tokens = threadTokenStore();
      Optional<TokenCredential> priorToken = tokens.flatMap(TokenCredentialStore::current);
      boolean anonymous = !bindUnlessLoggedOut(store, captured, subjectType, capture);
      if (anonymous) {
        // RF10: the token the thread holds by now belongs to whoever is signed in on it
        // since the logout, not to the task
        tokens.ifPresent(TokenCredentialStore::clear);
      }
      try {
        command.run();
      } finally {
        // RF10: a logout of every thread while the task ran ends the earlier entry, too;
        // restoring it would bind the logged-out user again under the new epoch
        boolean loggedOutMeanwhile = epochOf(store) != epochBefore;
        try {
          if (prior != null && !loggedOutMeanwhile) {
            bind(store, prior, subjectType);
          } else {
            store.deleteCurrentSubject(subjectType);
          }
        } finally {
          if (anonymous) {
            tokens.ifPresent(slot -> restoreToken(slot, priorToken, loggedOutMeanwhile));
          }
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
    private static void runOnWorker(Runnable command, Class<?> subjectType, Object captured,
                                    Capture capture) {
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
        // RF10: when the submitter logged out while the task waited, it runs anonymously
        bindUnlessLoggedOut(store, captured, subjectType, capture);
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
      threadTokenStore().ifPresent(TokenCredentialStore::clear);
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

    /**
     * RF10: binds the submitter's subject unless a logout of every thread, or a replaced store,
     * lies between submission and now; in that case the entry is removed and the run is logged.
     * The epoch is checked again after the bind: the store stamps a binding with the epoch at
     * the time of the put, so a logout between the first check and the bind would otherwise
     * leave a binding that outlives that logout.
     *
     * @return whether the subject is bound
     */
    private static boolean bindUnlessLoggedOut(SubjectStore store, Object captured,
                                               Class<?> subjectType, Capture capture) {
      if (!capture.loggedOutSince(store)) {
        bind(store, captured, subjectType);
        if (!capture.loggedOutSince(store)) {
          return true;
        }
      }
      warnLoggedOut(subjectType);
      store.deleteCurrentSubject(subjectType);
      return false;
    }

    private static void restoreToken(TokenCredentialStore slot,
                                     Optional<TokenCredential> priorToken,
                                     boolean loggedOutMeanwhile) {
      if (priorToken.isPresent() && !loggedOutMeanwhile) {
        slot.bind(priorToken.get());
      } else {
        slot.clear();
      }
    }

    /** The token store only when it is the per-thread one; a shared store is not touched. */
    private static Optional<TokenCredentialStore> threadTokenStore() {
      return JCustosServiceResolver.findTokenCredentialStore()
          .filter(ThreadLocalTokenCredentialStore.class::isInstance);
    }

    private static long epochOf(SubjectStore store) {
      return store instanceof ThreadLocalSubjectStore threadLocal ? threadLocal.epoch() : 0L;
    }

    /** RF10: logged for every such run; names the subject type, never the subject. */
    private static void warnLoggedOut(Class<?> subjectType) {
      HasLogger.staticLogger().warn("{}: a task submitted for a subject of type {} runs after a "
              + "logout; the submitter's subject is not bound", LOGGED_OUT_NOT_BOUND,
          subjectType.getName());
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
