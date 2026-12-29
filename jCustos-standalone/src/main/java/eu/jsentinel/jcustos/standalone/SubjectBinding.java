/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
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
package eu.jsentinel.jcustos.standalone;

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.standalone.ThreadLocalTokenCredentialStore;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Runs a task with a subject bound to the current thread and restores the thread's previous
 * state afterwards (SL179, CWE-613, CWE-226). The building block for handing work to a pooled
 * thread without the DX thread propagation of {@code jCustos-dx-standalone}:
 *
 * <pre>{@code
 * User user = SubjectStores.subjectStore().currentSubject(User.class).orElseThrow();
 * executor.execute(SubjectBinding.wrap(user, User.class, () -> {
 *   // background work as the user
 * }));
 * }</pre>
 *
 * <p>Each call remembers the binding the thread had for the subject type, binds the given
 * subject, runs the task and, in a {@code finally} block - also when the task throws - restores
 * the previous binding or removes the subject when there was none. A bare
 * {@code setCurrentSubject} on a pooled worker without that cleanup leaves the subject bound
 * after the task and after the user's logout, so a later task that should be refused runs as
 * that user.
 *
 * <p><strong>Logout during the task.</strong> When the active store is the default
 * {@link ThreadLocalSubjectStore} and a logout ended every thread's bindings while the task ran
 * ({@link ThreadLocalSubjectStore#invalidateAll()}), the previous binding is not restored: the
 * thread is left without a subject and without a token.
 *
 * <p><strong>Logout before the task (since 00.87.00, RF10, CWE-613).</strong> {@link #wrap}
 * notes the logout epoch of the default {@link ThreadLocalSubjectStore} when it wraps the task.
 * When a logout ended every thread's bindings between {@code wrap} and the run - the task was
 * still waiting in the executor's queue - or the active store has been replaced meanwhile, the
 * subject is not bound: the task runs anonymously for the subject type, with an empty per-thread
 * token slot, so its {@code @RequiresRole} checks and {@code SecuredProxy} calls are refused.
 * Each such run is logged as {@link #LOGGED_OUT_NOT_BOUND} (decision RF10-D1). The thread's
 * previous binding is restored afterwards as usual. {@link #runAs} and {@link #callAs} bind on
 * the calling thread at once and are not affected.
 *
 * <p><strong>Limits of the logout check.</strong> It relies on the logout epoch, which only the
 * default {@link ThreadLocalSubjectStore} advances, and only while
 * {@link ThreadLocalSubjectStore#logoutEndsEveryThread()} is {@code true}. With
 * {@link ThreadLocalSubjectStore#perThreadLogout()} a logout ends the binding of the calling
 * thread only and leaves the epoch unchanged, and a custom thread-confined store has no epoch at
 * all; in both cases a task wrapped before a logout still runs as the logged-out user. Such
 * applications cancel or re-check queued work on a logout themselves. The subject handed to
 * {@code wrap} is the caller's: a subject read before a logout and wrapped only after it is
 * noted under the new epoch and is bound.
 *
 * <p><strong>Token credential.</strong> With the per-thread
 * {@link ThreadLocalTokenCredentialStore} the token slot is handled alike: when the task runs as
 * a subject other than the one already bound on the thread, the slot is empty during the task -
 * a token belongs to the subject it was bound for (SL177) - and the previous token is restored
 * afterwards. A task that propagates a token binds it itself. A token store that all threads
 * share is not touched.
 *
 * <p><strong>Shared subject stores.</strong> A store that is not thread-confined
 * ({@link SubjectStore#threadConfined()} {@code false}) holds the process-wide login state;
 * binding a subject on a worker would change it for every thread (SB59). The task then runs
 * unchanged, nothing is bound, and {@link #SHARED_STORE_NOT_BOUND} is logged once per process.
 *
 * @since 00.87.00
 */
@ExperimentalJCustosApi
public final class SubjectBinding {

  /**
   * Key of the warning logged once per process when the active {@link SubjectStore} is not
   * thread-confined and the helper therefore runs the task without binding the subject.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String SHARED_STORE_NOT_BOUND = "standalone/subject-binding-shared-store";

  /**
   * Key of the warning logged each time a task made by {@link #wrap} runs after a logout that
   * ended the bindings of every thread since it was wrapped: the task runs without the subject
   * (RF10, CWE-613). The line names the subject type, never the subject.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String LOGGED_OUT_NOT_BOUND = "standalone/subject-binding-after-logout";

  private static final AtomicBoolean SHARED_STORE_WARNED = new AtomicBoolean();

  private SubjectBinding() {
    throw new AssertionError("no instances");
  }

  /**
   * Runs {@code task} on the current thread with {@code subject} bound, then restores the
   * thread's previous binding.
   *
   * @param subject     the subject to bind; non-null
   * @param subjectType the type key the login flow binds it under
   *                    ({@code AuthenticationService.subjectType()}); non-null
   * @param task        the work to run; non-null
   * @param <U>         the subject type
   */
  public static <U> void runAs(U subject, Class<U> subjectType, Runnable task) {
    Objects.requireNonNull(task, "task");
    bound(subject, subjectType, Capture.NONE, () -> {
      task.run();
      return null;
    });
  }

  /**
   * Calls {@code task} on the current thread with {@code subject} bound, then restores the
   * thread's previous binding. The exception of the task reaches the caller unchanged, as with
   * {@link Callable#call()}.
   *
   * @param subject     the subject to bind; non-null
   * @param subjectType the type key the login flow binds it under; non-null
   * @param task        the work to call; non-null
   * @param <U>         the subject type
   * @param <V>         the result type
   * @return the result of the task
   * @throws Exception whatever the task throws
   */
  public static <U, V> V callAs(U subject, Class<U> subjectType, Callable<V> task)
      throws Exception {
    Objects.requireNonNull(task, "task");
    return bound(subject, subjectType, Capture.NONE, task::call);
  }

  /**
   * Returns a {@link Runnable} that runs {@code task} as {@link #runAs} does, on whichever thread
   * executes it - typically a pooled worker of an {@code Executor}. The logout epoch of the active
   * {@link ThreadLocalSubjectStore} is noted now: when a logout ended every thread's bindings
   * before the returned task runs, the task runs without the subject (RF10, see the class
   * documentation).
   *
   * @param subject     the subject to bind; non-null
   * @param subjectType the type key the login flow binds it under; non-null
   * @param task        the work to run; non-null
   * @param <U>         the subject type
   * @return the wrapping task
   */
  public static <U> Runnable wrap(U subject, Class<U> subjectType, Runnable task) {
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(subjectType, "subjectType");
    Objects.requireNonNull(task, "task");
    Capture capture = Capture.now();
    return () -> bound(subject, subjectType, capture, () -> {
      task.run();
      return null;
    });
  }

  /**
   * RF10: the store and its logout epoch at the time a task was wrapped. {@link #NONE} - for
   * {@link #runAs} and {@link #callAs}, which bind at once, and for a store without an epoch -
   * never reports a logout.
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

    /** Whether a logout of every thread, or a replaced store, lies between the wrap and now. */
    private boolean loggedOutSince(SubjectStore current) {
      return store != null && (current != store || store.epoch() != epoch);
    }
  }

  /** Test helper: re-arms the once-per-process warning. */
  static void resetWarnings() {
    SHARED_STORE_WARNED.set(false);
  }

  /** The body of a bound call; {@code X} is inferred as unchecked for a {@link Runnable}. */
  @FunctionalInterface
  private interface Body<V, X extends Exception> {
    V run() throws X;
  }

  private static <U, V, X extends Exception> V bound(U subject, Class<U> subjectType,
                                                     Capture capture, Body<V, X> body) throws X {
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(subjectType, "subjectType");
    SubjectStore store = SubjectStores.subjectStore();
    if (!store.threadConfined()) {
      warnSharedStoreOnce(store);
      return body.run();
    }
    long epochBefore = epochOf(store);
    // RF10: a logout between wrap() and this run ends the captured subject, too
    boolean loggedOut = capture.loggedOutSince(store);
    Optional<U> prior = store.currentSubject(subjectType);
    Optional<TokenCredentialStore> tokens = threadTokenStore();
    Optional<TokenCredential> priorToken = tokens.flatMap(TokenCredentialStore::current);
    boolean samePrior = prior.isPresent() && prior.get().equals(subject);
    if (!loggedOut) {
      store.setCurrentSubject(subject, subjectType);
      // RF10: the store stamps the binding with the epoch at the time of the put. A logout
      // between the check above and the put would leave a binding that outlives it, so the
      // epoch is checked again now that the subject is bound.
      loggedOut = capture.loggedOutSince(store);
    }
    if (loggedOut) {
      HasLogger.staticLogger().warn("{}: a task wrapped for a subject of type {} runs after a "
          + "logout; the subject is not bound", LOGGED_OUT_NOT_BOUND, subjectType.getName());
      store.deleteCurrentSubject(subjectType);
    }
    if (loggedOut || !samePrior) {
      tokens.ifPresent(TokenCredentialStore::clear);
    }
    try {
      return body.run();
    } finally {
      boolean loggedOutMeanwhile = epochOf(store) != epochBefore;
      try {
        if (prior.isPresent() && !loggedOutMeanwhile) {
          store.setCurrentSubject(prior.get(), subjectType);
        } else {
          store.deleteCurrentSubject(subjectType);
        }
      } finally {
        tokens.ifPresent(slot -> restoreToken(slot, priorToken, loggedOutMeanwhile));
      }
    }
  }

  private static void restoreToken(TokenCredentialStore slot, Optional<TokenCredential> priorToken,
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

  private static void warnSharedStoreOnce(SubjectStore store) {
    if (SHARED_STORE_WARNED.compareAndSet(false, true)) {
      HasLogger.staticLogger().warn("{}: the active SubjectStore {} is not thread-confined; the "
              + "task runs without binding the subject", SHARED_STORE_NOT_BOUND,
          store.getClass().getName());
    }
  }
}
