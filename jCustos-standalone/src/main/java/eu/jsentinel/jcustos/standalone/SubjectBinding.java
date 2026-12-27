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
    bound(subject, subjectType, () -> {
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
    return bound(subject, subjectType, task::call);
  }

  /**
   * Returns a {@link Runnable} that runs {@code task} as {@link #runAs} does, on whichever thread
   * executes it - typically a pooled worker of an {@code Executor}.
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
    return () -> runAs(subject, subjectType, task);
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
                                                     Body<V, X> body) throws X {
    Objects.requireNonNull(subject, "subject");
    Objects.requireNonNull(subjectType, "subjectType");
    SubjectStore store = SubjectStores.subjectStore();
    if (!store.threadConfined()) {
      warnSharedStoreOnce(store);
      return body.run();
    }
    long epochBefore = epochOf(store);
    Optional<U> prior = store.currentSubject(subjectType);
    Optional<TokenCredentialStore> tokens = threadTokenStore();
    Optional<TokenCredential> priorToken = tokens.flatMap(TokenCredentialStore::current);
    boolean sameSubject = prior.isPresent() && prior.get().equals(subject);
    if (!sameSubject) {
      tokens.ifPresent(TokenCredentialStore::clear);
    }
    store.setCurrentSubject(subject, subjectType);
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
