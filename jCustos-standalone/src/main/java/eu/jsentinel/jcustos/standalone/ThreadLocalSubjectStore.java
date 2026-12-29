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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.SubjectStore;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

/**
 * {@link SubjectStore} that keeps the current subject in a thread-local
 * map keyed by subject class. The default for standalone (single-user
 * desktop / CLI) applications.
 * <p>
 * Background-thread propagation is the caller's responsibility. The store
 * does not inherit across threads — by design, so a fork of a JVM process
 * never silently leaks a security context. Two ways hand a subject to a
 * worker thread safely:
 * <ul>
 *   <li>{@link SubjectBinding} (since 00.87.00, SL179) —
 *       {@code SubjectBinding.wrap(user, User.class, task)},
 *       {@code runAs(...)} or {@code callAs(...)} bind the subject for the
 *       duration of the task and restore the worker's previous state in a
 *       {@code finally} block, also when the task throws.</li>
 *   <li>With the dx bootstrap,
 *       {@code .threadPropagation(t -> t.inheritOnSubmit())} together with
 *       {@code StandaloneThreadPropagationContext.wrap(executor)} does this
 *       rebinding for you; it relies on this store being thread-confined
 *       ({@link #threadConfined()}). Since 00.87.00 (SC017) that wrapper runs
 *       a task on a pooled worker with exactly the submitter's state and
 *       clears the worker's map ({@link #clear()}) before and after the
 *       task.</li>
 * </ul>
 * A single {@code setCurrentSubject} on a pooled worker must always be paired
 * with {@code deleteCurrentSubject} in a {@code finally} block:
 * <pre>{@code
 * store.setCurrentSubject(user, User.class);
 * try {
 *   // background work as the user
 * } finally {
 *   store.deleteCurrentSubject(User.class);
 * }
 * }</pre>
 *
 * <p><strong>Logout reaches every thread (since 00.87.00, SL179, CWE-613).</strong>
 * Every binding remembers the logout epoch of the store it was made in, and
 * {@link #currentSubject(Class)} ignores a binding of an earlier epoch.
 * {@link #invalidateAll()} starts a new epoch; {@code StandaloneLoginFlow.logout()}
 * calls it when {@link #logoutEndsEveryThread()} is {@code true}, which is the
 * default. A binding a task left on a pooled worker is then no longer seen after
 * the user logged out on another thread: a later task without a binding of its
 * own runs anonymously and is refused, rather than running as the logged-out
 * user. Until 00.87.00 a logout removed the binding of the calling thread only.
 * The same holds for a task handed over before the logout and run after it:
 * {@link SubjectBinding#wrap} and the dx propagation wrapper note the
 * {@link #epoch()} when they capture the subject and do not bind it once a
 * logout has started a new epoch; the task runs anonymously (RF10). A store made
 * by {@link #perThreadLogout()} never advances the epoch on a logout, so there a
 * task queued before the logout still runs as the logged-out user; such an
 * application cancels or re-checks queued work on a logout itself.
 * An application that signs in a different user on each of its threads - a socket
 * or line-protocol server - and must keep the other sign-ins on a logout uses
 * {@link #perThreadLogout()} instead.
 */
public final class ThreadLocalSubjectStore implements SubjectStore {

  /** A subject and the logout epoch it was bound in. */
  private record Binding(Object subject, long epoch) { }

  private final ThreadLocal<Map<Class<?>, Binding>> store =
      ThreadLocal.withInitial(HashMap::new);
  private final AtomicLong epoch = new AtomicLong();
  private final boolean logoutEndsEveryThread;

  /**
   * Creates an empty store whose logout ends the bindings on every thread. Registered via
   * {@code META-INF/services}.
   */
  public ThreadLocalSubjectStore() {
    this(true);
  }

  private ThreadLocalSubjectStore(boolean logoutEndsEveryThread) {
    this.logoutEndsEveryThread = logoutEndsEveryThread;
  }

  /**
   * Creates an empty store whose logout through {@code StandaloneLoginFlow.logout()} removes the
   * binding of the calling thread only - the behaviour before 00.87.00. Meant for applications
   * that sign in a different user on each thread and keep those sign-ins apart; install it with
   * {@code SubjectStores.setSubjectStore(...)}. Such an application must clean up every binding
   * it makes on a pooled thread itself ({@link SubjectBinding}).
   *
   * @return a new store
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static ThreadLocalSubjectStore perThreadLogout() {
    return new ThreadLocalSubjectStore(false);
  }

  @Override
  public <T> Optional<T> currentSubject(Class<T> subjectType) {
    Map<Class<?>, Binding> map = store.get();
    Binding binding = map.get(subjectType);
    if (binding == null) {
      return Optional.empty();
    }
    if (binding.epoch() != epoch.get()) {
      // SL179: bound before a logout that ended every thread's bindings
      map.remove(subjectType);
      if (map.isEmpty()) {
        store.remove();
      }
      return Optional.empty();
    }
    return Optional.of(subjectType.cast(binding.subject()));
  }

  @Override
  public <T> void setCurrentSubject(T subject, Class<T> subjectType) {
    store.get().put(subjectType, new Binding(subject, epoch.get()));
  }

  @Override
  public <T> void deleteCurrentSubject(Class<T> subjectType) {
    Map<Class<?>, Binding> map = store.get();
    map.remove(subjectType);
    if (map.isEmpty()) {
      store.remove();
    }
  }

  /**
   * Returns {@code true}: every thread has its own map, invisible to other
   * threads. This is the precondition for
   * {@code StandaloneThreadPropagationContext.wrap(...)} to bind the
   * submitter's subject on a worker thread (SB59).
   *
   * @return {@code true}
   * @since 00.84.30
   */
  @Override
  public boolean threadConfined() {
    return true;
  }

  /**
   * Clears every binding on the current thread. Intended for tests and
   * for application shutdown paths.
   */
  public void clear() {
    store.remove();
  }

  /**
   * Ends every binding made so far, on every thread (SL179, CWE-613): a binding made before this
   * call is no longer returned by {@link #currentSubject(Class)} on any thread. Bindings made
   * afterwards are unaffected. {@code StandaloneLoginFlow.logout()} calls it when
   * {@link #logoutEndsEveryThread()} is {@code true}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public void invalidateAll() {
    epoch.incrementAndGet();
  }

  /**
   * Whether {@code StandaloneLoginFlow.logout()} ends the bindings on every thread
   * ({@link #invalidateAll()}): {@code true} for the default store, {@code false} for one made by
   * {@link #perThreadLogout()}.
   *
   * @return whether a logout reaches every thread
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public boolean logoutEndsEveryThread() {
    return logoutEndsEveryThread;
  }

  /**
   * The current logout epoch: a counter that {@link #invalidateAll()} advances (SL179). A helper
   * that hands a subject to another thread notes it when it captures the subject and binds the
   * subject only while the epoch is unchanged, so a task that waited in a queue across a logout
   * does not run as the logged-out user (RF10, CWE-613). {@link SubjectBinding#wrap} and
   * {@code StandaloneThreadPropagationContext.wrap(executor)} do so.
   *
   * @return the current epoch
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public long epoch() {
    return epoch.get();
  }
}
