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
package eu.jsentinel.jcustos.persistence.eclipsestore.testsupport;

import org.eclipse.serializer.persistence.types.Storer;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A real {@link EmbeddedStorageManager} behind a JDK proxy whose storers refuse their commit
 * while failures are armed (SL196) - the storage sees the failure a full or read-only volume
 * produces, deterministically. Everything else, including the commits after the armed
 * failures, goes to the real manager. JDK proxies are a JDK primitive, not a mocking framework;
 * the same pattern as {@link ShutdownFailingStorageManager}.
 */
public final class CommitFailingStorageManager {

  /** Message of the failure an armed commit throws. */
  public static final String FAILURE_MESSAGE = "commit refused: the volume is full";

  private final EmbeddedStorageManager proxy;
  private final AtomicInteger failuresLeft = new AtomicInteger();

  private CommitFailingStorageManager(EmbeddedStorageManager delegate) {
    this.proxy = (EmbeddedStorageManager) Proxy.newProxyInstance(
        CommitFailingStorageManager.class.getClassLoader(),
        new Class<?>[]{EmbeddedStorageManager.class},
        (self, method, args) -> {
          Object result = forward(delegate, method, args);
          if ("createStorer".equals(method.getName()) && result instanceof Storer storer) {
            return failingStorer(storer);
          }
          return result;
        });
  }

  /**
   * @param delegate the started, real manager
   * @return a wrapper whose commits succeed until {@link #failNextCommits} is called
   */
  public static CommitFailingStorageManager wrap(EmbeddedStorageManager delegate) {
    return new CommitFailingStorageManager(delegate);
  }

  /** @return the manager to hand to the storage */
  public EmbeddedStorageManager manager() {
    return proxy;
  }

  /** Makes the next {@code count} commits fail; nothing is written by them. */
  public void failNextCommits(int count) {
    failuresLeft.set(count);
  }

  private Storer failingStorer(Storer storer) {
    return (Storer) Proxy.newProxyInstance(
        CommitFailingStorageManager.class.getClassLoader(),
        new Class<?>[]{Storer.class},
        (self, method, args) -> {
          if ("commit".equals(method.getName()) && (args == null || args.length == 0)
              && failuresLeft.getAndUpdate(left -> Math.max(0, left - 1)) > 0) {
            throw new IllegalStateException(FAILURE_MESSAGE);
          }
          return forward(storer, method, args);
        });
  }

  private static Object forward(Object target, java.lang.reflect.Method method, Object[] args)
      throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException invocationFailure) {
      throw invocationFailure.getCause();
    }
  }
}
