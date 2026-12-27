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
package eu.jsentinel.jcustos.persistence.testkit;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import static java.util.Objects.requireNonNull;

/**
 * A "durable" store for the restart tests of SL199 that loses part of its state in a restart:
 * a store of the kind a third party might build on a database while it keeps locks, blocks,
 * marks or revocations in a process-local cache.
 *
 * <p>Every store it hands out is a JDK dynamic proxy in front of a real in-memory store. The
 * proxy notes each call that returned normally - the write-ahead log that stands for the
 * database. {@link #reopen(Object)} builds a fresh in-memory store and plays the log into it
 * through the {@link Replay}, which drops or rewrites the calls whose effect the faulty store
 * holds in memory only. A replay that plays every call unchanged gives a faithful restart.</p>
 *
 * @param <S> the store SPI
 */
final class ForgetfulRestartBackend<S> {

  /** Plays one logged call into the store after the restart. */
  @FunctionalInterface
  interface Replay<S> {
    /**
     * @param fresh  the store after the restart
     * @param method the logged method
     * @param args   its arguments
     * @throws Exception when the call fails
     */
    void play(S fresh, Method method, Object[] args) throws Exception;
  }

  private record Call(Method method, Object[] args) {
  }

  private record Life<S>(Supplier<S> factory, List<Call> log) {
  }

  private final Class<S> spi;
  private final Supplier<S> factory;
  private final Replay<S> replay;
  private final Map<Object, Life<S>> lives = new IdentityHashMap<>();

  ForgetfulRestartBackend(Class<S> spi, Supplier<S> factory, Replay<S> replay) {
    this.spi = requireNonNull(spi, "spi");
    this.factory = requireNonNull(factory, "factory");
    this.replay = requireNonNull(replay, "replay");
  }

  /**
   * A replay that drops the calls of the named methods and plays every other one.
   *
   * @param forgotten names of the methods whose effect is lost in a restart
   * @param <S>       the store SPI
   * @return the replay
   */
  static <S> Replay<S> forgetting(String... forgotten) {
    Set<String> names = Set.of(forgotten);
    return (fresh, method, args) -> {
      if (!names.contains(method.getName())) {
        invoke(fresh, method, args);
      }
    };
  }

  /**
   * Plays a call unchanged.
   *
   * @param target the store
   * @param method the method
   * @param args   the arguments
   * @return the result
   * @throws Exception the exception of the call
   */
  static Object invoke(Object target, Method method, Object[] args) throws Exception {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException failed) {
      if (failed.getCause() instanceof Exception cause) {
        throw cause;
      }
      throw failed;
    }
  }

  /** @return a fresh, empty store */
  S newStore() {
    return newStore(factory);
  }

  /**
   * @param seeded builds the store with its initial rows; called again for every restart
   * @return a fresh store as {@code seeded} builds it
   */
  S newStore(Supplier<S> seeded) {
    return wrap(new Life<>(seeded, new ArrayList<>()), seeded.get());
  }

  /**
   * The restart: a fresh store that the replay rebuilds from the log of {@code store}.
   *
   * @param store a store of this backend
   * @return the store after the restart
   */
  S reopen(S store) {
    Life<S> life = lives.remove(store);
    if (life == null) {
      throw new IllegalStateException("not a store of this backend: " + store);
    }
    S fresh = life.factory().get();
    for (Call call : life.log()) {
      try {
        replay.play(fresh, call.method(), call.args());
      } catch (Exception failed) {
        throw new IllegalStateException("replay of " + call.method().getName() + " failed", failed);
      }
    }
    return wrap(life, fresh);
  }

  private S wrap(Life<S> life, S target) {
    Object proxy = Proxy.newProxyInstance(spi.getClassLoader(), new Class<?>[] {spi},
        (self, method, args) -> {
          if (method.getDeclaringClass() == Object.class) {
            return switch (method.getName()) {
              case "equals" -> self == args[0];
              case "hashCode" -> System.identityHashCode(self);
              default -> "forgetful " + spi.getSimpleName();
            };
          }
          Object[] arguments = args == null ? new Object[0] : args.clone();
          Object result = invoke(target, method, arguments);
          life.log().add(new Call(method, arguments));
          return result;
        });
    S store = spi.cast(proxy);
    lives.put(store, life);
    return store;
  }
}
