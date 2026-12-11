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

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.IntFunction;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Starts a number of calls on threads of their own behind one shared start
 * signal, so that they reach the store under test as close together as the
 * scheduler allows (SB88). The contract suites use it for their races.
 *
 * <p>Each call gets a thread of its own; the pool is shut down in every case.
 * A caller that does not reach the start line within {@value #START_SECONDS}
 * seconds fails the test, as does a call that does not finish within
 * {@value #CALL_SECONDS} seconds.</p>
 *
 * @since 00.85.00
 */
final class ContractRace {

  /** How long the callers may take to reach the start line. */
  static final long START_SECONDS = 10;
  /** How long each call may take once started. */
  static final long CALL_SECONDS = 30;

  private ContractRace() {
  }

  /**
   * Runs {@code threads} calls at once.
   *
   * @param threads number of concurrent calls; at least one
   * @param call    builds call {@code i} for {@code i} in {@code [0, threads)}
   * @param <T>     result type of the calls
   * @return the results, in the order of {@code i}
   * @throws Exception when a call failed; its cause is the call's exception
   */
  static <T> List<T> run(int threads, IntFunction<Callable<T>> call) throws Exception {
    if (threads < 1) {
      throw new IllegalArgumentException("threads must be >= 1");
    }
    requireNonNull(call, "call");
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      CountDownLatch ready = new CountDownLatch(threads);
      CountDownLatch start = new CountDownLatch(1);
      List<Future<T>> outcomes = new ArrayList<>(threads);
      for (int i = 0; i < threads; i++) {
        Callable<T> body = requireNonNull(call.apply(i), "call returned null");
        outcomes.add(pool.submit(() -> {
          ready.countDown();
          start.await();
          return body.call();
        }));
      }
      assertTrue(ready.await(START_SECONDS, TimeUnit.SECONDS), "callers did not start");
      start.countDown();
      List<T> results = new ArrayList<>(threads);
      for (Future<T> outcome : outcomes) {
        results.add(outcome.get(CALL_SECONDS, TimeUnit.SECONDS));
      }
      return results;
    } finally {
      pool.shutdownNow();
    }
  }
}
