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
package eu.jsentinel.jcustos.test;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemorySubjectStoreTest {

  @Test
  @DisplayName("currentSubject returns empty for unbound type")
  void emptyByDefault() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    assertTrue(store.currentSubject(String.class).isEmpty());
  }

  @Test
  @DisplayName("set then currentSubject returns the bound value")
  void setThenGet() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    store.setCurrentSubject("alice", String.class);
    assertEquals("alice", store.currentSubject(String.class).orElseThrow());
  }

  @Test
  @DisplayName("set replaces a prior binding for the same type")
  void setReplaces() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    store.setCurrentSubject("alice", String.class);
    store.setCurrentSubject("bob", String.class);
    assertEquals("bob", store.currentSubject(String.class).orElseThrow());
  }

  @Test
  @DisplayName("delete removes the binding for the given type")
  void deleteRemoves() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    store.setCurrentSubject("alice", String.class);
    store.deleteCurrentSubject(String.class);
    assertTrue(store.currentSubject(String.class).isEmpty());
  }

  @Test
  @DisplayName("bindings for distinct subject types are independent")
  void typesAreIndependent() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    store.setCurrentSubject("alice", String.class);
    store.setCurrentSubject(42, Integer.class);
    assertEquals("alice", store.currentSubject(String.class).orElseThrow());
    assertEquals(42, store.currentSubject(Integer.class).orElseThrow());
  }

  @Test
  @DisplayName("setCurrentSubject rejects a null subject with a clear message")
  void setRejectsNullSubject() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    NullPointerException thrown = assertThrows(NullPointerException.class,
        () -> store.setCurrentSubject(null, String.class));
    assertEquals("subject must not be null", thrown.getMessage());
  }

  @Test
  @DisplayName("setCurrentSubject rejects a null subject type")
  void setRejectsNullType() {
    InMemorySubjectStore store = new InMemorySubjectStore();
    assertThrows(NullPointerException.class,
        () -> store.setCurrentSubject("alice", null));
  }

  @Test
  @DisplayName("ER49: parallel set/get/delete across subject types lose no binding")
  void concurrentAccessIsThreadSafe() throws InterruptedException {
    // Distinct subject types: the array classes String[], String[][], ...
    // Enough keys that a plain HashMap resizes while the threads write.
    int typeCount = 240;
    List<Class<Object>> types = new ArrayList<>();
    List<Object> subjects = new ArrayList<>();
    for (int dimensions = 1; dimensions <= typeCount; dimensions++) {
      Object subject = Array.newInstance(String.class, new int[dimensions]);
      @SuppressWarnings("unchecked")
      Class<Object> type = (Class<Object>) subject.getClass();
      types.add(type);
      subjects.add(subject);
    }
    int threads = 8;

    for (int round = 0; round < 25; round++) {
      InMemorySubjectStore store = new InMemorySubjectStore();
      Queue<Throwable> failures = new ConcurrentLinkedQueue<>();
      CountDownLatch start = new CountDownLatch(1);
      ExecutorService pool = Executors.newFixedThreadPool(threads);
      try {
        for (int t = 0; t < threads; t++) {
          int thread = t;
          pool.execute(() -> {
            try {
              start.await();
              for (int k = thread; k < typeCount; k += threads) {
                Class<Object> type = types.get(k);
                // A transient binding, deleted again, then the final one.
                store.setCurrentSubject(subjects.get(k), type);
                store.currentSubject(type);
                store.deleteCurrentSubject(type);
                store.setCurrentSubject(subjects.get(k), type);
                store.currentSubject(types.get((k + 1) % typeCount));
              }
            } catch (InterruptedException e) {
              Thread.currentThread().interrupt();
              failures.add(e);
            } catch (Throwable e) {
              failures.add(e);
            }
          });
        }
        start.countDown();
        pool.shutdown();
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS), "worker threads must finish");
      } finally {
        pool.shutdownNow();
      }

      assertTrue(failures.isEmpty(), "no thread may fail in round " + round + ": " + failures);
      for (int k = 0; k < typeCount; k++) {
        assertSame(subjects.get(k), store.currentSubject(types.get(k)).orElse(null),
            "binding lost in round " + round + " for " + types.get(k).getSimpleName());
      }
    }
  }
}
