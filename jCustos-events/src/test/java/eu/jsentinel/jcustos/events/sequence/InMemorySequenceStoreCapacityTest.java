package eu.jsentinel.jcustos.events.sequence;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.util.CapacityBound;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL160 (CWE-770): the in-memory sequence store holds a bounded number of
 * {@code (tenant, producer)} scopes and refuses new ones when full, never
 * evicting a scope. Real store, real threads; no mocks.
 */
@DisplayName("InMemorySequenceStore — capacity (SL160)")
class InMemorySequenceStoreCapacityTest {

  private static final EventProducerId P = EventProducerId.of("rest-primary");

  private static TenantId tenant(int n) {
    return TenantId.of("tenant-" + n);
  }

  @Test
  @DisplayName("a full store refuses a new scope on every path and keeps serving the known ones")
  void fullStoreRefusesNewScopes() {
    InMemorySequenceStore store = new InMemorySequenceStore(3);
    for (int i = 0; i < 3; i++) {
      assertTrue(store.compareAndAdvance(tenant(i), P, Optional.empty(), EventSequence.FIRST));
    }
    assertEquals(3, store.size());

    assertFalse(store.compareAndAdvance(tenant(3), P, Optional.empty(), EventSequence.FIRST),
        "consume side: a new scope beyond the capacity is refused");
    IllegalStateException publish = assertThrows(IllegalStateException.class,
        () -> store.reserveNext(tenant(3), P));
    assertTrue(publish.getMessage().startsWith(InMemorySequenceStore.CAPACITY_EXCEEDED_CODE),
        publish.getMessage());
    assertEquals("events/sequence-store-capacity-exceeded",
        InMemorySequenceStore.CAPACITY_EXCEEDED_CODE);
    assertEquals(CapacityBound.capacityExceededCode(InMemorySequenceStore.CAPACITY_NAMESPACE),
        InMemorySequenceStore.CAPACITY_EXCEEDED_CODE);
    assertThrows(IllegalStateException.class,
        () -> store.updateSequence(tenant(3), P, EventSequence.of(7)));
    assertTrue(store.lastSequence(tenant(3), P).isEmpty(), "no sequence was used up");
    assertEquals(3, store.size());

    // known scopes keep working
    assertTrue(store.compareAndAdvance(tenant(0), P, Optional.of(EventSequence.FIRST),
        EventSequence.of(2)));
    assertEquals(EventSequence.of(2), store.reserveNext(tenant(1), P));
    store.updateSequence(tenant(2), P, EventSequence.of(9));
    assertEquals(3, store.size());
  }

  @Test
  @DisplayName("removing a scope - reset, hand-back of FIRST, compare-and-clear - frees its slot")
  void removalFreesASlot() {
    InMemorySequenceStore store = new InMemorySequenceStore(2);
    store.reserveNext(tenant(0), P);
    store.reserveNext(tenant(1), P);
    assertThrows(IllegalStateException.class, () -> store.reserveNext(tenant(2), P));

    store.resetSequence(tenant(0), P);
    assertEquals(EventSequence.FIRST, store.reserveNext(tenant(2), P));
    assertThrows(IllegalStateException.class, () -> store.reserveNext(tenant(3), P));

    assertTrue(store.releaseReservation(tenant(2), P, EventSequence.FIRST));
    assertEquals(EventSequence.FIRST, store.reserveNext(tenant(3), P));

    assertTrue(store.compareAndClear(tenant(3), P, EventSequence.FIRST));
    assertTrue(store.compareAndAdvance(tenant(4), P, Optional.empty(), EventSequence.FIRST));
    assertEquals(2, store.size());

    // resetting an unknown scope frees nothing it does not hold
    store.resetSequence(tenant(99), P);
    assertThrows(IllegalStateException.class, () -> store.reserveNext(tenant(5), P));
  }

  @Test
  @DisplayName("16 threads creating 1000 scopes at once fill exactly the capacity of 100")
  void concurrentCreationNeverExceedsTheCapacity() throws Exception {
    InMemorySequenceStore store = new InMemorySequenceStore(100);
    int threads = 16;
    CyclicBarrier start = new CyclicBarrier(threads);
    AtomicInteger next = new AtomicInteger();
    AtomicInteger admitted = new AtomicInteger();
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      List<Future<?>> workers = new ArrayList<>();
      for (int t = 0; t < threads; t++) {
        workers.add(pool.submit(() -> {
          start.await(10, TimeUnit.SECONDS);
          for (int n; (n = next.getAndIncrement()) < 1_000; ) {
            if (store.compareAndAdvance(tenant(n), P, Optional.empty(), EventSequence.FIRST)) {
              admitted.incrementAndGet();
            }
            assertTrue(store.size() <= 100, "size " + store.size());
          }
          return null;
        }));
      }
      for (Future<?> worker : workers) {
        worker.get(30, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }
    assertEquals(100, admitted.get(), "exactly the capacity is admitted");
    assertEquals(100, store.size());
  }

  @Test
  @DisplayName("the no-argument store is bounded to CapacityBound.DEFAULT_MAX_ENTRIES")
  void defaultCapacityIsTheSharedBound() {
    InMemorySequenceStore store = new InMemorySequenceStore();
    assertEquals(CapacityBound.DEFAULT_MAX_ENTRIES, store.capacity());
    for (int i = 0; i < CapacityBound.DEFAULT_MAX_ENTRIES; i++) {
      assertTrue(store.compareAndAdvance(tenant(i), P, Optional.empty(), EventSequence.FIRST));
    }
    assertEquals(CapacityBound.DEFAULT_MAX_ENTRIES, store.size());
    assertFalse(store.compareAndAdvance(tenant(-1), P, Optional.empty(), EventSequence.FIRST));
    assertThrows(IllegalArgumentException.class, () -> new InMemorySequenceStore(0));
  }
}
