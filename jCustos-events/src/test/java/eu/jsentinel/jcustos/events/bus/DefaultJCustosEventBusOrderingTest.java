package eu.jsentinel.jcustos.events.bus;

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
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.store.InMemoryEnvelopeStore;
import eu.jsentinel.jcustos.events.store.JCustosEventCursor;
import eu.jsentinel.jcustos.events.store.JCustosEventEnvelopeStore;
import eu.jsentinel.jcustos.events.store.StoredEnvelope;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB53 (CWE-362): concurrent publishes for one scope (tenant, producer) must
 * reach the envelope store and the envelope taps in ascending sequence, so a
 * strict consumer ({@code new SequenceValidator()}, {@code REJECT}) accepts
 * every envelope. Real pipeline, in-memory stores and a freshly generated
 * Ed25519 key; the taps are real {@code SignedEnvelopePublisher}
 * implementations recording into a synchronised list. No mocks.
 */
@DisplayName("DefaultJCustosEventBus — ascending sequences under concurrent publishes (SB53)")
class DefaultJCustosEventBusOrderingTest {

  private static final int THREADS = 8;
  private static final int PER_THREAD = 500;
  private static final TenantId TENANT_A = TenantId.of("tenant-a");
  private static final TenantId TENANT_B = TenantId.of("tenant-b");

  private final BusFixtures fx = new BusFixtures();

  private DefaultJCustosEventBus bus(JCustosEventEnvelopeStore store) {
    return new DefaultJCustosEventBus(fx.publishPipeline(), store,
        ListenerErrorStrategy.ISOLATE_AND_CONTINUE, ForkJoinPool.commonPool(),
        () -> BusFixtures.T0);
  }

  private static LoginSucceededEvent event(TenantId tenant) {
    EventMetadata meta = EventMetadata.create(tenant, SubjectId.of("alice"),
        BusFixtures.T0, JCustosEventSeverity.INFO);
    return new LoginSucceededEvent(meta, "password");
  }

  /** A strict consumer with its own replay and sequence state. */
  private ConsumePipeline strictConsumer() {
    return new ConsumePipeline(fx.keyManagement, SignatureAlgorithms.defaults(),
        new InMemoryReplayStore(), new InMemorySequenceStore(), new SequenceValidator(),
        SequenceViolationStrategy.REJECT, fx.allowAll);
  }

  private static List<SignedJCustosEventEnvelope> recordTap(DefaultJCustosEventBus bus) {
    List<SignedJCustosEventEnvelope> seen = Collections.synchronizedList(new ArrayList<>());
    bus.subscribeEnvelope(seen::add);
    return seen;
  }

  private static List<StoredEnvelope> readStore(JCustosEventEnvelopeStore store) {
    return store.findAfter(JCustosEventCursor.start(), Integer.MAX_VALUE);
  }

  /**
   * Starts {@code threads} threads together on a latch; thread {@code t}
   * publishes {@code perThread} events built by {@code events}. Returns the
   * number of publishes that threw.
   */
  private static int publishConcurrently(DefaultJCustosEventBus bus, int threads, int perThread,
      IntFunction<LoginSucceededEvent> events) throws InterruptedException {
    CountDownLatch start = new CountDownLatch(1);
    AtomicInteger failures = new AtomicInteger();
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      for (int t = 0; t < threads; t++) {
        pool.execute(() -> {
          try {
            start.await();
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
          }
          for (int i = 0; i < perThread; i++) {
            try {
              bus.publish(events.apply(i));
            } catch (RuntimeException failure) {
              failures.incrementAndGet();
            }
          }
        });
      }
      start.countDown();
    } finally {
      pool.shutdown();
    }
    assertTrue(pool.awaitTermination(2, TimeUnit.MINUTES), "publishers finished");
    return failures.get();
  }

  private static void assertAscendingWithoutGap(List<SignedJCustosEventEnvelope> envelopes,
      String where) {
    Map<TenantId, Long> last = new LinkedHashMap<>();
    for (int i = 0; i < envelopes.size(); i++) {
      SignedJCustosEventEnvelope envelope = envelopes.get(i);
      long expected = last.getOrDefault(envelope.tenantId(), 0L) + 1;
      assertEquals(expected, envelope.sequence().value(),
          where + ": entry " + i + " of tenant " + envelope.tenantId().value()
              + " is out of sequence");
      last.put(envelope.tenantId(), expected);
    }
  }

  private void assertStrictConsumerAcceptsAll(List<SignedJCustosEventEnvelope> envelopes,
      String where) {
    ConsumePipeline consumer = strictConsumer();
    int valid = 0;
    List<JCustosEventVerificationResult> rejected = new ArrayList<>();
    for (SignedJCustosEventEnvelope envelope : envelopes) {
      JCustosEventVerificationResult verdict = consumer.verify(envelope, BusFixtures.T0);
      if (verdict.isValid()) {
        valid++;
      } else if (rejected.size() < 3) {
        rejected.add(verdict);
      }
    }
    assertEquals(envelopes.size(), valid,
        where + ": a strict consumer rejected envelopes, first verdicts " + rejected);
  }

  @RepeatedTest(5)
  @DisplayName("one tenant, 8 threads x 500: store positions equal sequences, tap strictly ascending")
  void oneTenantConcurrentPublishesStayInSequence() throws InterruptedException {
    InMemoryEnvelopeStore store = new InMemoryEnvelopeStore();
    DefaultJCustosEventBus bus = bus(store);
    List<SignedJCustosEventEnvelope> tapped = recordTap(bus);

    int failures = publishConcurrently(bus, THREADS, PER_THREAD, i -> event(TENANT_A));

    assertEquals(0, failures);
    List<StoredEnvelope> stored = readStore(store);
    assertEquals(THREADS * PER_THREAD, stored.size());
    for (StoredEnvelope entry : stored) {
      assertEquals(entry.cursor().position(), entry.envelope().sequence().value(),
          "store position and signed sequence differ");
    }
    List<SignedJCustosEventEnvelope> storeOrder =
        stored.stream().map(StoredEnvelope::envelope).toList();
    List<SignedJCustosEventEnvelope> tapOrder = List.copyOf(tapped);
    assertEquals(THREADS * PER_THREAD, tapOrder.size());
    assertAscendingWithoutGap(tapOrder, "tap");
    assertStrictConsumerAcceptsAll(storeOrder, "store order (SSE resume)");
    assertStrictConsumerAcceptsAll(tapOrder, "tap order (webhook / live SSE)");
  }

  @Test
  @DisplayName("two tenants alternating: each scope ascends without gap in store and tap")
  void twoTenantsStayInSequencePerScope() throws InterruptedException {
    InMemoryEnvelopeStore store = new InMemoryEnvelopeStore();
    DefaultJCustosEventBus bus = bus(store);
    List<SignedJCustosEventEnvelope> tapped = recordTap(bus);

    int failures = publishConcurrently(bus, THREADS, PER_THREAD,
        i -> event(i % 2 == 0 ? TENANT_A : TENANT_B));

    assertEquals(0, failures);
    List<SignedJCustosEventEnvelope> storeOrder =
        readStore(store).stream().map(StoredEnvelope::envelope).toList();
    List<SignedJCustosEventEnvelope> tapOrder = List.copyOf(tapped);
    assertEquals(THREADS * PER_THREAD, storeOrder.size());
    assertEquals(THREADS * PER_THREAD, tapOrder.size());
    assertEquals(THREADS * PER_THREAD / 2,
        storeOrder.stream().filter(e -> e.tenantId().equals(TENANT_A)).count());
    assertAscendingWithoutGap(storeOrder, "store");
    assertAscendingWithoutGap(tapOrder, "tap");
    assertStrictConsumerAcceptsAll(storeOrder, "store order");
    assertStrictConsumerAcceptsAll(tapOrder, "tap order");
  }

  /**
   * A real in-memory store whose {@value #FAILING_APPEND}-th append fails
   * before storing anything, honouring the atomic {@code append} contract.
   */
  private static final class FailingOnceUnderLoadStore implements JCustosEventEnvelopeStore {
    static final int FAILING_APPEND = 1000;
    private final InMemoryEnvelopeStore delegate = new InMemoryEnvelopeStore();
    private final AtomicInteger appends = new AtomicInteger();

    @Override
    public JCustosEventCursor append(SignedJCustosEventEnvelope envelope) {
      if (appends.incrementAndGet() == FAILING_APPEND) {
        throw new IllegalStateException("envelope store unavailable");
      }
      return delegate.append(envelope);
    }

    @Override
    public List<StoredEnvelope> findAfter(JCustosEventCursor cursor, int limit) {
      return delegate.findAfter(cursor, limit);
    }

    @Override
    public Optional<SignedJCustosEventEnvelope> findByEnvelopeId(EventEnvelopeId envelopeId) {
      return delegate.findByEnvelopeId(envelopeId);
    }

    @Override
    public long count() {
      return delegate.count();
    }
  }

  @Test
  @DisplayName("a store failure under load is handed back exactly; stored sequences stay gapless")
  void storeFailureUnderLoadLeavesNoGap() throws InterruptedException {
    FailingOnceUnderLoadStore store = new FailingOnceUnderLoadStore();
    DefaultJCustosEventBus bus = bus(store);
    List<SignedJCustosEventEnvelope> tapped = recordTap(bus);

    int failures = publishConcurrently(bus, THREADS, PER_THREAD, i -> event(TENANT_A));

    assertEquals(1, failures, "exactly the one refused append reaches its caller");
    int published = THREADS * PER_THREAD - 1;
    List<StoredEnvelope> stored = readStore(store);
    assertEquals(published, stored.size());
    for (StoredEnvelope entry : stored) {
      assertEquals(entry.cursor().position(), entry.envelope().sequence().value(),
          "the refused envelope's sequence was reused, so positions match sequences");
    }
    assertEquals(published,
        fx.publishSequence.lastSequence(TENANT_A, BusFixtures.PRODUCER).orElseThrow().value(),
        "abandon handed the refused sequence back (it returned true)");
    List<SignedJCustosEventEnvelope> storeOrder =
        stored.stream().map(StoredEnvelope::envelope).toList();
    assertAscendingWithoutGap(List.copyOf(tapped), "tap");
    assertStrictConsumerAcceptsAll(storeOrder, "store order");
    assertStrictConsumerAcceptsAll(List.copyOf(tapped), "tap order");
  }

  @Test
  @DisplayName("1000 publishAsync on the common pool: a strict consumer fed by the tap accepts all")
  void asyncPublishesReachTheTapInSequence() {
    DefaultJCustosEventBus bus = bus(new InMemoryEnvelopeStore());
    List<SignedJCustosEventEnvelope> tapped = recordTap(bus);

    List<CompletableFuture<Void>> futures = new ArrayList<>();
    for (int i = 0; i < 1000; i++) {
      futures.add(bus.publishAsync(event(TENANT_A)).toCompletableFuture());
    }
    CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).join();

    List<SignedJCustosEventEnvelope> tapOrder = List.copyOf(tapped);
    assertEquals(1000, tapOrder.size());
    assertAscendingWithoutGap(tapOrder, "tap");
    assertStrictConsumerAcceptsAll(tapOrder, "tap order");
  }
}
