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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.JCustosEventSequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC104 (CWE-778, CWE-682): under {@link SequenceViolationStrategy#ACCEPT_WITH_WARNING}
 * an accepted repeat or roll-back must not lower the stored high-water mark —
 * else the old envelopes behind the first one pass as in order without a
 * warning, and the next genuine envelope is reported as a gap. Real publish
 * and consume pipelines, fresh Ed25519 key, in-memory stores; no mocks.
 */
@DisplayName("ConsumePipeline — the sequence high-water mark never drops (SC104)")
class ConsumePipelineSequenceHighWaterTest {

  private final BusFixtures fx = new BusFixtures();

  /** Envelopes 1 to {@code count}, in order, from the real publish pipeline. */
  private List<SignedJCustosEventEnvelope> publish(int count) {
    PublishPipeline publisher = fx.publishPipeline();
    List<SignedJCustosEventEnvelope> envelopes = new ArrayList<>();
    for (int i = 1; i <= count; i++) {
      SignedJCustosEventEnvelope envelope = publisher.toEnvelope(BusFixtures.event());
      assertEquals(i, envelope.sequence().value(), "premise");
      envelopes.add(envelope);
    }
    return envelopes;
  }

  private static SignedJCustosEventEnvelope seq(List<SignedJCustosEventEnvelope> envelopes,
      long sequence) {
    return envelopes.get((int) sequence - 1);
  }

  private long mark(JCustosEventSequenceStore store) {
    return store.lastSequence(TenantId.DEFAULT, BusFixtures.PRODUCER).orElseThrow().value();
  }

  private ConsumePipeline consumer(InMemoryReplayStore replay, JCustosEventSequenceStore sequence,
      SequenceViolationStrategy strategy) {
    return new ConsumePipeline(fx.keyManagement, SignatureAlgorithms.defaults(), replay,
        sequence, new SequenceValidator(), strategy, fx.allowAll);
  }

  @Test
  @DisplayName("reordering 1, 2, 4, 3, 5, 6: the late 3 keeps the mark at 4, and 5 is in order")
  void reorderingKeepsTheMark() {
    List<SignedJCustosEventEnvelope> envelopes = publish(6);
    ConsumePipeline consumer = fx.consumePipeline(fx.allowAll,
        SequenceViolationStrategy.ACCEPT_WITH_WARNING);

    for (long sequence : new long[] {1, 2, 4, 3}) {
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          consumer.verify(seq(envelopes, sequence), BusFixtures.T0), "seq " + sequence);
    }
    assertEquals(4, mark(fx.consumeSequence), "the late 3 must not lower the mark");
    assertEquals(2, consumer.acceptedSequenceAnomalyCount(), "GAP for 4, ROLLBACK for 3");

    for (long sequence : new long[] {5, 6}) {
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          consumer.verify(seq(envelopes, sequence), BusFixtures.T0), "seq " + sequence);
    }
    assertEquals(2, consumer.acceptedSequenceAnomalyCount(),
        "5 is in order - no false loss alarm for 4, which did arrive");
    assertEquals(6, mark(fx.consumeSequence));
  }

  @Test
  @DisplayName("a replay store that lost its state: each re-submitted copy keeps the mark and is counted")
  void lostReplayStateWarnsForEveryCopy() {
    List<SignedJCustosEventEnvelope> envelopes = publish(11);
    ConsumePipeline before = consumer(fx.consumeReplay, fx.consumeSequence,
        SequenceViolationStrategy.ACCEPT_WITH_WARNING);
    for (long sequence = 1; sequence <= 10; sequence++) {
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          before.verify(seq(envelopes, sequence), BusFixtures.T0));
    }
    assertEquals(10, mark(fx.consumeSequence));

    // restart: a fresh replay store beside the sequence store that kept its state
    ConsumePipeline after = consumer(new InMemoryReplayStore(), fx.consumeSequence,
        SequenceViolationStrategy.ACCEPT_WITH_WARNING);
    for (long sequence = 3; sequence <= 7; sequence++) {
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          after.verify(seq(envelopes, sequence), BusFixtures.T0),
          "accepting the copy is what the strategy is for");
      assertEquals(10, mark(fx.consumeSequence), "copy " + sequence + " must keep the mark");
      assertEquals(sequence - 2, after.acceptedSequenceAnomalyCount(),
          "every copy is warned about and counted, not only the first");
    }

    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        after.verify(seq(envelopes, 11), BusFixtures.T0));
    assertEquals(11, mark(fx.consumeSequence));
    assertEquals(5, after.acceptedSequenceAnomalyCount(),
        "the genuine 11 is in order, not a gap");
  }

  @Test
  @DisplayName("control under REJECT: the copies are refused, the mark stays, 11 is in order")
  void rejectIsUnchanged() {
    List<SignedJCustosEventEnvelope> envelopes = publish(11);
    ConsumePipeline before = consumer(fx.consumeReplay, fx.consumeSequence,
        SequenceViolationStrategy.REJECT);
    for (long sequence = 1; sequence <= 10; sequence++) {
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          before.verify(seq(envelopes, sequence), BusFixtures.T0));
    }
    ConsumePipeline after = consumer(new InMemoryReplayStore(), fx.consumeSequence,
        SequenceViolationStrategy.REJECT);
    for (long sequence = 3; sequence <= 7; sequence++) {
      assertInstanceOf(JCustosEventVerificationResult.SequenceViolation.class,
          after.verify(seq(envelopes, sequence), BusFixtures.T0));
      assertEquals(10, mark(fx.consumeSequence));
    }
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        after.verify(seq(envelopes, 11), BusFixtures.T0));
    assertEquals(0, after.acceptedSequenceAnomalyCount());
  }

  @Test
  @DisplayName("an accepted roll-back whose hand-on fails: the mark was never moved, the replay mark is taken back")
  void rollBackOfAnUnmovedCommit() {
    List<SignedJCustosEventEnvelope> envelopes = publish(4);
    ConsumePipeline consumer = fx.consumePipeline(fx.allowAll,
        SequenceViolationStrategy.ACCEPT_WITH_WARNING);
    for (long sequence : new long[] {1, 2, 4}) {
      consumer.verify(seq(envelopes, sequence), BusFixtures.T0);
    }

    Result<JCustosEventVerificationResult, ConsumeCommitFailure> refused = consumer.verifyAndAccept(
        seq(envelopes, 3), BusFixtures.T0,
        valid -> Result.failure(new IllegalStateException("storage full")));

    assertTrue(refused.isFailure());
    assertEquals(ConsumeCommitFailure.Rollback.ROLLED_BACK,
        refused.fold(ok -> null, ConsumeCommitFailure::rollback));
    assertEquals(4, mark(fx.consumeSequence));
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(seq(envelopes, 3), BusFixtures.T0), "the retry is accepted again");
    assertEquals(4, mark(fx.consumeSequence));
  }

  @Test
  @DisplayName("race: an old envelope that commits first no longer makes the genuine next one fail")
  void oldEnvelopeCommittingFirstDoesNotDefeatTheNextOne() throws Exception {
    List<SignedJCustosEventEnvelope> envelopes = publish(11);
    OrderedCommitStore store = new OrderedCommitStore(EventSequence.of(11));
    store.updateSequence(TenantId.DEFAULT, BusFixtures.PRODUCER, EventSequence.of(10));
    ConsumePipeline consumer = consumer(new InMemoryReplayStore(), store,
        SequenceViolationStrategy.ACCEPT_WITH_WARNING);
    store.arm();

    ExecutorService threads = Executors.newFixedThreadPool(2);
    try {
      Future<JCustosEventVerificationResult> old =
          threads.submit(() -> consumer.verify(seq(envelopes, 3), BusFixtures.T0));
      Future<JCustosEventVerificationResult> genuine =
          threads.submit(() -> consumer.verify(seq(envelopes, 11), BusFixtures.T0));

      assertInstanceOf(JCustosEventVerificationResult.Valid.class, old.get(10, TimeUnit.SECONDS));
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          genuine.get(10, TimeUnit.SECONDS), "11 is the correct next envelope");
    } finally {
      threads.shutdownNow();
    }
    assertEquals(11, mark(store));
  }

  /**
   * A real store around {@link InMemorySequenceStore} that, once armed, lets
   * both verifications read before either commits, and lets the commit of the
   * envelope that is not {@code genuine} go first.
   */
  private static final class OrderedCommitStore implements JCustosEventSequenceStore {

    private final InMemorySequenceStore delegate = new InMemorySequenceStore();
    private final EventSequence genuine;
    private final CountDownLatch bothRead = new CountDownLatch(2);
    private final CountDownLatch oldCommitted = new CountDownLatch(1);
    private volatile boolean armed;

    OrderedCommitStore(EventSequence genuine) {
      this.genuine = genuine;
    }

    void arm() {
      armed = true;
    }

    @Override
    public Optional<EventSequence> lastSequence(TenantId tenantId, EventProducerId producerId) {
      Optional<EventSequence> observed = delegate.lastSequence(tenantId, producerId);
      if (armed) {
        bothRead.countDown();
        await(bothRead);
      }
      return observed;
    }

    @Override
    public void updateSequence(TenantId tenantId, EventProducerId producerId,
        EventSequence sequence) {
      delegate.updateSequence(tenantId, producerId, sequence);
    }

    @Override
    public EventSequence reserveNext(TenantId tenantId, EventProducerId producerId) {
      return delegate.reserveNext(tenantId, producerId);
    }

    @Override
    public boolean compareAndAdvance(TenantId tenantId, EventProducerId producerId,
        Optional<EventSequence> expectedLast, EventSequence newSequence) {
      if (!armed) {
        return delegate.compareAndAdvance(tenantId, producerId, expectedLast, newSequence);
      }
      if (newSequence.equals(genuine)) {
        await(oldCommitted);
        return delegate.compareAndAdvance(tenantId, producerId, expectedLast, newSequence);
      }
      try {
        return delegate.compareAndAdvance(tenantId, producerId, expectedLast, newSequence);
      } finally {
        oldCommitted.countDown();
      }
    }

    @Override
    public boolean releaseReservation(TenantId tenantId, EventProducerId producerId,
        EventSequence reserved) {
      return delegate.releaseReservation(tenantId, producerId, reserved);
    }

    private static void await(CountDownLatch latch) {
      try {
        if (!latch.await(5, TimeUnit.SECONDS)) {
          throw new IllegalStateException("latch timed out");
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException(e);
      }
    }
  }
}
