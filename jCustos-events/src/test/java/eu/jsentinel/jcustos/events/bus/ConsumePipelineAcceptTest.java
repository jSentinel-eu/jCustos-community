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
import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC028: {@link ConsumePipeline#verifyAndAccept} takes the commit back when the
 * sink does not take the envelope over, so that the producer's retry is
 * accepted — real pipeline, real in-memory stores, real signed envelopes.
 */
@DisplayName("ConsumePipeline.verifyAndAccept — commit and hand-on as one unit (SC028)")
class ConsumePipelineAcceptTest {

  private static final AcceptedEnvelopeSink REFUSING =
      valid -> Result.failure(new IllegalStateException("storage: no space left on device"));

  private final BusFixtures fx = new BusFixtures();

  private ConsumePipeline pipeline(JCustosEventReplayStore replay, SequenceValidator validator) {
    return new ConsumePipeline(fx.keyManagement, SignatureAlgorithms.defaults(), replay,
        fx.consumeSequence, validator, SequenceViolationStrategy.REJECT, fx.allowAll);
  }

  private SignedJCustosEventEnvelope envelopeWithSequence(long sequence) {
    if (sequence > 1) {
      fx.publishSequence.updateSequence(TenantId.DEFAULT, BusFixtures.PRODUCER,
          EventSequence.of(sequence - 1));
    }
    SignedJCustosEventEnvelope envelope = fx.publishPipeline().toEnvelope(BusFixtures.event());
    assertEquals(sequence, envelope.sequence().value(), "premise");
    return envelope;
  }

  private Optional<EventSequence> last() {
    return fx.consumeSequence.lastSequence(TenantId.DEFAULT, BusFixtures.PRODUCER);
  }

  private static AcceptedEnvelopeSink collecting(List<SignedJCustosEventEnvelope> stored) {
    return valid -> {
      stored.add(valid.envelope());
      return Result.success(valid.envelope().envelopeId());
    };
  }

  private static ConsumeCommitFailure failureOf(
      Result<JCustosEventVerificationResult, ConsumeCommitFailure> result) {
    assertTrue(result.isFailure(), "expected a commit failure, got " + result);
    return result.fold(ok -> null, failure -> failure);
  }

  private static JCustosEventVerificationResult resultOf(
      Result<JCustosEventVerificationResult, ConsumeCommitFailure> result) {
    assertTrue(result.isSuccess(), "expected a verification result, got " + result);
    return result.getOrThrow();
  }

  @Test
  @DisplayName("a refusing sink on a fresh scope leaves the envelope unseen and the scope fresh")
  void refusedOnAFreshScopeRollsBack() {
    ConsumePipeline consumer = fx.consumePipeline();
    SignedJCustosEventEnvelope envelope = envelopeWithSequence(1);

    ConsumeCommitFailure failure = failureOf(
        consumer.verifyAndAccept(envelope, BusFixtures.T0, REFUSING));

    assertEquals(ConsumeCommitFailure.Rollback.ROLLED_BACK, failure.rollback());
    assertTrue(failure.retryable());
    assertEquals(IllegalStateException.class.getName(), failure.causeClassName());
    assertEquals(envelope.envelopeId(), failure.envelopeId());
    assertEquals(envelope.sequence(), failure.sequence());
    assertFalse(fx.consumeReplay.hasSeen(envelope.envelopeId()));
    assertEquals(Optional.empty(), last());

    List<SignedJCustosEventEnvelope> stored = new ArrayList<>();
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        resultOf(consumer.verifyAndAccept(envelope, BusFixtures.T0, collecting(stored))),
        "the retry of the same envelope is accepted");
    assertEquals(List.of(envelope), stored);
    assertEquals(Optional.of(EventSequence.FIRST), last());
  }

  @Test
  @DisplayName("SC028-D2: a fresh scope whose first envelope is above FIRST is emptied, not set to 0")
  void refusedFirstEnvelopeAboveFirstLeavesTheScopeFresh() {
    ConsumePipeline consumer = pipeline(fx.consumeReplay, new SequenceValidator(100, 10));
    SignedJCustosEventEnvelope fifty = envelopeWithSequence(50);

    assertEquals(ConsumeCommitFailure.Rollback.ROLLED_BACK,
        failureOf(consumer.verifyAndAccept(fifty, BusFixtures.T0, REFUSING)).rollback());
    assertEquals(Optional.empty(), last(), "no value at all: Optional.of(0) would expect FIRST");

    List<SignedJCustosEventEnvelope> stored = new ArrayList<>();
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        resultOf(consumer.verifyAndAccept(fifty, BusFixtures.T0, collecting(stored))),
        "the retry is accepted as the baseline of the fresh scope");
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        resultOf(consumer.verifyAndAccept(envelopeWithSequence(51), BusFixtures.T0,
            collecting(stored))), "and the producer is not locked out");
    assertEquals(Optional.of(EventSequence.of(51)), last());
  }

  @Test
  @DisplayName("on an established scope with a tolerated gap the sequence returns to the observed value")
  void refusedOnAnEstablishedScopeRestoresTheObservedSequence() {
    fx.consumeSequence.updateSequence(TenantId.DEFAULT, BusFixtures.PRODUCER, EventSequence.of(5));
    ConsumePipeline consumer = pipeline(fx.consumeReplay, new SequenceValidator(1, 10));
    SignedJCustosEventEnvelope eight = envelopeWithSequence(8);

    ConsumeCommitFailure failure = failureOf(
        consumer.verifyAndAccept(eight, BusFixtures.T0, REFUSING));

    assertEquals(ConsumeCommitFailure.Rollback.ROLLED_BACK, failure.rollback());
    assertFalse(fx.consumeReplay.hasSeen(eight.envelopeId()));
    assertEquals(Optional.of(EventSequence.of(5)), last());
    assertEquals(0, consumer.acceptedSequenceAnomalyCount(),
        "an envelope that was not taken over is no accepted anomaly");
  }

  @Test
  @DisplayName("a sink that throws is a refusal like any other")
  void throwingSinkRollsBack() {
    ConsumePipeline consumer = fx.consumePipeline();
    SignedJCustosEventEnvelope envelope = envelopeWithSequence(1);

    ConsumeCommitFailure failure = failureOf(consumer.verifyAndAccept(envelope, BusFixtures.T0,
        valid -> {
          throw new IllegalStateException("store down");
        }));

    assertEquals(ConsumeCommitFailure.Rollback.ROLLED_BACK, failure.rollback());
    assertEquals(IllegalStateException.class.getName(), failure.causeClassName());
    assertFalse(fx.consumeReplay.hasSeen(envelope.envelopeId()));
    assertEquals(Optional.empty(), last());
  }

  @Test
  @DisplayName("an Error from the sink takes the commit back and propagates")
  void errorFromTheSinkRollsBackAndPropagates() {
    ConsumePipeline consumer = fx.consumePipeline();
    SignedJCustosEventEnvelope envelope = envelopeWithSequence(1);

    assertThrows(LinkageError.class, () -> consumer.verifyAndAccept(envelope, BusFixtures.T0,
        valid -> {
          throw new LinkageError("a type the store cannot link");
        }));

    assertFalse(fx.consumeReplay.hasSeen(envelope.envelopeId()));
    assertEquals(Optional.empty(), last());
  }

  @Test
  @DisplayName("a replay store without forget keeps the mark, and the sequence stays so later envelopes pass")
  void replayStoreWithoutForgetKeepsTheSequence() {
    InMemoryReplayStore delegate = new InMemoryReplayStore();
    JCustosEventReplayStore withoutForget = new JCustosEventReplayStore() {
      @Override
      public boolean markSeen(EventEnvelopeId envelopeId, Instant expiresAt) {
        return delegate.markSeen(envelopeId, expiresAt);
      }

      @Override
      public boolean hasSeen(EventEnvelopeId envelopeId) {
        return delegate.hasSeen(envelopeId);
      }

      @Override
      public void purgeExpired(Instant now) {
        delegate.purgeExpired(now);
      }
    };
    ConsumePipeline consumer = pipeline(withoutForget, new SequenceValidator());
    SignedJCustosEventEnvelope first = envelopeWithSequence(1);

    ConsumeCommitFailure failure = failureOf(
        consumer.verifyAndAccept(first, BusFixtures.T0, REFUSING));

    assertEquals(ConsumeCommitFailure.Rollback.REPLAY_MARK_KEPT, failure.rollback());
    assertFalse(failure.retryable());
    assertTrue(delegate.hasSeen(first.envelopeId()));
    assertEquals(Optional.of(EventSequence.FIRST), last(),
        "a sequence set back behind a kept mark would make every later envelope a gap");
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        resultOf(consumer.verifyAndAccept(envelopeWithSequence(2), BusFixtures.T0,
            collecting(new ArrayList<>()))), "the producer is not locked out");
  }

  @Test
  @DisplayName("a later envelope committed in between leaves the sequence where it is: SEQUENCE_MOVED_ON")
  void laterEnvelopeInBetweenMovesTheSequenceOn() {
    ConsumePipeline consumer = fx.consumePipeline();
    SignedJCustosEventEnvelope first = envelopeWithSequence(1);
    SignedJCustosEventEnvelope second = envelopeWithSequence(2);

    ConsumeCommitFailure failure = failureOf(consumer.verifyAndAccept(first, BusFixtures.T0,
        valid -> {
          // a concurrent consumer of the same producer commits sequence 2 meanwhile
          assertTrue(consumer.verify(second, BusFixtures.T0).isValid());
          return Result.failure(new IllegalStateException("store down"));
        }));

    assertEquals(ConsumeCommitFailure.Rollback.SEQUENCE_MOVED_ON, failure.rollback());
    assertEquals(Optional.of(EventSequence.of(2)), last(), "the later commit is not undone");
    assertFalse(fx.consumeReplay.hasSeen(first.envelopeId()));
  }

  @Test
  @DisplayName("a replay store that throws in markSeen: the sequence is set back, in both entry points")
  void throwingMarkSeenRollsTheSequenceBack() {
    AtomicInteger failuresLeft = new AtomicInteger(2);
    InMemoryReplayStore delegate = new InMemoryReplayStore();
    JCustosEventReplayStore failing = new JCustosEventReplayStore() {
      @Override
      public boolean markSeen(EventEnvelopeId envelopeId, Instant expiresAt) {
        if (failuresLeft.getAndDecrement() > 0) {
          throw new IllegalStateException("replay store down");
        }
        return delegate.markSeen(envelopeId, expiresAt);
      }

      @Override
      public boolean hasSeen(EventEnvelopeId envelopeId) {
        return delegate.hasSeen(envelopeId);
      }

      @Override
      public void purgeExpired(Instant now) {
        delegate.purgeExpired(now);
      }

      @Override
      public boolean forget(EventEnvelopeId envelopeId) {
        return delegate.forget(envelopeId);
      }
    };
    ConsumePipeline consumer = pipeline(failing, new SequenceValidator());
    SignedJCustosEventEnvelope envelope = envelopeWithSequence(1);

    ConsumeCommitFailure failure = failureOf(consumer.verifyAndAccept(envelope, BusFixtures.T0,
        collecting(new ArrayList<>())));
    assertEquals(ConsumeCommitFailure.Rollback.ROLLED_BACK, failure.rollback());
    assertEquals(Optional.empty(), last());

    assertThrows(IllegalStateException.class, () -> consumer.verify(envelope, BusFixtures.T0));
    assertEquals(Optional.empty(), last(), "verify takes the sequence back before it rethrows");

    assertTrue(consumer.verify(envelope, BusFixtures.T0).isValid(),
        "the retry is accepted, not refused as a sequence violation");
  }

  @Test
  @DisplayName("a rejection is returned as it is, and the sink is never called")
  void rejectionPassesThroughWithoutTheSink() {
    ConsumePipeline consumer = fx.consumePipeline();
    SignedJCustosEventEnvelope envelope = envelopeWithSequence(1);
    assertTrue(consumer.verify(envelope, BusFixtures.T0).isValid());
    AtomicInteger calls = new AtomicInteger();

    JCustosEventVerificationResult replay = resultOf(consumer.verifyAndAccept(envelope,
        BusFixtures.T0, valid -> {
          calls.incrementAndGet();
          return Result.success(valid);
        }));

    assertInstanceOf(JCustosEventVerificationResult.ReplayDetected.class, replay);
    assertEquals(0, calls.get());
  }

  @Test
  @DisplayName("the success carries the very Valid result the sink received")
  void successReturnsTheValidTheSinkSaw() {
    ConsumePipeline consumer = fx.consumePipeline();
    List<JCustosEventVerificationResult.Valid> seen = new ArrayList<>();

    JCustosEventVerificationResult result = resultOf(consumer.verifyAndAccept(
        envelopeWithSequence(1), BusFixtures.T0, valid -> {
          seen.add(valid);
          return Result.success(valid);
        }));

    assertEquals(1, seen.size());
    assertSame(seen.get(0), result);
  }
}
