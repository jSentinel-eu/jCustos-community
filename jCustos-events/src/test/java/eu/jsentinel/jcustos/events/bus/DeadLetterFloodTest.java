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

import eu.jsentinel.jcustos.events.api.EventEnvelopeId;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.store.InMemoryDeadLetterStore;
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetter;
import eu.jsentinel.jcustos.events.store.RejectionReason;
import eu.jsentinel.jcustos.events.types.DeadLetteredEvent;
import eu.jsentinel.jcustos.events.types.EventBusSelfObservabilityEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JS-SEC-109: one captured, validly signed but expired envelope is submitted
 * over and over — no key needed. Real consume pipeline, real failure handler
 * with the operational policy, real in-memory dead-letter store. No mocks.
 */
@DisplayName("Dead-letter store — replayed rejection (JS-SEC-109)")
class DeadLetterFloodTest {

  // 1 000 submissions, not the 10 000 of the analysis: the handler writes one
  // operator log line per rejected authenticated envelope, and the property
  // does not depend on the count. DeadLetterRecorderTest repeats 10 000 times.
  private static final int SUBMISSIONS = 1_000;

  @Test
  @DisplayName("the same expired envelope dead-lettered over and over leaves exactly one open record")
  void replayedExpiredEnvelopeIsStoredOnce() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope captured = fx.publishPipeline().toEnvelope(BusFixtures.event());
    Instant afterExpiry = BusFixtures.T0.plus(Duration.ofMinutes(6));
    InMemoryDeadLetterStore store = new InMemoryDeadLetterStore();
    List<EventBusSelfObservabilityEvent> deadLettered = new ArrayList<>();
    ConsumeFailureHandler handler = new ConsumeFailureHandler(
        ConsumeFailurePolicy.operationalDefaults(), store,
        event -> {
          if (event instanceof DeadLetteredEvent) {
            deadLettered.add(event);
          }
        },
        () -> afterExpiry);
    ConsumePipeline consumer = fx.consumePipeline();

    for (int i = 0; i < SUBMISSIONS; i++) {
      JCustosEventVerificationResult result = consumer.verify(captured, afterExpiry);
      assertInstanceOf(JCustosEventVerificationResult.Expired.class, result);
      assertEquals(ConsumeFailureAction.REJECT_AND_DEAD_LETTER,
          handler.handle(captured, result));
    }

    List<JCustosEventDeadLetter> open = store.findOpen(Integer.MAX_VALUE);
    assertEquals(1, open.size(), "one captured envelope must retain one record");
    assertEquals(RejectionReason.EXPIRED, open.get(0).reason());
    assertEquals(captured, open.get(0).envelope());
    assertEquals((long) SUBMISSIONS, store.occurrences(open.get(0).id()),
        "the repeats are counted on the record instead");
    assertEquals(1, deadLettered.size(), "and announced once");
  }

  @Test
  @DisplayName("SL158: 1000 distinct expired envelopes of 512 KiB each never hold more than the byte budget of the store")
  void largeDistinctRejectionsStayWithinTheByteBudget() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope template = fx.publishPipeline().toEnvelope(BusFixtures.event());
    Instant afterExpiry = BusFixtures.T0.plus(Duration.ofMinutes(6));
    long budget = InMemoryDeadLetterStore.DEFAULT_MAX_RETAINED_BYTES;
    InMemoryDeadLetterStore store = new InMemoryDeadLetterStore();
    assertEquals(16L << 20, store.maxRetainedBytes());
    ConsumeFailureHandler handler = new ConsumeFailureHandler(
        ConsumeFailurePolicy.operationalDefaults(), store, event -> { }, () -> afterExpiry);
    ConsumePipeline consumer = fx.consumePipeline();
    byte[] payload = new byte[512 << 10];

    SignedJCustosEventEnvelope last = null;
    for (int i = 0; i < SUBMISSIONS; i++) {
      Arrays.fill(payload, 0, 8, (byte) ('a' + i % 26));
      // A bound key holder signs a large, already expired envelope - distinct
      // content every time, so no record folds into another (SL158).
      last = SignedEnvelopes.sign(SignedEnvelopes.withPayloadBytes(
          BusFixtures.rebuild(template).envelopeId(EventEnvelopeId.of("large-" + i)), payload),
          fx.keyManagement);
      JCustosEventVerificationResult result = consumer.verify(last, afterExpiry);
      assertInstanceOf(JCustosEventVerificationResult.Expired.class, result);
      handler.handle(last, result);
      assertTrue(store.retainedBytes() <= budget,
          "after " + (i + 1) + " rejections the store holds " + store.retainedBytes()
              + " bytes, above its budget of " + budget);
    }

    List<JCustosEventDeadLetter> open = store.findOpen(Integer.MAX_VALUE);
    long held = open.stream().mapToLong(JCustosEventDeadLetter::retainedBytes).sum();
    assertEquals(held, store.retainedBytes(), "the running total matches the open records");
    assertTrue(open.size() < 32, "a 16 MiB budget holds fewer than 32 such records: "
        + open.size());
    assertEquals(SUBMISSIONS - open.size(), store.evictedCount(),
        "every record that is gone was evicted and counted");
    assertEquals(last, open.get(open.size() - 1).envelope(), "the newest record is kept");
    assertEquals(0L, store.oversizedCount());
  }

  @Test
  @DisplayName("SL158: a dead letter larger than the whole byte budget is not retained but counted, and the rejection is still announced")
  void oversizedRejectionIsCountedNotRetained() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope template = fx.publishPipeline().toEnvelope(BusFixtures.event());
    Instant afterExpiry = BusFixtures.T0.plus(Duration.ofMinutes(6));
    InMemoryDeadLetterStore store = new InMemoryDeadLetterStore(10, 64 << 10);
    List<EventBusSelfObservabilityEvent> deadLettered = new ArrayList<>();
    ConsumeFailureHandler handler = new ConsumeFailureHandler(
        ConsumeFailurePolicy.operationalDefaults(), store, deadLettered::add, () -> afterExpiry);
    ConsumePipeline consumer = fx.consumePipeline();

    SignedJCustosEventEnvelope small = SignedEnvelopes.sign(SignedEnvelopes.withPayloadBytes(
        BusFixtures.rebuild(template).envelopeId(EventEnvelopeId.of("small")), new byte[1_024]),
        fx.keyManagement);
    SignedJCustosEventEnvelope huge = SignedEnvelopes.sign(SignedEnvelopes.withPayloadBytes(
        BusFixtures.rebuild(template).envelopeId(EventEnvelopeId.of("huge")), new byte[65 << 10]),
        fx.keyManagement);
    handler.handle(small, consumer.verify(small, afterExpiry));
    handler.handle(huge, consumer.verify(huge, afterExpiry));

    List<JCustosEventDeadLetter> open = store.findOpen(Integer.MAX_VALUE);
    assertEquals(1, open.size(), "the small record stays, the huge one is not kept");
    assertEquals(small, open.get(0).envelope());
    assertEquals(1L, store.oversizedCount());
    assertEquals(0L, store.evictedCount(), "an oversized record does not push others out");
    assertTrue(store.retainedBytes() <= store.maxRetainedBytes());
    assertEquals(2, deadLettered.stream().filter(DeadLetteredEvent.class::isInstance).count(),
        "both rejections are announced on the bus");
  }
}
