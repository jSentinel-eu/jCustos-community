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
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL160 (CWE-770): a key holder whose producer may publish for any tenant
 * signs envelopes for invented tenants. Real key management with a bound
 * producer, real allow-list policy with a grant for any tenant, real consume
 * and publish pipelines over a sequence store bounded to 100 scopes. No mocks.
 */
@DisplayName("ConsumePipeline — sequence scopes of invented tenants (SL160)")
class SequenceScopeFloodTest {

  private final BusFixtures fx = new BusFixtures();
  private final InMemorySequenceStore consumeSequence = new InMemorySequenceStore(100);
  private final InMemoryReplayStore consumeReplay = new InMemoryReplayStore();
  private final ConsumePipeline consumer = new ConsumePipeline(fx.keyManagement,
      SignatureAlgorithms.defaults(), consumeReplay, consumeSequence, new SequenceValidator(),
      SequenceViolationStrategy.REJECT, fx.allowAll);

  /** A correctly signed envelope of the bound producer for tenant {@code n}, sequence 1. */
  private SignedJCustosEventEnvelope forTenant(int n) {
    SignedJCustosEventEnvelope genuine = fx.publishPipeline().toEnvelope(
        new LoginSucceededEvent(EventMetadata.create(TenantId.of("t".repeat(200) + n),
            SubjectId.of("alice"), BusFixtures.T0, JCustosEventSeverity.INFO), "password"));
    return SignedEnvelopes.sign(BusFixtures.rebuild(genuine)
        .envelopeId(EventEnvelopeId.of("flood-" + n))
        .sequence(EventSequence.FIRST), fx.keyManagement);
  }

  @Test
  @DisplayName("100 tenants are accepted, the 101st is rejected without touching replay or sequence store, known scopes go on")
  void newTenantBeyondTheBoundIsRejected() {
    for (int n = 0; n < 100; n++) {
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          consumer.verify(forTenant(n), BusFixtures.T0));
    }
    assertEquals(100, consumeSequence.size());

    SignedJCustosEventEnvelope overflow = forTenant(100);
    assertInstanceOf(JCustosEventVerificationResult.SequenceViolation.class,
        consumer.verify(overflow, BusFixtures.T0));
    assertFalse(consumeReplay.hasSeen(overflow.envelopeId()),
        "the rejected envelope is not marked seen, so nothing of it is kept");
    assertTrue(consumeSequence.lastSequence(overflow.tenantId(), overflow.producerId()).isEmpty());
    assertEquals(100, consumeSequence.size());

    // the next envelope of a known scope is still accepted
    SignedJCustosEventEnvelope known = forTenant(7);
    SignedJCustosEventEnvelope second = SignedEnvelopes.sign(BusFixtures.rebuild(known)
        .envelopeId(EventEnvelopeId.of("known-2"))
        .sequence(EventSequence.of(2)), fx.keyManagement);
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(second, BusFixtures.T0));
    assertTrue(consumeSequence.size() <= 100);

    // a reset frees a slot for a new tenant
    consumeSequence.resetSequence(second.tenantId(), second.producerId());
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(forTenant(101), BusFixtures.T0));
  }

  @Test
  @DisplayName("publish side: a new tenant beyond the bound fails with the capacity code and uses up no sequence")
  void publishBeyondTheBoundFails() {
    InMemorySequenceStore publishSequence = new InMemorySequenceStore(2);
    PublishPipeline publish = new PublishPipeline(fx.keyManagement,
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, BusFixtures.PRODUCER, publishSequence,
        new InMemoryReplayStore(), fx.allowAll, Duration.ofMinutes(5), () -> BusFixtures.T0);
    for (String tenant : new String[]{"a", "b"}) {
      publish.toEnvelope(new LoginSucceededEvent(EventMetadata.create(TenantId.of(tenant),
          SubjectId.of("alice"), BusFixtures.T0, JCustosEventSeverity.INFO), "password"));
    }

    IllegalStateException full = assertThrows(IllegalStateException.class,
        () -> publish.toEnvelope(new LoginSucceededEvent(EventMetadata.create(TenantId.of("c"),
            SubjectId.of("alice"), BusFixtures.T0, JCustosEventSeverity.INFO), "password")));
    assertTrue(full.getMessage().startsWith(InMemorySequenceStore.CAPACITY_EXCEEDED_CODE),
        full.getMessage());
    assertTrue(publishSequence.lastSequence(TenantId.of("c"), BusFixtures.PRODUCER).isEmpty());
    assertEquals(EventSequence.of(2), publish.toEnvelope(new LoginSucceededEvent(
        EventMetadata.create(TenantId.of("a"), SubjectId.of("alice"), BusFixtures.T0,
            JCustosEventSeverity.INFO), "password")).sequence(),
        "a known tenant publishes on without a gap");
  }
}
