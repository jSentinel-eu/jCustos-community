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
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.keys.JCustosEventVerificationKeyResolver;
import eu.jsentinel.jcustos.events.keys.KeyStatus;
import eu.jsentinel.jcustos.events.producer.AllowListProducerPolicy;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.api.KeyId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("EventBus publish -> consume verification")
class EventBusVerificationTest {

  @Test
  @DisplayName("a freshly published envelope verifies Valid end-to-end")
  void validRoundTrip() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    JCustosEventVerificationResult result = fx.consumePipeline().verify(env, BusFixtures.T0);
    assertTrue(result.isValid());
    assertInstanceOf(JCustosEventVerificationResult.Valid.class, result);
  }

  @Test
  @DisplayName("a tampered payload is PayloadHashMismatch")
  void tamperedPayload() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    SignedJCustosEventEnvelope tampered = BusFixtures.rebuild(env)
        .canonicalPayload("{\"x\":\"y\"}".getBytes(StandardCharsets.UTF_8)).build();
    assertInstanceOf(JCustosEventVerificationResult.PayloadHashMismatch.class,
        fx.consumePipeline().verify(tampered, BusFixtures.T0));
  }

  @Test
  @DisplayName("a tampered tenantId / eventType / expiresAt all fail the signature")
  void tamperedMetadataFailsSignature() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());

    SignedJCustosEventEnvelope tenant = BusFixtures.rebuild(env)
        .tenantId(TenantId.of("evil")).build();
    assertInstanceOf(JCustosEventVerificationResult.InvalidSignature.class,
        fx.consumePipeline().verify(tenant, BusFixtures.T0));

    SignedJCustosEventEnvelope type = BusFixtures.rebuild(env)
        .eventType(eu.jsentinel.jcustos.events.api.EventType.of("RoleAssigned")).build();
    assertInstanceOf(JCustosEventVerificationResult.InvalidSignature.class,
        new BusFixtures().consumePipeline().verify(type, BusFixtures.T0));

    SignedJCustosEventEnvelope expiry = BusFixtures.rebuild(env)
        .expiresAt(BusFixtures.T0.plusSeconds(99999)).build();
    assertInstanceOf(JCustosEventVerificationResult.InvalidSignature.class,
        new BusFixtures().consumePipeline().verify(expiry, BusFixtures.T0));
  }

  @Test
  @DisplayName("an unknown key is UnknownKey")
  void unknownKey() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    // consumer that knows a different key only
    InMemoryKeyManagement otherKeys =
        new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of("other"));
    ConsumePipeline consumer = new ConsumePipeline(otherKeys, SignatureAlgorithms.defaults(),
        fx.consumeReplay, fx.consumeSequence,
        new eu.jsentinel.jcustos.events.sequence.SequenceValidator(),
        SequenceViolationStrategy.REJECT, fx.allowAll);
    assertInstanceOf(JCustosEventVerificationResult.UnknownKey.class,
        consumer.verify(env, BusFixtures.T0));
  }

  @Test
  @DisplayName("a revoked key is KeyRevoked")
  void revokedKey() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    fx.keyManagement.revoke(BusFixtures.KEY);
    assertInstanceOf(JCustosEventVerificationResult.KeyRevoked.class,
        fx.consumePipeline().verify(env, BusFixtures.T0));
  }

  @Test
  @DisplayName("an envelope past its window is Expired")
  void expiredEnvelope() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    Instant afterExpiry = BusFixtures.T0.plusSeconds(6 * 60);
    assertInstanceOf(JCustosEventVerificationResult.Expired.class,
        fx.consumePipeline().verify(env, afterExpiry));
  }

  @Test
  @DisplayName("re-consuming the same envelope is ReplayDetected")
  void replayDetected() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    ConsumePipeline consumer = fx.consumePipeline();
    assertTrue(consumer.verify(env, BusFixtures.T0).isValid());
    assertInstanceOf(JCustosEventVerificationResult.ReplayDetected.class,
        consumer.verify(env, BusFixtures.T0));
  }

  @Test
  @DisplayName("a sequence gap is a SequenceViolation under REJECT")
  void sequenceViolation() {
    BusFixtures fx = new BusFixtures();
    PublishPipeline publisher = fx.publishPipeline();
    SignedJCustosEventEnvelope seq1 = publisher.toEnvelope(BusFixtures.event());
    publisher.toEnvelope(BusFixtures.event()); // seq2, not delivered
    SignedJCustosEventEnvelope seq3 = publisher.toEnvelope(BusFixtures.event());

    ConsumePipeline consumer = fx.consumePipeline();
    assertTrue(consumer.verify(seq1, BusFixtures.T0).isValid());
    JCustosEventVerificationResult result = consumer.verify(seq3, BusFixtures.T0);
    JCustosEventVerificationResult.SequenceViolation violation =
        assertInstanceOf(JCustosEventVerificationResult.SequenceViolation.class, result);
    assertEquals(2, violation.expected().value());
    assertEquals(3, violation.actual().value());
  }

  @Test
  @DisplayName("a producer that may not publish the type is ProducerNotAllowed")
  void producerNotAllowed() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    ConsumePipeline strictConsumer = fx.consumePipeline(
        AllowListProducerPolicy.builder().build(), SequenceViolationStrategy.REJECT);
    assertInstanceOf(JCustosEventVerificationResult.ProducerNotAllowed.class,
        strictConsumer.verify(env, BusFixtures.T0));
  }

  @Test
  @DisplayName("an expired signing key is KeyExpired (R004)")
  void expiredKey() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    // Real resolver that knows the bus key but reports it past its window.
    ConsumePipeline consumer = new ConsumePipeline(
        new ExpiredKeyResolver(fx.keyManagement), SignatureAlgorithms.defaults(),
        fx.consumeReplay, fx.consumeSequence, new SequenceValidator(),
        SequenceViolationStrategy.REJECT, fx.allowAll);
    assertInstanceOf(JCustosEventVerificationResult.KeyExpired.class,
        consumer.verify(env, BusFixtures.T0));
  }

  @Test
  @DisplayName("a sequence-violating envelope leaves no replay/sequence side effect (R003)")
  void rejectedSequenceLeavesNoSideEffect() {
    BusFixtures fx = new BusFixtures();
    PublishPipeline publisher = fx.publishPipeline();
    SignedJCustosEventEnvelope seq1 = publisher.toEnvelope(BusFixtures.event());
    publisher.toEnvelope(BusFixtures.event()); // seq2, not delivered
    SignedJCustosEventEnvelope seq3 = publisher.toEnvelope(BusFixtures.event());

    ConsumePipeline consumer = fx.consumePipeline();
    assertTrue(consumer.verify(seq1, BusFixtures.T0).isValid());
    assertInstanceOf(JCustosEventVerificationResult.SequenceViolation.class,
        consumer.verify(seq3, BusFixtures.T0));

    assertFalse(BusFixtures.seen(fx.consumeReplay, seq3),
        "a rejected envelope must not be recorded in the replay store");
    assertEquals(1,
        fx.consumeSequence.lastSequence(TenantId.DEFAULT, BusFixtures.PRODUCER)
            .orElseThrow().value(),
        "the sequence must not advance past the last accepted envelope");
  }

  @Test
  @DisplayName("a producer-denied envelope leaves no replay/sequence side effect (R003)")
  void rejectedProducerLeavesNoSideEffect() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope env = fx.publishPipeline().toEnvelope(BusFixtures.event());
    ConsumePipeline strictConsumer = fx.consumePipeline(
        AllowListProducerPolicy.builder().build(), SequenceViolationStrategy.REJECT);

    assertInstanceOf(JCustosEventVerificationResult.ProducerNotAllowed.class,
        strictConsumer.verify(env, BusFixtures.T0));

    assertFalse(BusFixtures.seen(fx.consumeReplay, env),
        "a producer-denied envelope must not be recorded in the replay store");
    assertTrue(fx.consumeSequence.lastSequence(TenantId.DEFAULT, BusFixtures.PRODUCER).isEmpty(),
        "a producer-denied envelope must not advance the sequence");
  }

  /** Real resolver that knows the bus key but reports it EXPIRED — no mock. */
  private record ExpiredKeyResolver(InMemoryKeyManagement delegate)
      implements JCustosEventVerificationKeyResolver {
    @Override
    public Optional<PublicKey> resolveVerificationKey(KeyId keyId) {
      return delegate.resolveVerificationKey(keyId);
    }

    @Override
    public KeyStatus keyStatus(KeyId keyId) {
      return KeyStatus.EXPIRED;
    }
  }
}
