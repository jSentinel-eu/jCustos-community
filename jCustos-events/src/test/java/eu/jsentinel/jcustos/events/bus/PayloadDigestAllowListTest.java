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

import eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.wire.EnvelopeWireCodec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL163 (CWE-327, CWE-328): the payload digest of a signed envelope is bound
 * to an allow-list on both sides. A producer that is deliberately wired with
 * an extended list signs with a collision-weak digest; a consumer with the
 * default list refuses its envelopes without touching sequence or replay
 * store. Real key management, pipelines, stores and wire codec; no mocks.
 */
@DisplayName("Payload digest allow-list (SL163)")
class PayloadDigestAllowListTest {

  private final BusFixtures fx = new BusFixtures();

  /** A producer wired with an allow-list extended by {@code digest}. */
  private PublishPipeline weakPublisher(PayloadHashAlgorithm digest) {
    Set<PayloadHashAlgorithm> extended = new java.util.HashSet<>(
        PayloadHashAlgorithm.DEFAULT_ALLOWED);
    extended.add(digest);
    return new PublishPipeline(fx.keyManagement, new RecordReflectionCanonicalizer(),
        new CanonicalJsonPayloadCodec(), digest, BusFixtures.PRODUCER,
        new InMemorySequenceStore(), new InMemoryReplayStore(), fx.allowAll,
        Duration.ofMinutes(5), () -> BusFixtures.T0,
        EnvelopeFieldLimits.DEFAULT_MAX_FIELD_LENGTH, extended);
  }

  private PublishPipeline publisher(PayloadHashAlgorithm digest) {
    return new PublishPipeline(fx.keyManagement, new RecordReflectionCanonicalizer(),
        new CanonicalJsonPayloadCodec(), digest, BusFixtures.PRODUCER,
        new InMemorySequenceStore(), new InMemoryReplayStore(), fx.allowAll,
        Duration.ofMinutes(5), () -> BusFixtures.T0);
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"MD5", "SHA-1", "MD2"})
  @DisplayName("an envelope bound with a weak digest is refused by a default consumer, which records nothing")
  void weakDigestIsRefused(String name) {
    SignedJCustosEventEnvelope weak = weakPublisher(PayloadHashAlgorithm.of(name))
        .toEnvelope(BusFixtures.event());
    assertEquals(name, weak.payloadHashAlgorithm().value());
    ConsumePipeline consumer = fx.consumePipeline();

    JCustosEventVerificationResult result = consumer.verify(weak, BusFixtures.T0);

    assertEquals(new JCustosEventVerificationResult.InvalidSignature(
        ConsumePipeline.REASON_UNSUPPORTED_PAYLOAD_HASH_ALGORITHM), result);
    assertFalse(result.envelopeAuthenticated());
    assertFalse(BusFixtures.seen(fx.consumeReplay, weak),
        "no replay mark for a refused envelope");
    assertEquals(Optional.empty(),
        fx.consumeSequence.lastSequence(weak.tenantId(), weak.producerId()),
        "no sequence advance for a refused envelope");
    // the producer's regular envelope with the expected sequence is accepted afterwards
    SignedJCustosEventEnvelope regular = publisher(PayloadHashAlgorithm.SHA_256)
        .toEnvelope(BusFixtures.event());
    assertEquals(EventSequence.FIRST, regular.sequence());
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(regular, BusFixtures.T0));
  }

  @Test
  @DisplayName("SHA-256 and SHA-512 bound envelopes are Valid")
  void strongDigestsAreValid() {
    for (PayloadHashAlgorithm digest : List.of(PayloadHashAlgorithm.SHA_256,
        PayloadHashAlgorithm.SHA_512)) {
      BusFixtures fresh = new BusFixtures();
      SignedJCustosEventEnvelope envelope = new PublishPipeline(fresh.keyManagement,
          new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(), digest,
          BusFixtures.PRODUCER, fresh.publishSequence, fresh.publishReplay, fresh.allowAll,
          Duration.ofMinutes(5), () -> BusFixtures.T0).toEnvelope(BusFixtures.event());
      assertInstanceOf(JCustosEventVerificationResult.Valid.class,
          fresh.consumePipeline().verify(envelope, BusFixtures.T0), digest.value());
    }
  }

  @Test
  @DisplayName("an MD5 envelope that went over the wire is refused as well")
  void weakDigestOverTheWireIsRefused() {
    SignedJCustosEventEnvelope weak = weakPublisher(PayloadHashAlgorithm.of("MD5"))
        .toEnvelope(BusFixtures.event());
    EnvelopeWireCodec wire = new EnvelopeWireCodec();
    SignedJCustosEventEnvelope decoded = wire.decode(wire.encode(weak))
        .fold(envelope -> envelope, error -> {
          throw new AssertionError(error);
        });

    assertEquals(new JCustosEventVerificationResult.InvalidSignature(
            ConsumePipeline.REASON_UNSUPPORTED_PAYLOAD_HASH_ALGORITHM),
        fx.consumePipeline().verify(decoded, BusFixtures.T0));
  }

  @Test
  @DisplayName("a publisher with the default list refuses MD5 and an alias at construction")
  void publisherRefusesDigestsOutsideTheList() {
    IllegalArgumentException md5 = assertThrows(IllegalArgumentException.class,
        () -> publisher(PayloadHashAlgorithm.of("MD5")));
    assertTrue(md5.getMessage().contains("MD5"), md5.getMessage());
    assertThrows(IllegalArgumentException.class,
        () -> publisher(PayloadHashAlgorithm.of("SHA256")),
        "names are compared exactly, an alias is not SHA-256");
    assertThrows(IllegalArgumentException.class,
        () -> publisher(PayloadHashAlgorithm.of("sha-256")));
  }

  @Test
  @DisplayName("a consumer whose list knowingly includes MD5 accepts the MD5 envelope")
  void extendedConsumerAcceptsMd5() {
    PayloadHashAlgorithm md5 = PayloadHashAlgorithm.of("MD5");
    SignedJCustosEventEnvelope weak = weakPublisher(md5).toEnvelope(BusFixtures.event());
    ConsumePipeline extended = new ConsumePipeline(fx.keyManagement,
        SignatureAlgorithms.defaults(), fx.consumeReplay, fx.consumeSequence,
        new SequenceValidator(), SequenceViolationStrategy.REJECT, fx.allowAll,
        List.of(new CanonicalJsonPayloadCodec()), ConsumePipeline.DEFAULT_MAX_ACCEPTANCE_WINDOW,
        Set.of(PayloadHashAlgorithm.SHA_256, md5));

    assertTrue(extended.allowedPayloadHashAlgorithms().contains(md5));
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        extended.verify(weak, BusFixtures.T0));
  }

  @Test
  @DisplayName("the default list holds the six SHA-2 and SHA-3 digests; an empty list is refused")
  void defaultAndEmptyLists() {
    assertEquals(Set.of("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512"),
        PayloadHashAlgorithm.DEFAULT_ALLOWED.stream().map(PayloadHashAlgorithm::value)
            .collect(java.util.stream.Collectors.toSet()));
    assertEquals(PayloadHashAlgorithm.DEFAULT_ALLOWED,
        fx.consumePipeline().allowedPayloadHashAlgorithms());
    assertThrows(IllegalArgumentException.class, () -> new ConsumePipeline(fx.keyManagement,
        SignatureAlgorithms.defaults(), fx.consumeReplay, fx.consumeSequence,
        new SequenceValidator(), SequenceViolationStrategy.REJECT, fx.allowAll,
        List.of(new CanonicalJsonPayloadCodec()), ConsumePipeline.DEFAULT_MAX_ACCEPTANCE_WINDOW,
        Set.of()));
  }
}
