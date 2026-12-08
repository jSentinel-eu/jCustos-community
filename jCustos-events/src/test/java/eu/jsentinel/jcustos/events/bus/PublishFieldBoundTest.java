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
import eu.jsentinel.jcustos.events.api.EnvelopeFieldLimits;
import eu.jsentinel.jcustos.events.api.EventId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventCategory;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadContentType;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignatureAlgorithmId;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJCustosEventPayload;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.PayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.producer.JCustosEventProducerPolicy;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.types.EnvelopeRejectedEvent;
import eu.jsentinel.jcustos.events.wire.EnvelopeWireCodec;
import eu.jsentinel.jcustos.events.wire.EventWireException;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.util.SubjectKeyCanonicalizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.text.Normalizer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB54 (CWE-754, CWE-1284): what the publish side numbers and signs must be
 * decodable by every consumer with the same field bound. An over-long field
 * is rejected before the sequence is reserved, so it leaves no hole that a
 * strict consumer never gets past. Real pipeline, bus, stores, freshly
 * generated Ed25519 key, real wire codec and strict consume pipeline — no
 * mocks.
 */
public class PublishFieldBoundTest {

  private static final int LIMIT = EnvelopeFieldLimits.DEFAULT_MAX_FIELD_LENGTH;
  private static final String SHORT_TYPE = "FieldBoundTest";
  private static final JCustosEventProducerPolicy ALLOW_ALL = (producer, type, tenant) -> true;

  /** An event whose four signed text fields are all chosen by the test. */
  public record BoundEvent(EventMetadata metadata, String type) implements JCustosEvent {
    @Override
    public EventType eventType() {
      return EventType.of(type);
    }

    @Override
    public JCustosEventCategory category() {
      return JCustosEventCategory.AUTHENTICATION;
    }
  }

  /** The real wiring of one producer and one strict consumer. */
  private static final class Wiring {
    final BusFixtures fx = new BusFixtures();
    final int maxFieldLength;
    final PublishPipeline pipeline;
    final DefaultJCustosEventBus bus;
    final List<SignedJCustosEventEnvelope> tapped = new CopyOnWriteArrayList<>();
    final List<EnvelopeRejectedEvent> rejections = new CopyOnWriteArrayList<>();
    final EnvelopeWireCodec codec;
    final ConsumePipeline consumer;

    Wiring(int maxFieldLength) {
      this.maxFieldLength = maxFieldLength;
      this.pipeline = new PublishPipeline(fx.keyManagement, new RecordReflectionCanonicalizer(),
          new CanonicalJsonPayloadCodec(), PayloadHashAlgorithm.SHA_256, BusFixtures.PRODUCER,
          fx.publishSequence, fx.publishReplay, ALLOW_ALL, Duration.ofMinutes(5),
          () -> BusFixtures.T0, maxFieldLength);
      this.bus = new DefaultJCustosEventBus(pipeline, null,
          ListenerErrorStrategy.ISOLATE_AND_CONTINUE, Runnable::run, () -> BusFixtures.T0);
      bus.subscribe(EnvelopeRejectedEvent.class, rejections::add);
      bus.subscribeEnvelope(tapped::add);
      this.codec = new EnvelopeWireCodec(maxFieldLength);
      // The documented strict defaults: no tolerated gap, REJECT.
      this.consumer = new ConsumePipeline(fx.keyManagement, SignatureAlgorithms.defaults(),
          fx.consumeReplay, fx.consumeSequence, new SequenceValidator(),
          SequenceViolationStrategy.REJECT, ALLOW_ALL);
    }

    Wiring() {
      this(LIMIT);
    }

    Optional<EventSequence> lastSequence(TenantId tenant) {
      return fx.publishSequence.lastSequence(tenant, BusFixtures.PRODUCER);
    }

    /** Sends an envelope over the wire and verifies it the way a remote consumer does. */
    JCustosEventVerificationResult receive(SignedJCustosEventEnvelope envelope) {
      SignedJCustosEventEnvelope decoded = codec.decode(codec.encode(envelope))
          .fold(ok -> ok, error -> {
            throw new AssertionError("the wire form of a published envelope must decode: "
                + error);
          });
      assertEquals(envelope, decoded);
      return consumer.verify(decoded, BusFixtures.T0);
    }
  }

  private static BoundEvent event(String eventId, String type, String tenant, String subject) {
    return new BoundEvent(new EventMetadata(EventId.of(eventId), TenantId.of(tenant),
        SubjectId.of(subject), BusFixtures.T0, JCustosEventSeverity.INFO), type);
  }

  private static BoundEvent withSubject(String subject) {
    return event(EventId.random().value(), SHORT_TYPE, TenantId.DEFAULT.value(), subject);
  }

  private static BoundEvent withOverlong(String field, String value) {
    String id = EventId.random().value();
    String tenant = TenantId.DEFAULT.value();
    return switch (field) {
      case "eventId" -> event(value, SHORT_TYPE, tenant, "alice");
      case "eventType" -> event(id, value, tenant, "alice");
      case "tenantId" -> event(id, SHORT_TYPE, value, "alice");
      case "subjectId" -> event(id, SHORT_TYPE, tenant, value);
      default -> throw new IllegalArgumentException(field);
    };
  }

  @ParameterizedTest(name = "{0}")
  @ValueSource(strings = {"eventId", "eventType", "tenantId", "subjectId"})
  @DisplayName("SB54: an over-long field is rejected before the reservation, typed and reported once")
  void overlongFieldIsRejectedBeforeReservation(String field) {
    Wiring w = new Wiring();
    w.bus.publish(withSubject("alice"));
    assertEquals(Optional.of(EventSequence.of(1)), w.lastSequence(TenantId.DEFAULT));
    String secret = "Q".repeat(LIMIT + 1);
    BoundEvent overlong = withOverlong(field, secret);

    EventPublishException rejected =
        assertThrows(EventPublishException.class, () -> w.bus.publish(overlong));

    assertEquals(SelfObservabilityEvents.REASON_FIELD_TOO_LONG, rejected.reason());
    assertTrue(rejected.getMessage().contains(field), rejected.getMessage());
    assertTrue(rejected.getMessage().contains(String.valueOf(LIMIT + 1)), rejected.getMessage());
    assertTrue(rejected.getMessage().contains(String.valueOf(LIMIT)), rejected.getMessage());
    assertFalse(rejected.getMessage().contains(secret), "the message never carries the value");
    assertEquals(1, w.rejections.size(), "exactly one EnvelopeRejectedEvent");
    EnvelopeRejectedEvent report = w.rejections.getFirst();
    assertEquals(SelfObservabilityEvents.REASON_FIELD_TOO_LONG, report.reason());
    assertFalse(report.rejectedEnvelopeId().contains(secret));
    assertFalse(report.tenantId().value().contains(secret));
    assertEquals(Optional.of(EventSequence.of(1)), w.lastSequence(TenantId.DEFAULT),
        "no sequence was reserved");
    if ("tenantId".equals(field)) {
      assertEquals(Optional.empty(), w.lastSequence(TenantId.of(secret)));
    }
    assertEquals(1, w.tapped.size(), "nothing reached the envelope taps");
  }

  @Test
  @DisplayName("SB54: the stream stays gap-free for a strict consumer across an over-long publish")
  void noHoleForStrictConsumer() {
    Wiring w = new Wiring();
    w.bus.publish(withSubject("alice"));
    assertThrows(EventPublishException.class,
        () -> w.bus.publish(withSubject("x".repeat(LIMIT + 1))));
    w.bus.publish(withSubject("bob"));
    w.bus.publish(withSubject("carol"));
    w.bus.publish(withSubject("dave"));

    assertEquals(4, w.tapped.size());
    for (int i = 0; i < w.tapped.size(); i++) {
      SignedJCustosEventEnvelope envelope = w.tapped.get(i);
      assertEquals(EventSequence.of(i + 1L), envelope.sequence(), "sequences without a gap");
      assertInstanceOf(JCustosEventVerificationResult.Valid.class, w.receive(envelope),
          "envelope " + (i + 1) + " is valid for the strict consumer");
    }
  }

  @ParameterizedTest(name = "length {0}")
  @ValueSource(ints = {1, 255, 256})
  @DisplayName("SB54: lengths up to the bound are published and pass encode, decode and the strict check")
  void lengthsUpToTheBoundGoThrough(int length) {
    Wiring w = new Wiring();
    String value = "s".repeat(length);
    w.bus.publish(event("e".repeat(length), "T".repeat(length), "t".repeat(length), value));
    w.bus.publish(withSubject(value));

    assertEquals(2, w.tapped.size());
    for (SignedJCustosEventEnvelope envelope : w.tapped) {
      assertInstanceOf(JCustosEventVerificationResult.Valid.class, w.receive(envelope));
    }
  }

  @Test
  @DisplayName("SB54: decode(encode(e)) equals e for every envelope the pipeline produces")
  void roundTripForEveryPublishedEnvelope() {
    Wiring w = new Wiring();
    String emoji = new String(Character.toChars(0x1F600));
    List<String> subjects = new ArrayList<>(List.of(
        "a".repeat(LIMIT),
        emoji.repeat(LIMIT / 2),
        "tab\tnew\nline\u0000nul\u001fus\u007fdel",
        "  ‎﻿" + "z".repeat(LIMIT - 4),
        "\"quoted\\backslash/" + emoji,
        "Zoë-Müller 日本語"));
    for (String subject : subjects) {
      SignedJCustosEventEnvelope envelope = w.pipeline.toEnvelope(
          event("e".repeat(LIMIT), "T".repeat(LIMIT), "t".repeat(LIMIT), subject));
      SignedJCustosEventEnvelope decoded =
          w.codec.decode(w.codec.encode(envelope)).getOrThrow();
      assertEquals(envelope, decoded, () -> "round trip of subject length " + subject.length());
    }
  }

  @Test
  @DisplayName("SB54: encode and encodeMetadata refuse a field over the bound a larger codec accepts")
  void encodeAppliesTheBound() {
    Wiring w = new Wiring();
    SignedJCustosEventEnvelope published = w.pipeline.toEnvelope(withSubject("alice"));
    String secret = "k".repeat(LIMIT + 1);
    SignedJCustosEventEnvelope handBuilt = BusFixtures.rebuild(published)
        .keyId(KeyId.of(secret)).build();

    EventWireException full = assertThrows(EventWireException.class,
        () -> w.codec.encode(handBuilt));
    EventWireException metadata = assertThrows(EventWireException.class,
        () -> w.codec.encodeMetadata(handBuilt));
    for (EventWireException failure : List.of(full, metadata)) {
      assertTrue(failure.getMessage().contains("keyId"), failure.getMessage());
      assertTrue(failure.getMessage().contains(String.valueOf(LIMIT + 1)), failure.getMessage());
      assertFalse(failure.getMessage().contains(secret));
    }

    EnvelopeWireCodec wide = new EnvelopeWireCodec(512);
    assertEquals(512, wide.maxFieldLength());
    assertEquals(handBuilt, wide.decode(wide.encode(handBuilt)).getOrThrow());
    assertTrue(wide.encodeMetadata(handBuilt).contains(secret));
  }

  @Test
  @DisplayName("SB54: a raised bound on producer and consumer carries a 300-character subject")
  void raisedBoundIsConfigurable() {
    Wiring w = new Wiring(512);
    String subject = "f".repeat(300);
    w.bus.publish(withSubject(subject));

    SignedJCustosEventEnvelope envelope = w.tapped.getFirst();
    assertEquals(subject, envelope.subjectId().value());
    assertInstanceOf(JCustosEventVerificationResult.Valid.class, w.receive(envelope));
    assertTrue(new EnvelopeWireCodec().decode(w.codec.encode(envelope)).isFailure(),
        "a consumer on the default bound still refuses it - both sides must agree");
  }

  @Test
  @DisplayName("SB54: a signing key id over the bound is rejected before the reservation")
  void overlongKeyIdIsRejectedBeforeReservation() {
    BusFixtures fx = new BusFixtures();
    InMemorySequenceStore sequences = new InMemorySequenceStore();
    PublishPipeline pipeline = new PublishPipeline(
        new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(),
            KeyId.of("k".repeat(LIMIT + 1))),
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, BusFixtures.PRODUCER, sequences,
        new InMemoryReplayStore(), ALLOW_ALL, Duration.ofMinutes(5), () -> BusFixtures.T0);

    EventPublishException rejected = assertThrows(EventPublishException.class,
        () -> pipeline.toEnvelope(withSubject("alice")));

    assertEquals(SelfObservabilityEvents.REASON_FIELD_TOO_LONG, rejected.reason());
    assertTrue(rejected.getMessage().contains("keyId"), rejected.getMessage());
    assertEquals(Optional.empty(),
        sequences.lastSequence(TenantId.DEFAULT, BusFixtures.PRODUCER));
    assertEquals(LIMIT, fx.publishPipeline().maxFieldLength());
  }

  @Test
  @DisplayName("SB54: the pipeline refuses a bound below 1 and a producer id over the bound")
  void constructorChecksTheBound() {
    BusFixtures fx = new BusFixtures();
    assertThrows(IllegalArgumentException.class, () -> pipeline(fx, BusFixtures.PRODUCER, 0));
    assertThrows(IllegalArgumentException.class, () -> pipeline(fx, BusFixtures.PRODUCER, -5));
    EventProducerId longProducer = EventProducerId.of("p".repeat(LIMIT + 1));
    IllegalArgumentException tooLong = assertThrows(IllegalArgumentException.class,
        () -> new PublishPipeline(fx.keyManagement, new RecordReflectionCanonicalizer(),
            new CanonicalJsonPayloadCodec(), PayloadHashAlgorithm.SHA_256, longProducer,
            new InMemorySequenceStore(), new InMemoryReplayStore(), ALLOW_ALL,
            Duration.ofMinutes(5), () -> BusFixtures.T0));
    assertTrue(tooLong.getMessage().contains("producerId"), tooLong.getMessage());
    assertEquals(LIMIT + 1, pipeline(fx, longProducer, LIMIT + 1).maxFieldLength());
    assertEquals(LIMIT, fx.publishPipeline().maxFieldLength(), "the old constructor keeps 256");
  }

  @Test
  @DisplayName("SB54: a name NFKC expands past the bound is rejected raw and published once bounded")
  void canonicalisedNameIsBoundedBeforePublish() {
    Wiring w = new Wiring();
    // 256 x U+FDFA through a canonicaliser of the application's own that
    // normalises without a bound: 4 608 code units. (defaults() bounds its
    // result since 00.84.30, SB06.)
    SubjectKeyCanonicalizer nfkcOnly = raw -> Normalizer.normalize(raw, Normalizer.Form.NFKC);
    String canonical = nfkcOnly.canonicalize("\uFDFA".repeat(LIMIT));
    assertEquals(LIMIT * 18, canonical.length());

    EventPublishException rejected = assertThrows(EventPublishException.class,
        () -> w.bus.publish(withSubject(canonical)));
    assertEquals(SelfObservabilityEvents.REASON_FIELD_TOO_LONG, rejected.reason());

    String bounded = EnvelopeFieldLimits.boundOrHash(canonical, w.maxFieldLength);
    w.bus.publish(withSubject(bounded));
    w.bus.publish(withSubject(bounded));

    assertEquals(2, w.tapped.size(), "the bounded name is published, the raw one was not");
    for (int i = 0; i < w.tapped.size(); i++) {
      SignedJCustosEventEnvelope envelope = w.tapped.get(i);
      assertEquals(EventSequence.of(i + 1L), envelope.sequence());
      assertEquals(bounded, envelope.subjectId().value(), "one key for one name - correlatable");
      assertInstanceOf(JCustosEventVerificationResult.Valid.class, w.receive(envelope));
    }
  }

  @Test
  @DisplayName("SB54: a payload codec or signature algorithm with an over-long id is rejected before the reservation")
  void overlongWiringIdsAreRejectedBeforeReservation() {
    String overlong = "w".repeat(LIMIT + 1);
    CanonicalJsonPayloadCodec json = new CanonicalJsonPayloadCodec();
    PayloadCodec longContentType = new PayloadCodec() {
      @Override
      public PayloadContentType contentType() {
        return PayloadContentType.of(overlong);
      }

      @Override
      public byte[] encode(CanonicalJCustosEventPayload payload) {
        return json.encode(payload);
      }

      @Override
      public CanonicalJCustosEventPayload decode(byte[] bytes) {
        return json.decode(bytes);
      }
    };
    Ed25519SignatureAlgorithm ed25519 = new Ed25519SignatureAlgorithm();
    SignatureAlgorithm longAlgorithmId = new SignatureAlgorithm() {
      @Override
      public SignatureAlgorithmId id() {
        return SignatureAlgorithmId.of(overlong);
      }

      @Override
      public KeyPair generateKeyPair() {
        return ed25519.generateKeyPair();
      }

      @Override
      public byte[] sign(byte[] data, PrivateKey privateKey) {
        return ed25519.sign(data, privateKey);
      }

      @Override
      public boolean verify(byte[] data, byte[] signature, PublicKey publicKey) {
        return ed25519.verify(data, signature, publicKey);
      }
    };

    BusFixtures fx = new BusFixtures();
    InMemorySequenceStore codecSequences = new InMemorySequenceStore();
    PublishPipeline withLongContentType = new PublishPipeline(fx.keyManagement,
        new RecordReflectionCanonicalizer(), longContentType, PayloadHashAlgorithm.SHA_256,
        BusFixtures.PRODUCER, codecSequences, new InMemoryReplayStore(), ALLOW_ALL,
        Duration.ofMinutes(5), () -> BusFixtures.T0);
    InMemorySequenceStore algorithmSequences = new InMemorySequenceStore();
    PublishPipeline withLongAlgorithm = new PublishPipeline(
        new InMemoryKeyManagement(longAlgorithmId, KeyId.of("k1")),
        new RecordReflectionCanonicalizer(), json, PayloadHashAlgorithm.SHA_256,
        BusFixtures.PRODUCER, algorithmSequences, new InMemoryReplayStore(), ALLOW_ALL,
        Duration.ofMinutes(5), () -> BusFixtures.T0);

    EventPublishException contentType = assertThrows(EventPublishException.class,
        () -> withLongContentType.toEnvelope(withSubject("alice")));
    EventPublishException algorithm = assertThrows(EventPublishException.class,
        () -> withLongAlgorithm.toEnvelope(withSubject("alice")));

    assertEquals(SelfObservabilityEvents.REASON_FIELD_TOO_LONG, contentType.reason());
    assertTrue(contentType.getMessage().contains("payloadContentType"), contentType.getMessage());
    assertEquals(SelfObservabilityEvents.REASON_FIELD_TOO_LONG, algorithm.reason());
    assertTrue(algorithm.getMessage().contains("signatureAlgorithm"), algorithm.getMessage());
    for (EventPublishException failure : List.of(contentType, algorithm)) {
      assertFalse(failure.getMessage().contains(overlong), "the message never carries the value");
    }
    assertEquals(Optional.empty(),
        codecSequences.lastSequence(TenantId.DEFAULT, BusFixtures.PRODUCER), "no hole");
    assertEquals(Optional.empty(),
        algorithmSequences.lastSequence(TenantId.DEFAULT, BusFixtures.PRODUCER), "no hole");
  }

  @Test
  @DisplayName("SB54: the bound must hold the ids and timestamps the pipeline generates itself")
  void boundHoldsGeneratedFields() {
    assertEquals(Instant.MAX.toString().length(), PublishPipeline.GENERATED_FIELD_MAX_LENGTH);
    assertTrue(UUID.randomUUID().toString().length() <= PublishPipeline.GENERATED_FIELD_MAX_LENGTH);
    BusFixtures fx = new BusFixtures();
    int floor = PublishPipeline.GENERATED_FIELD_MAX_LENGTH;
    IllegalArgumentException tooSmall = assertThrows(IllegalArgumentException.class,
        () -> pipeline(fx, EventProducerId.of("p"), floor - 1));
    assertTrue(tooSmall.getMessage().contains(String.valueOf(floor)), tooSmall.getMessage());

    PublishPipeline tight = new PublishPipeline(fx.keyManagement,
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, EventProducerId.of("p"), new InMemorySequenceStore(),
        new InMemoryReplayStore(), ALLOW_ALL, Duration.ofMinutes(5),
        () -> Instant.parse("2026-12-08T10:15:30.123456789Z"), 64);
    SignedJCustosEventEnvelope envelope = tight.toEnvelope(
        event("e", "T", "t", "s"));
    EnvelopeWireCodec tightCodec = new EnvelopeWireCodec(64);
    assertEquals(envelope, tightCodec.decode(tightCodec.encode(envelope)).getOrThrow(),
        "with the smallest practical bound every generated field still decodes");
  }

  private static PublishPipeline pipeline(BusFixtures fx, EventProducerId producer, int bound) {
    return new PublishPipeline(fx.keyManagement, new RecordReflectionCanonicalizer(),
        new CanonicalJsonPayloadCodec(), PayloadHashAlgorithm.SHA_256, producer,
        new InMemorySequenceStore(), new InMemoryReplayStore(), ALLOW_ALL,
        Duration.ofMinutes(5), () -> BusFixtures.T0, bound);
  }
}
