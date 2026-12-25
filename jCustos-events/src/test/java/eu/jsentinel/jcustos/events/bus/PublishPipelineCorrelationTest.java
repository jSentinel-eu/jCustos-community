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

import eu.jsentinel.jcustos.audit.AuditCorrelation;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.CorrelationId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.events.wire.EnvelopeWireCodec;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F24 (follow-up of R5, JS-SEC-066): an event published while the thread works
 * for a request is signed with that request's correlation id, the id its audit
 * records carry; outside a request the envelope gets a random id as before.
 * Real pipeline, bus, stores, Ed25519 key, wire codec and strict consume
 * pipeline — no mocks.
 */
@DisplayName("F24: the publish pipeline takes the request's correlation id")
class PublishPipelineCorrelationTest {

  private static final String REQUEST_ID = "req-7f3a.proxy:42";

  @AfterEach
  void endScopes() {
    AuditCorrelation.resetCurrentThread();
  }

  @Test
  @DisplayName("inside a correlation scope the envelope carries the request's id and still verifies")
  void takesTheRequestId() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope envelope;
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(REQUEST_ID)) {
      envelope = fx.publishPipeline().toEnvelope(BusFixtures.event());
    }

    assertEquals(REQUEST_ID, envelope.correlationId().value());
    JCustosEventVerificationResult verified =
        fx.consumePipeline().verify(envelope, BusFixtures.T0);
    assertInstanceOf(JCustosEventVerificationResult.Valid.class, verified);
  }

  @Test
  @DisplayName("the id is covered by the signature: a changed id no longer verifies")
  void theIdIsSigned() {
    BusFixtures fx = new BusFixtures();
    SignedJCustosEventEnvelope envelope;
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(REQUEST_ID)) {
      envelope = fx.publishPipeline().toEnvelope(BusFixtures.event());
    }
    SignedJCustosEventEnvelope relabelled = BusFixtures.rebuild(envelope)
        .correlationId(CorrelationId.of("req-other"))
        .build();

    assertTrue(fx.consumePipeline().verify(envelope, BusFixtures.T0).isValid());
    assertInstanceOf(JCustosEventVerificationResult.InvalidSignature.class,
        new BusFixtures().consumePipeline().verify(relabelled, BusFixtures.T0));
  }

  @Test
  @DisplayName("through the bus: the envelope handed to the taps carries the request's id")
  void throughTheBus() {
    BusFixtures fx = new BusFixtures();
    DefaultJCustosEventBus bus = new DefaultJCustosEventBus(fx.publishPipeline(), null,
        ListenerErrorStrategy.ISOLATE_AND_CONTINUE, Runnable::run, () -> BusFixtures.T0);
    List<SignedJCustosEventEnvelope> tapped = new ArrayList<>();
    bus.subscribeEnvelope(tapped::add);

    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(REQUEST_ID)) {
      bus.publish(BusFixtures.event());
    }

    assertEquals(1, tapped.size());
    assertEquals(REQUEST_ID, tapped.getFirst().correlationId().value());
    // the wire form round-trips the id unchanged
    EnvelopeWireCodec wire = new EnvelopeWireCodec();
    SignedJCustosEventEnvelope decoded =
        wire.decode(wire.encode(tapped.getFirst())).getOrThrow();
    assertEquals(REQUEST_ID, decoded.correlationId().value());
  }

  @Test
  @DisplayName("outside a scope every envelope gets a fresh random id")
  void outsideAScopeTheIdIsRandom() {
    BusFixtures fx = new BusFixtures();
    PublishPipeline pipeline = fx.publishPipeline();

    SignedJCustosEventEnvelope first = pipeline.toEnvelope(BusFixtures.event());
    SignedJCustosEventEnvelope second = pipeline.toEnvelope(BusFixtures.event());

    assertRandom(first);
    assertRandom(second);
    assertNotEquals(first.correlationId(), second.correlationId());
  }

  @Test
  @DisplayName("withoutCorrelation: work on behalf of no request gets a random id")
  void withoutCorrelationTheIdIsRandom() {
    BusFixtures fx = new BusFixtures();
    PublishPipeline pipeline = fx.publishPipeline();
    SignedJCustosEventEnvelope envelope;
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(REQUEST_ID)) {
      envelope = AuditCorrelation.withoutCorrelation(
          () -> pipeline.toEnvelope(BusFixtures.event()));
    }

    assertRandom(envelope);
  }

  @Test
  @DisplayName("after the scope is closed the next envelope no longer carries the request's id")
  void closedScopeIsNotInherited() {
    BusFixtures fx = new BusFixtures();
    PublishPipeline pipeline = fx.publishPipeline();
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(REQUEST_ID)) {
      assertEquals(REQUEST_ID, pipeline.toEnvelope(BusFixtures.event()).correlationId().value());
    }

    assertRandom(pipeline.toEnvelope(BusFixtures.event()));
  }

  @Test
  @DisplayName("a request id longer than the field bound is not taken: random id, decodable envelope")
  void overlongRequestIdFallsBackToRandom() {
    BusFixtures fx = new BusFixtures();
    // a bound below the longest request id (128) that still holds the payload hash
    int bound = 100;
    PublishPipeline pipeline = new PublishPipeline(fx.keyManagement,
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, BusFixtures.PRODUCER, fx.publishSequence,
        fx.publishReplay, fx.allowAll, Duration.ofMinutes(5), () -> BusFixtures.T0, bound);
    String longId = "r".repeat(bound + 1);
    LoginSucceededEvent event = new LoginSucceededEvent(EventMetadata.create(TenantId.DEFAULT,
        SubjectId.of("alice"), BusFixtures.T0, JCustosEventSeverity.INFO), "password");

    SignedJCustosEventEnvelope envelope;
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(longId)) {
      envelope = pipeline.toEnvelope(event);
    }

    assertRandom(envelope);
    EnvelopeWireCodec wire = new EnvelopeWireCodec(bound);
    assertTrue(wire.decode(wire.encode(envelope)).isSuccess(),
        "the envelope must stay decodable by a consumer with the same bound");
  }

  private static void assertRandom(SignedJCustosEventEnvelope envelope) {
    String id = envelope.correlationId().value();
    assertNotEquals(REQUEST_ID, id);
    assertEquals(id, UUID.fromString(id).toString(), "a random UUID is expected, was " + id);
  }
}
