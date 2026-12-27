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
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.JdkKeyStoreKeyManagement;
import eu.jsentinel.jcustos.events.producer.AllowListProducerPolicy;
import eu.jsentinel.jcustos.events.producer.JCustosEventProducerPolicy;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.replay.JCustosEventReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.types.PermissionDeniedEvent;
import eu.jsentinel.jcustos.events.types.SessionRevokedEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL164 (CWE-694, CWE-345): replay protection holds per tenant and producer.
 * A bound, policy-conforming producer signs its own envelope under the
 * envelope id of another producer's envelope and delivers it first; the
 * genuine envelope must still be accepted. Real PKCS12 key store with the
 * synthetic aliases {@code rest-primary} and {@code vaadin-client} and the
 * default key-to-producer binding, real pipelines and stores,
 * {@link SequenceViolationStrategy#REJECT}. No mocks.
 */
@DisplayName("ConsumePipeline — replay scope per tenant and producer (SL164)")
class ReplayScopeTest {

  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");
  private static final EventProducerId REST = EventProducerId.of("rest-primary");
  private static final EventProducerId UI = EventProducerId.of("vaadin-client");
  private static final KeyId REST_KEY = KeyId.of("rest-primary");
  private static final KeyId UI_KEY = KeyId.of("vaadin-client");
  private static final TenantId ACME = TenantId.of("acme");
  private static final TenantId GLOBEX = TenantId.of("globex");
  private static final JCustosEventProducerPolicy POLICY = AllowListProducerPolicy.builder()
      .allow(REST, SessionRevokedEvent.TYPE)
      .allow(UI, PermissionDeniedEvent.TYPE)
      .build();

  private final InMemoryReplayStore consumeReplay = new InMemoryReplayStore();
  private final InMemorySequenceStore consumeSequence = new InMemorySequenceStore();
  private final ConsumePipeline consumer = new ConsumePipeline(keys(REST_KEY),
      SignatureAlgorithms.defaults(), consumeReplay, consumeSequence, new SequenceValidator(),
      SequenceViolationStrategy.REJECT, POLICY);
  private final InMemorySequenceStore restSequence = new InMemorySequenceStore();

  private static JdkKeyStoreKeyManagement keys(KeyId currentAlias) {
    try {
      Path p12 = Path.of(ReplayScopeTest.class
          .getResource("/test-eventbus-two-producers.p12").toURI());
      return JdkKeyStoreKeyManagement.loadPkcs12(p12, "changeit".toCharArray(),
          "changeit".toCharArray(), currentAlias, new Ed25519SignatureAlgorithm());
    } catch (java.net.URISyntaxException e) {
      throw new IllegalStateException(e);
    }
  }

  private static PublishPipeline publisher(KeyId key, EventProducerId producer,
      InMemorySequenceStore sequence, JCustosEventReplayStore replay) {
    return new PublishPipeline(keys(key), new RecordReflectionCanonicalizer(),
        new CanonicalJsonPayloadCodec(), PayloadHashAlgorithm.SHA_256, producer, sequence,
        replay, POLICY, Duration.ofMinutes(5), () -> T0);
  }

  private static EventMetadata meta(TenantId tenant) {
    return EventMetadata.create(tenant, SubjectId.of("alice"), T0, JCustosEventSeverity.WARNING);
  }

  private SignedJCustosEventEnvelope revocation(TenantId tenant) {
    JCustosEvent event = new SessionRevokedEvent(meta(tenant), "sref-0123", "admin");
    return publisher(REST_KEY, REST, restSequence, new InMemoryReplayStore()).toEnvelope(event);
  }

  /** The UI producer's own, policy-conforming envelope, re-signed under {@code borrowed}. */
  private static SignedJCustosEventEnvelope uiEnvelopeWithId(EventEnvelopeId borrowed) {
    SignedJCustosEventEnvelope own = publisher(UI_KEY, UI, new InMemorySequenceStore(),
        new InMemoryReplayStore()).toEnvelope(new PermissionDeniedEvent(meta(ACME), "admin"));
    return SignedEnvelopes.sign(BusFixtures.rebuild(own).envelopeId(borrowed), keys(UI_KEY));
  }

  @Test
  @DisplayName("a producer that occupies another producer's envelope id cannot suppress its envelope")
  void borrowedEnvelopeIdDoesNotSuppressTheGenuineEnvelope() {
    SignedJCustosEventEnvelope first = revocation(ACME);
    SignedJCustosEventEnvelope second = revocation(ACME);
    SignedJCustosEventEnvelope preempting = uiEnvelopeWithId(first.envelopeId());
    assertEquals(first.envelopeId(), preempting.envelopeId());

    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(preempting, T0), "the UI producer's own envelope is valid");
    assertInstanceOf(JCustosEventVerificationResult.Valid.class, consumer.verify(first, T0),
        "the genuine revocation must not be rejected as a replay");
    assertInstanceOf(JCustosEventVerificationResult.Valid.class, consumer.verify(second, T0),
        "the revocation stream goes on under REJECT");
    assertEquals(new JCustosEventVerificationResult.ReplayDetected(first.envelopeId()),
        consumer.verify(first, T0), "a real second delivery is still a replay");
  }

  @Test
  @DisplayName("the same envelope id under two tenants does not interfere")
  void sameEnvelopeIdInTwoTenants() {
    SignedJCustosEventEnvelope acme = revocation(ACME);
    SignedJCustosEventEnvelope globexOwn = revocation(GLOBEX);
    SignedJCustosEventEnvelope globex = SignedEnvelopes.sign(
        BusFixtures.rebuild(globexOwn).envelopeId(acme.envelopeId()), keys(REST_KEY));

    assertInstanceOf(JCustosEventVerificationResult.Valid.class, consumer.verify(acme, T0));
    assertInstanceOf(JCustosEventVerificationResult.Valid.class, consumer.verify(globex, T0));
    assertTrue(BusFixtures.seen(consumeReplay, acme));
    assertTrue(BusFixtures.seen(consumeReplay, globex));
  }

  @Test
  @DisplayName("a pipeline pair on one store recognises its own envelope when it comes back")
  void ownEnvelopeIsAReplayOnASharedStore() {
    InMemoryReplayStore shared = new InMemoryReplayStore();
    SignedJCustosEventEnvelope own = publisher(REST_KEY, REST, new InMemorySequenceStore(),
        shared).toEnvelope(new SessionRevokedEvent(meta(ACME), "sref-0123", "admin"));
    ConsumePipeline sameNode = new ConsumePipeline(keys(REST_KEY),
        SignatureAlgorithms.defaults(), shared, new InMemorySequenceStore(),
        new SequenceValidator(), SequenceViolationStrategy.REJECT, POLICY);

    assertEquals(new JCustosEventVerificationResult.ReplayDetected(own.envelopeId()),
        sameNode.verify(own, T0));
  }

  @Test
  @DisplayName("upgrade: an envelope a consumer of 00.86.00 marked under its bare id stays a replay under ACCEPT_WITH_WARNING")
  void legacyBareMarkStaysAReplayAfterTheUpgrade() {
    SignedJCustosEventEnvelope consumedBefore = revocation(ACME);
    // the persistent replay store as 00.86.00 left it: the bare id, and the
    // sequence of the envelope consumed
    InMemoryReplayStore upgradedReplay = new InMemoryReplayStore();
    assertTrue(upgradedReplay.markSeen(consumedBefore.envelopeId(), consumedBefore.expiresAt()));
    InMemorySequenceStore upgradedSequence = new InMemorySequenceStore();
    upgradedSequence.updateSequence(ACME, REST, consumedBefore.sequence());
    // the only strategy under which the sequence check lets the redelivery through
    ConsumePipeline tolerant = new ConsumePipeline(keys(REST_KEY),
        SignatureAlgorithms.defaults(), upgradedReplay, upgradedSequence,
        new SequenceValidator(), SequenceViolationStrategy.ACCEPT_WITH_WARNING, POLICY);

    assertEquals(new JCustosEventVerificationResult.ReplayDetected(consumedBefore.envelopeId()),
        tolerant.verify(consumedBefore, T0),
        "the redelivered envelope must be refused within its acceptance window");
  }

  @Test
  @DisplayName("the scoped key is a length-prefixed SHA-256: no two origins share it")
  void scopedIdSeparatesOrigins() {
    EventEnvelopeId id = EventEnvelopeId.of("env-1");
    EventEnvelopeId scoped = JCustosEventReplayStore.scopedId(ACME, REST, id);

    assertEquals(64, scoped.value().length());
    assertTrue(scoped.value().matches("[0-9a-f]{64}"), scoped.value());
    assertEquals(scoped, JCustosEventReplayStore.scopedId(ACME, REST, id), "deterministic");
    assertNotEquals(scoped, JCustosEventReplayStore.scopedId(GLOBEX, REST, id));
    assertNotEquals(scoped, JCustosEventReplayStore.scopedId(ACME, UI, id));
    // without the length prefix "a" + "bc" and "ab" + "c" would collide
    assertNotEquals(
        JCustosEventReplayStore.scopedId(TenantId.of("a"), EventProducerId.of("bc"), id),
        JCustosEventReplayStore.scopedId(TenantId.of("ab"), EventProducerId.of("c"), id));
  }
}
