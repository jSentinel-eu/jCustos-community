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
import eu.jsentinel.jcustos.events.api.EventSequence;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.keys.JCustosEventSigningKeyProvider;
import eu.jsentinel.jcustos.events.keys.KeyStatus;
import eu.jsentinel.jcustos.events.keys.SigningKeySnapshot;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.PrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * SL159 (CWE-324, CWE-672): a rotated-out key of {@link InMemoryKeyManagement}
 * is accepted for its grace window only. The attacker holds the private key
 * of the previous generation and signs envelopes with it after the rotation.
 * Real key management, real Ed25519 keys, real publish and consume pipelines;
 * time comes from an adjustable clock. No mocks.
 */
@DisplayName("InMemoryKeyManagement — rotation grace window (SL159)")
class KeyRotationGraceTest {

  private static final KeyId K1 = KeyId.of("eventbus-1");
  private static final KeyId K2 = KeyId.of("eventbus-2");

  private final AtomicReference<Instant> clock = new AtomicReference<>(BusFixtures.T0);
  private final InMemoryKeyManagement keys = new InMemoryKeyManagement(
      new Ed25519SignatureAlgorithm(), K1, Set.of(BusFixtures.PRODUCER), clock::get);
  private final ConsumePipeline consumer = new ConsumePipeline(keys,
      SignatureAlgorithms.defaults(), new InMemoryReplayStore(), new InMemorySequenceStore(),
      new SequenceValidator(), SequenceViolationStrategy.REJECT, new BusFixtures().allowAll);
  private final SignedJCustosEventEnvelope first = new PublishPipeline(keys,
      new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
      PayloadHashAlgorithm.SHA_256, BusFixtures.PRODUCER, new InMemorySequenceStore(),
      new InMemoryReplayStore(), new BusFixtures().allowAll, Duration.ofMinutes(5), clock::get)
      .toEnvelope(BusFixtures.event());

  /** The stolen key of one generation: a real signer over a captured snapshot. */
  private record StolenKey(SigningKeySnapshot snapshot) implements JCustosEventSigningKeyProvider {
    @Override
    public KeyId currentKeyId() {
      return snapshot.keyId();
    }

    @Override
    public PrivateKey currentSigningKey() {
      return snapshot.privateKey();
    }

    @Override
    public SignatureAlgorithm currentAlgorithm() {
      return snapshot.algorithm();
    }
  }

  /** A fresh envelope signed now with the stolen key. */
  private SignedJCustosEventEnvelope forged(StolenKey stolen, long sequence) {
    Instant now = clock.get();
    return SignedEnvelopes.sign(BusFixtures.rebuild(first)
        .envelopeId(EventEnvelopeId.of("forged-" + sequence))
        .sequence(EventSequence.of(sequence))
        .issuedAt(now)
        .expiresAt(now.plus(Duration.ofMinutes(5))), stolen);
  }

  @Test
  @DisplayName("within the grace window the old key verifies; after it the old key is EXPIRED and its envelopes are rejected as KeyExpired")
  void rotatedOutKeyExpiresAfterItsGraceWindow() {
    StolenKey stolen = new StolenKey(keys.signingSnapshot());
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(first, clock.get()));

    keys.rotate(K2, Duration.ofMinutes(10));
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, keys.keyStatus(K1));
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(forged(stolen, 2), clock.get()),
        "an envelope of the old generation still verifies during the grace window");

    clock.set(BusFixtures.T0.plus(Duration.ofMinutes(11)));
    assertEquals(KeyStatus.EXPIRED, keys.keyStatus(K1));
    JCustosEventVerificationResult late = consumer.verify(forged(stolen, 3), clock.get());
    assertEquals(new JCustosEventVerificationResult.KeyExpired(K1), late,
        "a rotation must retire the stolen key, not keep it valid for the life of the process");
    assertEquals(KeyStatus.ACTIVE, keys.keyStatus(K2));
  }

  @Test
  @DisplayName("revoke takes effect at once, inside the grace window")
  void revokeEndsTheGraceWindowAtOnce() {
    StolenKey stolen = new StolenKey(keys.signingSnapshot());
    keys.rotate(K2, Duration.ofMinutes(10));
    keys.revoke(K1);
    assertEquals(new JCustosEventVerificationResult.KeyRevoked(K1),
        consumer.verify(forged(stolen, 1), clock.get()));
  }

  @Test
  @DisplayName("rotate(KeyId) grants the default grace of one hour")
  void defaultGraceIsOneHour() {
    keys.rotate(K2);
    assertEquals(Duration.ofHours(1), InMemoryKeyManagement.DEFAULT_ROTATION_GRACE);
    clock.set(BusFixtures.T0.plus(Duration.ofMinutes(59)));
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, keys.keyStatus(K1));
    clock.set(BusFixtures.T0.plus(Duration.ofMinutes(60)));
    assertEquals(KeyStatus.EXPIRED, keys.keyStatus(K1));
    clock.set(BusFixtures.T0.plus(Duration.ofDays(365)));
    assertEquals(KeyStatus.EXPIRED, keys.keyStatus(K1), "a year later the key is still retired");
  }

  @Test
  @DisplayName("each rotated-out key keeps its own window")
  void everyGenerationHasItsOwnWindow() {
    keys.rotate(K2, Duration.ofMinutes(10));
    clock.set(BusFixtures.T0.plus(Duration.ofMinutes(5)));
    KeyId k3 = KeyId.of("eventbus-3");
    keys.rotate(k3, Duration.ofMinutes(30));
    clock.set(BusFixtures.T0.plus(Duration.ofMinutes(12)));
    assertEquals(KeyStatus.EXPIRED, keys.keyStatus(K1));
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, keys.keyStatus(K2));
    assertEquals(KeyStatus.ACTIVE, keys.keyStatus(k3));
  }

  @Test
  @DisplayName("rotate refuses the current, a rotated-out and a revoked key id and a negative grace")
  void rotateRefusesUsedIds() {
    keys.rotate(K2, Duration.ofMinutes(10));
    KeyId revoked = KeyId.of("eventbus-revoked");
    keys.revoke(revoked);

    assertThrows(IllegalArgumentException.class, () -> keys.rotate(K2));
    assertThrows(IllegalArgumentException.class, () -> keys.rotate(K1));
    assertThrows(IllegalArgumentException.class, () -> keys.rotate(revoked));
    assertThrows(IllegalArgumentException.class,
        () -> keys.rotate(KeyId.of("eventbus-3"), Duration.ofSeconds(-1)));
    assertEquals(K2, keys.currentKeyId(), "a refused rotation changes nothing");
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, keys.keyStatus(K1));
  }
}
