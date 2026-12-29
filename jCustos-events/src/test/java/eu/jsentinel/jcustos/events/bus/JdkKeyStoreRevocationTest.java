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
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.JdkKeyStoreKeyManagement;
import eu.jsentinel.jcustos.events.keys.KeyAccessException;
import eu.jsentinel.jcustos.events.keys.KeyStatus;
import eu.jsentinel.jcustos.events.producer.AllowListProducerPolicy;
import eu.jsentinel.jcustos.events.producer.JCustosEventProducerPolicy;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.events.keys.KeyStoreTestFiles;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL161 (CWE-299, CWE-693): a key of {@link JdkKeyStoreKeyManagement} can be
 * revoked in the running process, and a new key-store file can be loaded
 * without a restart. Runs against the real, keytool-built PKCS12 store with
 * the synthetic Ed25519 aliases {@code rest-primary} and
 * {@code vaadin-client}; the second store of the reload test is written from
 * it at run time. Real publish and consume pipelines, no mocks.
 */
@DisplayName("JdkKeyStoreKeyManagement — revocation and reload (SL161)")
class JdkKeyStoreRevocationTest {

  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");
  private static final char[] PASSWORD = "changeit".toCharArray();
  private static final String FIXTURE = "/test-eventbus-two-producers.p12";
  private static final EventProducerId REST = EventProducerId.of("rest-primary");
  private static final EventProducerId UI = EventProducerId.of("vaadin-client");
  private static final KeyId REST_KEY = KeyId.of("rest-primary");
  private static final KeyId UI_KEY = KeyId.of("vaadin-client");
  private static final TenantId ACME = TenantId.of("acme");
  private static final JCustosEventProducerPolicy POLICY = AllowListProducerPolicy.builder()
      .allow(REST, LoginSucceededEvent.TYPE)
      .allow(UI, LoginSucceededEvent.TYPE)
      .build();

  @TempDir
  Path tempDir;

  private final InMemoryReplayStore consumeReplay = new InMemoryReplayStore();
  private final InMemorySequenceStore consumeSequence = new InMemorySequenceStore();

  // SC106: loadPkcs12 and reload read an owner-only file only
  private static Path fixture() {
    return KeyStoreTestFiles.ownerOnlyCopy(FIXTURE);
  }

  private static JdkKeyStoreKeyManagement load(KeyId currentAlias) {
    return JdkKeyStoreKeyManagement.loadPkcs12(fixture(), PASSWORD, PASSWORD, currentAlias,
        new Ed25519SignatureAlgorithm());
  }

  /** The fixture without the UI key, written as a new PKCS12 file. */
  private Path storeWithoutUiKey() throws Exception {
    KeyStore store = KeyStore.getInstance("PKCS12");
    try (InputStream in = Files.newInputStream(fixture())) {
      store.load(in, PASSWORD);
    }
    store.deleteEntry(UI_KEY.value());
    Path target = tempDir.resolve("without-ui.p12");
    try (OutputStream out = Files.newOutputStream(target)) {
      store.store(out, PASSWORD);
    }
    return KeyStoreTestFiles.ownerOnly(target);
  }

  private static PublishPipeline publisher(JdkKeyStoreKeyManagement keys,
      EventProducerId producer, InMemorySequenceStore sequence) {
    return new PublishPipeline(keys, new RecordReflectionCanonicalizer(),
        new CanonicalJsonPayloadCodec(), PayloadHashAlgorithm.SHA_256, producer, sequence,
        new InMemoryReplayStore(), POLICY, Duration.ofMinutes(5), () -> T0);
  }

  private static SignedJCustosEventEnvelope publish(KeyId heldKey, EventProducerId producer) {
    return publisher(load(heldKey), producer, new InMemorySequenceStore())
        .toEnvelope(event());
  }

  private static LoginSucceededEvent event() {
    return new LoginSucceededEvent(
        EventMetadata.create(ACME, SubjectId.of("alice"), T0, JCustosEventSeverity.INFO),
        "password");
  }

  private ConsumePipeline consumer(JdkKeyStoreKeyManagement resolver) {
    return new ConsumePipeline(resolver, SignatureAlgorithms.defaults(), consumeReplay,
        consumeSequence, new SequenceValidator(), SequenceViolationStrategy.REJECT, POLICY);
  }

  @Test
  @DisplayName("after revoke the key's envelopes are KeyRevoked, other keys stay Valid, the stores stay untouched")
  void revokedKeyIsRejectedInTheRunningProcess() {
    JdkKeyStoreKeyManagement keys = load(REST_KEY);
    ConsumePipeline consumer = consumer(keys);
    SignedJCustosEventEnvelope fromUi = publish(UI_KEY, UI);
    SignedJCustosEventEnvelope fromRest = publish(REST_KEY, REST);
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, keys.keyStatus(UI_KEY));

    keys.revoke(UI_KEY);

    assertEquals(KeyStatus.REVOKED, keys.keyStatus(UI_KEY));
    assertFalse(keys.mayVerify(UI_KEY, UI, ACME), "a revoked key vouches for nobody");
    assertEquals(new JCustosEventVerificationResult.KeyRevoked(UI_KEY),
        consumer.verify(fromUi, T0));
    assertFalse(BusFixtures.seen(consumeReplay, fromUi),
        "a rejected envelope must not be marked seen");
    assertTrue(consumeSequence.lastSequence(ACME, UI).isEmpty(),
        "a rejected envelope must not advance the sequence");
    assertInstanceOf(JCustosEventVerificationResult.Valid.class, consumer.verify(fromRest, T0),
        "another producer's key is not affected");
  }

  @Test
  @DisplayName("a revocation reaches an instance derived before it, and withRevokedKeys revokes at set-up")
  void revocationIsSharedByDerivedInstances() {
    JdkKeyStoreKeyManagement keys = load(REST_KEY);
    JdkKeyStoreKeyManagement bound = keys.withProducerBinding(REST_KEY, Set.of(REST));
    ConsumePipeline consumer = consumer(bound);

    keys.revoke(UI_KEY);

    assertEquals(KeyStatus.REVOKED, bound.keyStatus(UI_KEY));
    assertEquals(new JCustosEventVerificationResult.KeyRevoked(UI_KEY),
        consumer.verify(publish(UI_KEY, UI), T0));

    JdkKeyStoreKeyManagement configured = load(REST_KEY).withRevokedKeys(Set.of(UI_KEY));
    assertEquals(KeyStatus.REVOKED, configured.keyStatus(UI_KEY));
    assertEquals(KeyStatus.ACTIVE, configured.keyStatus(REST_KEY));
  }

  @Test
  @DisplayName("a publisher whose current key is revoked cannot sign and uses up no sequence")
  void revokedCurrentKeyDoesNotSign() {
    JdkKeyStoreKeyManagement keys = load(UI_KEY);
    InMemorySequenceStore sequence = new InMemorySequenceStore();
    PublishPipeline publisher = publisher(keys, UI, sequence);

    keys.revoke(UI_KEY);

    assertThrows(KeyAccessException.class, keys::currentSigningKey);
    assertThrows(KeyAccessException.class, () -> publisher.toEnvelope(event()));
    assertTrue(sequence.lastSequence(ACME, UI).isEmpty(), "no sequence is reserved");
  }

  @Test
  @DisplayName("reload swaps in a new store file: a removed key becomes unknown, a revocation stays")
  void reloadReplacesTheStore() throws Exception {
    JdkKeyStoreKeyManagement keys = load(REST_KEY);
    JdkKeyStoreKeyManagement derived = keys.withProducerBinding(REST_KEY, Set.of(REST));
    SignedJCustosEventEnvelope fromUi = publish(UI_KEY, UI);

    keys.reload(storeWithoutUiKey(), PASSWORD);

    assertEquals(KeyStatus.UNKNOWN, derived.keyStatus(UI_KEY),
        "the reload reaches derived instances");
    assertEquals(new JCustosEventVerificationResult.UnknownKey(UI_KEY),
        consumer(keys).verify(fromUi, T0));
    assertEquals(KeyStatus.ACTIVE, keys.keyStatus(REST_KEY));

    keys.revoke(REST_KEY);
    keys.reload(fixture(), PASSWORD);
    assertEquals(KeyStatus.REVOKED, keys.keyStatus(REST_KEY),
        "a reload does not lift a revocation");
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, keys.keyStatus(UI_KEY));
  }

  @Test
  @DisplayName("a file that cannot be loaded leaves the old store in use")
  void failedReloadKeepsTheOldStore() throws Exception {
    JdkKeyStoreKeyManagement keys = load(REST_KEY);
    Path broken = KeyStoreTestFiles.ownerOnly(
        Files.writeString(tempDir.resolve("broken.p12"), "not a key store"));

    assertThrows(KeyAccessException.class, () -> keys.reload(broken, PASSWORD));
    assertThrows(KeyAccessException.class, () -> keys.reload(fixture(), "wrong".toCharArray()));
    assertEquals(KeyStatus.ACCEPTED_FOR_VERIFICATION, keys.keyStatus(UI_KEY));
  }

  @Test
  @DisplayName("verifications during repeated reloads are Valid or fail closed, never an exception; the last store wins")
  void concurrentVerificationDuringReload() throws Exception {
    JdkKeyStoreKeyManagement keys = load(REST_KEY);
    Path without = storeWithoutUiKey();
    SignedJCustosEventEnvelope fromUi = publish(UI_KEY, UI);
    AtomicBoolean reloading = new AtomicBoolean(true);
    ConcurrentLinkedQueue<Object> outcomes = new ConcurrentLinkedQueue<>();
    int verifiers = 8;
    ExecutorService pool = Executors.newFixedThreadPool(verifiers + 1);
    try {
      CountDownLatch start = new CountDownLatch(1);
      List<Future<?>> running = new java.util.ArrayList<>();
      for (int i = 0; i < verifiers; i++) {
        running.add(pool.submit(() -> {
          start.await();
          while (reloading.get()) {
            // a fresh consumer per verification: the same envelope is never a replay
            ConsumePipeline consumer = new ConsumePipeline(keys, SignatureAlgorithms.defaults(),
                new InMemoryReplayStore(), new InMemorySequenceStore(), new SequenceValidator(),
                SequenceViolationStrategy.REJECT, POLICY);
            try {
              outcomes.add(consumer.verify(fromUi, T0).getClass());
            } catch (RuntimeException failure) {
              outcomes.add(failure);
            }
          }
          return null;
        }));
      }
      start.countDown();
      // an odd number of rounds: the last reload loads the store without the UI key
      for (int round = 0; round < 41; round++) {
        keys.reload(round % 2 == 0 ? without : fixture(), PASSWORD);
      }
      reloading.set(false);
      for (Future<?> verifier : running) {
        verifier.get(30, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }
    assertFalse(outcomes.isEmpty());
    // A verification that resolves the key before a swap and asks for the binding after it
    // is refused as KeyNotAuthorizedForProducer - fail closed as UnknownKey is.
    for (Object outcome : outcomes) {
      assertTrue(outcome == JCustosEventVerificationResult.Valid.class
              || outcome == JCustosEventVerificationResult.UnknownKey.class
              || outcome == JCustosEventVerificationResult.KeyNotAuthorizedForProducer.class,
          "only Valid or a fail-closed rejection, was " + outcome);
    }
    assertEquals(new JCustosEventVerificationResult.UnknownKey(UI_KEY),
        consumer(keys).verify(fromUi, T0), "after the last reload the UI key is unknown");
  }
}
