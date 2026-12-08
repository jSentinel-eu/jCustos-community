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
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.api.SignedJCustosEventEnvelope;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.producer.AllowListProducerPolicy;
import eu.jsentinel.jcustos.events.producer.JCustosEventProducerPolicy;
import eu.jsentinel.jcustos.events.publisher.JCustosAlert;
import eu.jsentinel.jcustos.events.publisher.JCustosAlertPublisher;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.sequence.SequenceValidator;
import eu.jsentinel.jcustos.events.sequence.SequenceViolationStrategy;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithms;
import eu.jsentinel.jcustos.events.store.InMemoryDeadLetterStore;
import eu.jsentinel.jcustos.events.store.JCustosEventDeadLetter;
import eu.jsentinel.jcustos.events.types.DeadLetteredEvent;
import eu.jsentinel.jcustos.events.types.EnvelopeRejectedEvent;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.events.types.ReplayDetectedEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Marker;
import org.slf4j.event.Level;
import org.slf4j.helpers.AbstractLogger;
import org.slf4j.helpers.MessageFormatter;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB55 (CWE-770, CWE-779, CWE-400): a copy of a validly signed envelope is
 * submitted again and again — no signing key involved. Real key, real publish
 * and consume pipelines with their replay and sequence stores, a real
 * dead-letter store, the real bus as observability publisher and a real alert
 * publisher on it; the bus listener stands where an audit chain would be
 * subscribed, an adjustable clock drives the windows. No mocks.
 */
@DisplayName("ConsumeFailureHandler — authenticated rejections (SB55)")
class AuthenticatedRejectionFloodTest {

  private static final Instant T0 = Instant.parse("2026-12-02T10:00:00Z");
  private static final KeyId KEY = KeyId.of("eventbus-1");
  private static final EventProducerId PRODUCER_P = EventProducerId.of("orders-service");
  private static final EventProducerId PRODUCER_Q = EventProducerId.of("billing-service");
  private static final TenantId ACME = TenantId.of("acme");
  private static final TenantId GLOBEX = TenantId.of("globex");
  private static final int LIMIT = ConsumeFailureHandler.DEFAULT_AUTHENTICATED_EVENT_LIMIT;
  private static final Duration WINDOW = ConsumeFailureHandler.DEFAULT_AUTHENTICATED_EVENT_WINDOW;

  private final AtomicReference<Instant> now = new AtomicReference<>(T0);
  private final InMemoryKeyManagement keys =
      new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KEY);
  private final JCustosEventProducerPolicy policy = AllowListProducerPolicy.builder()
      .allow(PRODUCER_P, LoginSucceededEvent.TYPE)
      .allow(PRODUCER_Q, LoginSucceededEvent.TYPE)
      .build();
  private final InMemorySequenceStore publishSequence = new InMemorySequenceStore();
  private final InMemoryReplayStore publishReplay = new InMemoryReplayStore();
  private final PublishPipeline producerP = publishPipeline(PRODUCER_P);
  private final PublishPipeline producerQ = publishPipeline(PRODUCER_Q);
  private final ConsumePipeline consumer = new ConsumePipeline(keys,
      SignatureAlgorithms.defaults(), new InMemoryReplayStore(), new InMemorySequenceStore(),
      new SequenceValidator(), SequenceViolationStrategy.REJECT, policy);
  private final DefaultJCustosEventBus bus = new DefaultJCustosEventBus(producerP);
  private final List<JCustosAlert> alerts = new ArrayList<>();
  private final List<JCustosEvent> chained = new ArrayList<>();
  private final InMemoryDeadLetterStore deadLetters = new InMemoryDeadLetterStore();
  private final RecordingLogger log = new RecordingLogger();

  AuthenticatedRejectionFloodTest() {
    new JCustosAlertPublisher(alerts::add).subscribeTo(bus);
    bus.subscribe(JCustosEvent.class, chained::add);
  }

  private PublishPipeline publishPipeline(EventProducerId producer) {
    return new PublishPipeline(keys, new RecordReflectionCanonicalizer(),
        new CanonicalJsonPayloadCodec(), PayloadHashAlgorithm.SHA_256, producer,
        publishSequence, publishReplay, policy, Duration.ofMinutes(5), now::get);
  }

  private ConsumeFailureHandler handler() {
    return handler(LIMIT);
  }

  private ConsumeFailureHandler handler(int authenticatedLimit) {
    return new ConsumeFailureHandler(ConsumeFailurePolicy.operationalDefaults(), deadLetters,
        bus, now::get,
        ConsumeFailureHandler.DEFAULT_UNAUTHENTICATED_EVENT_LIMIT,
        ConsumeFailureHandler.DEFAULT_UNAUTHENTICATED_EVENT_WINDOW,
        authenticatedLimit, WINDOW, log);
  }

  private static LoginSucceededEvent login(TenantId tenant) {
    return new LoginSucceededEvent(EventMetadata.create(tenant, SubjectId.of("alice"), T0,
        JCustosEventSeverity.INFO), "password");
  }

  /** Delivers the envelope once, as its producer meant it, and returns it as captured. */
  private SignedJCustosEventEnvelope consumed(PublishPipeline producer, TenantId tenant) {
    SignedJCustosEventEnvelope envelope = producer.toEnvelope(login(tenant));
    assertInstanceOf(JCustosEventVerificationResult.Valid.class,
        consumer.verify(envelope, now.get()));
    return envelope;
  }

  private void submit(ConsumeFailureHandler handler, SignedJCustosEventEnvelope envelope) {
    handler.handle(envelope, consumer.verify(envelope, now.get()));
  }

  private long count(Class<? extends JCustosEvent> type) {
    return chained.stream().filter(type::isInstance).count();
  }

  @Test
  @DisplayName("1000 replays of one captured envelope raise a bounded number of CRITICAL reports")
  void replayFloodIsBounded() {
    ConsumeFailureHandler handler = handler();
    SignedJCustosEventEnvelope captured = consumed(producerP, ACME);

    for (int i = 0; i < 1_000; i++) {
      JCustosEventVerificationResult result = consumer.verify(captured, now.get());
      assertInstanceOf(JCustosEventVerificationResult.ReplayDetected.class, result);
      assertEquals(ConsumeFailureAction.REJECT, handler.handle(captured, result));
    }

    long replays = count(ReplayDetectedEvent.class);
    assertTrue(replays >= 1 && replays <= LIMIT, "bounded, but still reported: " + replays);
    assertEquals(replays, alerts.size(), "one alert per report, no more");
    assertEquals(JCustosEventSeverity.CRITICAL, alerts.getFirst().severity(),
        "the first report keeps its full severity");
    assertEquals(ACME, alerts.getFirst().tenantId(), "under the envelope's signed tenant");
    assertEquals(1_000L - replays, handler.suppressedAuthenticatedCount());
    assertEquals(replays, log.count("events/replay-detected"), "and one log line per report");

    // While (acme, P) is throttled, a replay in (globex, Q) is reported.
    SignedJCustosEventEnvelope other = consumed(producerQ, GLOBEX);
    submit(handler, other);
    assertEquals(replays + 1, count(ReplayDetectedEvent.class));
    assertEquals(GLOBEX, alerts.getLast().tenantId());

    // A new window reports again and summarises the suppressed remainder.
    now.set(T0.plus(WINDOW));
    submit(handler, captured);
    assertEquals(replays + 2, count(ReplayDetectedEvent.class));
    assertEquals(1, log.count("events/authenticated-rejections-throttled"), log.messages.toString());
    String summary = log.first("events/authenticated-rejections-throttled");
    assertTrue(summary.contains("ReplayDetected") && summary.contains("orders-service")
        && summary.contains("acme") && summary.contains((1_000L - replays) + " further"),
        summary);
  }

  @Test
  @DisplayName("distinct replays of one producer are limited per window and announced once")
  void distinctReplaysUseTheScopeBudget() {
    ConsumeFailureHandler handler = handler();
    List<SignedJCustosEventEnvelope> captured = new ArrayList<>();
    for (int i = 0; i < LIMIT + 10; i++) {
      captured.add(consumed(producerP, ACME));
    }

    captured.forEach(envelope -> submit(handler, envelope));

    assertEquals(LIMIT, count(ReplayDetectedEvent.class));
    assertEquals(LIMIT, alerts.size());
    assertEquals(10L, handler.suppressedAuthenticatedCount());
    assertEquals(1, log.count("events/authenticated-rejections-throttled"));
    String announced = log.first("events/authenticated-rejections-throttled");
    assertTrue(announced.contains("exceeded " + LIMIT) && announced.contains("ReplayDetected"),
        announced);
    // the keyless budgets are untouched
    assertEquals(0L, handler.suppressedUnauthenticatedCount());
    assertEquals(0L, handler.suppressedKeyNotAuthorizedCount());
  }

  @Test
  @DisplayName("1000 submissions after expiry: bounded EnvelopeRejected reports, one dead letter")
  void expiredFloodIsBoundedWithOneDeadLetter() {
    ConsumeFailureHandler handler = handler();
    SignedJCustosEventEnvelope captured = producerP.toEnvelope(login(ACME));
    now.set(T0.plus(Duration.ofMinutes(6)));

    for (int i = 0; i < 1_000; i++) {
      JCustosEventVerificationResult result = consumer.verify(captured, now.get());
      assertInstanceOf(JCustosEventVerificationResult.Expired.class, result);
      assertEquals(ConsumeFailureAction.REJECT_AND_DEAD_LETTER,
          handler.handle(captured, result));
    }

    long rejected = count(EnvelopeRejectedEvent.class);
    assertTrue(rejected >= 1 && rejected <= LIMIT, "bounded, but still reported: " + rejected);
    assertEquals(ACME, chained.getFirst().tenantId());
    List<JCustosEventDeadLetter> open = deadLetters.findOpen(Integer.MAX_VALUE);
    assertEquals(1, open.size(), "one captured envelope keeps one record");
    assertEquals(1_000L, deadLetters.occurrences(open.getFirst().id()));
    assertTrue(count(DeadLetteredEvent.class) <= rejected,
        "a DeadLettered event only for a reported rejection");
    assertEquals(1_000L - rejected, handler.suppressedAuthenticatedCount());
  }

  @Test
  @DisplayName("more scopes than the table holds share one overflow budget instead of a fresh one")
  void scopeTableIsBounded() {
    int scopes = ConsumeFailureHandler.MAX_TRACKED_AUTHENTICATED_SCOPES + 76;
    List<SignedJCustosEventEnvelope> captured = new ArrayList<>();
    for (int i = 0; i < scopes; i++) {
      captured.add(consumed(producerP, TenantId.of("tenant-" + i)));
    }
    List<JCustosEvent> reported = new CopyOnWriteArrayList<>();
    ConsumeFailureHandler handler = new ConsumeFailureHandler(
        ConsumeFailurePolicy.strict(), null, reported::add, now::get,
        ConsumeFailureHandler.DEFAULT_UNAUTHENTICATED_EVENT_LIMIT,
        ConsumeFailureHandler.DEFAULT_UNAUTHENTICATED_EVENT_WINDOW, 1, WINDOW, log);

    captured.forEach(envelope -> submit(handler, envelope));
    // cycling back through the first scopes with fresh envelopes does not reset their budgets
    for (int i = 0; i < 100; i++) {
      submit(handler, consumed(producerP, TenantId.of("tenant-" + i)));
    }

    assertEquals(ConsumeFailureHandler.MAX_TRACKED_AUTHENTICATED_SCOPES + 1, reported.size(),
        "one report per tracked scope plus one from the overflow budget");
    assertEquals(scopes + 100L - reported.size(), handler.suppressedAuthenticatedCount());

    // Once the windows have ended, scopes beyond the table are tracked again.
    now.set(T0.plus(WINDOW));
    submit(handler, consumed(producerP, TenantId.of("late-tenant")));
    submit(handler, consumed(producerP, TenantId.of("later-tenant")));
    assertEquals(ConsumeFailureHandler.MAX_TRACKED_AUTHENTICATED_SCOPES + 3, reported.size());
  }

  @Test
  @DisplayName("the authenticated budget is configurable and validated")
  void authenticatedBudgetIsValidated() {
    assertThrows(IllegalArgumentException.class, () -> handler(-1));
    assertThrows(IllegalArgumentException.class, () -> new ConsumeFailureHandler(
        ConsumeFailurePolicy.strict(), null, bus, now::get, 3, Duration.ofSeconds(10),
        3, Duration.ZERO));
    assertThrows(NullPointerException.class, () -> new ConsumeFailureHandler(
        ConsumeFailurePolicy.strict(), null, bus, now::get, 3, Duration.ofSeconds(10),
        3, null));

    ConsumeFailureHandler silent = handler(0);
    submit(silent, consumed(producerP, ACME));
    assertEquals(0, count(ReplayDetectedEvent.class), "a limit of 0 reports none");
    assertEquals(1L, silent.suppressedAuthenticatedCount());
  }

  /**
   * Hand-written SLF4J logger (no mock framework) that records the formatted
   * message of every call — the handler's operator log.
   */
  private static final class RecordingLogger extends AbstractLogger {

    private final List<String> messages = new CopyOnWriteArrayList<>();

    private RecordingLogger() {
      this.name = "recording";
    }

    long count(String code) {
      return messages.stream().filter(message -> message.startsWith(code)).count();
    }

    String first(String code) {
      return messages.stream().filter(message -> message.startsWith(code)).findFirst()
          .orElseThrow(() -> new AssertionError("no " + code + " line in " + messages));
    }

    @Override
    protected String getFullyQualifiedCallerName() {
      return RecordingLogger.class.getName();
    }

    @Override
    protected void handleNormalizedLoggingCall(Level level, Marker marker,
        String messagePattern, Object[] arguments, Throwable throwable) {
      messages.add(arguments == null || arguments.length == 0
          ? messagePattern
          : MessageFormatter.basicArrayFormat(messagePattern, arguments));
    }

    @Override public boolean isTraceEnabled() { return true; }
    @Override public boolean isTraceEnabled(Marker marker) { return true; }
    @Override public boolean isDebugEnabled() { return true; }
    @Override public boolean isDebugEnabled(Marker marker) { return true; }
    @Override public boolean isInfoEnabled() { return true; }
    @Override public boolean isInfoEnabled(Marker marker) { return true; }
    @Override public boolean isWarnEnabled() { return true; }
    @Override public boolean isWarnEnabled(Marker marker) { return true; }
    @Override public boolean isErrorEnabled() { return true; }
    @Override public boolean isErrorEnabled(Marker marker) { return true; }
  }
}
