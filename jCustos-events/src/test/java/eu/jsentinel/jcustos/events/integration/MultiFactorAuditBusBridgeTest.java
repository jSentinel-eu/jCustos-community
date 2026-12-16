package eu.jsentinel.jcustos.events.integration;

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
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosContext;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.bus.DefaultJCustosEventBus;
import eu.jsentinel.jcustos.events.bus.JCustosEventListenerOptions;
import eu.jsentinel.jcustos.events.bus.PublishPipeline;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.producer.AllowListProducerPolicy;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.types.FederatedStepUpSubjectMismatchEvent;
import eu.jsentinel.jcustos.events.types.LoginFailedEvent;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.events.types.PermissionDeniedEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeyRegisteredEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.RecordComponent;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * RF04: the multi-factor audit records that the security flows publish through
 * {@link JCustosServiceResolver#securityAuditService()} reach a subscriber of the event bus,
 * exactly once, with the severity of Architecture 6.9, the correlation id of the request and the
 * {@code SessionRef}. Real bus (signing pipeline, producer policy, sequence and replay stores),
 * real store-backed audit service; no mock framework.
 */
@DisplayName("MultiFactorAuditBusBridge - multi-factor audit records on the event bus (RF04)")
class MultiFactorAuditBusBridgeTest {

  private static final EventProducerId PRODUCER = EventProducerId.of("mfa-bridge-test");
  private static final TenantId TENANT = TenantId.of("tenant-mfa");
  private static final String CORRELATION = "corr-rf04-1";

  private Optional<JCustosAuditService> previousService;
  private String previousFlag;

  @BeforeEach
  void rememberGlobalState() {
    previousService = JCustosServiceResolver.findJCustosAuditService();
    previousFlag = System.getProperty(JCustosEventBusFeatureFlag.PROPERTY);
  }

  @AfterEach
  void restoreGlobalState() {
    JCustosServiceResolver.setJCustosAuditService(previousService.orElse(null));
    if (previousFlag == null) {
      System.clearProperty(JCustosEventBusFeatureFlag.PROPERTY);
    } else {
      System.setProperty(JCustosEventBusFeatureFlag.PROPERTY, previousFlag);
    }
    AuditCorrelation.resetCurrentThread();
  }

  private static DefaultJCustosEventBus realBus(Set<EventType> allowed) {
    AllowListProducerPolicy.Builder policy = AllowListProducerPolicy.builder();
    allowed.forEach(type -> policy.allow(PRODUCER, type));
    PublishPipeline pipeline = new PublishPipeline(
        new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of("eventbus-1")),
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, PRODUCER, new InMemorySequenceStore(),
        new InMemoryReplayStore(), policy.build(),
        Duration.ofMinutes(5), () -> MultiFactorAuditSamples.T0);
    return new DefaultJCustosEventBus(pipeline);
  }

  private static List<JCustosEvent> subscribeAll(DefaultJCustosEventBus bus) {
    List<JCustosEvent> received = new CopyOnWriteArrayList<>();
    bus.subscribe(JCustosEvent.class, received::add);
    return received;
  }

  private static StoreBackedJCustosAuditService auditTrail() {
    return new StoreBackedJCustosAuditService(new InMemoryAuditEventStore(), TENANT);
  }

  private static void enableBus() {
    System.setProperty(JCustosEventBusFeatureFlag.PROPERTY, "true");
  }

  private static boolean hasComponent(Object value, String name) {
    for (RecordComponent component : value.getClass().getRecordComponents()) {
      if (component.getName().equals(name)) {
        return true;
      }
    }
    return false;
  }

  @Test
  @DisplayName("FederatedStepUpSubjectMismatch through securityAuditService() reaches the bus once, CRITICAL, with correlation id and SessionRef")
  void federatedStepUpSubjectMismatchReachesTheBus() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    StoreBackedJCustosAuditService trail = auditTrail();
    JCustosServiceResolver.setJCustosAuditService(trail);
    MultiFactorAuditBusBridge.install(bus);

    FederatedStepUpSubjectMismatch record = new FederatedStepUpSubjectMismatch(
        MultiFactorAuditSamples.T0, "alice", "https://idp.example", "https://idp.example",
        "subject-alice", "subject-mallory", "session-id-1");
    try (AuditCorrelation.Scope ignored = AuditCorrelation.open(CORRELATION)) {
      JCustosServiceResolver.securityAuditService().publish(record);
    }

    assertEquals(1, received.size(), "exactly one bus event");
    FederatedStepUpSubjectMismatchEvent event =
        assertInstanceOf(FederatedStepUpSubjectMismatchEvent.class, received.get(0));
    assertEquals(JCustosEventSeverity.CRITICAL, event.severity());
    assertEquals(CORRELATION, event.correlationId());
    assertEquals(SessionRef.of("session-id-1"), event.sessionRef());
    assertEquals(TENANT, event.tenantId());
    assertEquals("alice", event.subjectId().value());
    assertEquals(List.of(record), trail.query(AuditQuery.all()), "the audit trail keeps the record");
  }

  @Test
  @DisplayName("every multi-factor record reaches the bus exactly once with its severity, correlation id and SessionRef")
  void everyMultiFactorRecordReachesTheBus() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    JCustosServiceResolver.setJCustosAuditService(auditTrail());
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.install(bus);

    List<MultiFactorAuditEvent> samples = MultiFactorAuditSamples.all();
    for (MultiFactorAuditEvent record : samples) {
      received.clear();
      try (AuditCorrelation.Scope ignored = AuditCorrelation.open(CORRELATION)) {
        JCustosServiceResolver.securityAuditService().publish(record);
      }
      String name = record.getClass().getSimpleName();
      assertEquals(1, received.size(), name + ": exactly one bus event");
      JCustosEvent event = received.get(0);
      assertEquals(name + "Event", event.getClass().getSimpleName(), name);
      assertEquals(MultiFactorEvents.severityOf(record), event.severity(), name);
      assertEquals(CORRELATION, component(event, "correlationId"), name + ": correlation id");
      if (hasComponent(record, "sessionRef")) {
        Object sessionRef = component(record, "sessionRef");
        assertEquals(SessionRef.of("sid-1"), sessionRef, name + ": sample carries a SessionRef");
        assertEquals(sessionRef, component(event, "sessionRef"), name + ": SessionRef on the bus");
      }
    }
    assertEquals(samples.size(), bridge.forwardedCount());
    assertEquals(0, bridge.forwardFailures());
  }

  private static Object component(Object value, String name) {
    for (RecordComponent component : value.getClass().getRecordComponents()) {
      if (component.getName().equals(name)) {
        try {
          return component.getAccessor().invoke(value);
        } catch (ReflectiveOperationException e) {
          throw new AssertionError(e);
        }
      }
    }
    return null;
  }

  @Test
  @DisplayName("the alarm records carry severity CRITICAL on the bus")
  void alarmRecordsAreCritical() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(auditTrail(), bus);
    Set<String> critical = Set.of("SecurityKeySignCountRegressed", "EmergencyAccessIssued",
        "EmergencyAccessRedeemed", "EmergencyAccessRejected", "FederatedStepUpSubjectMismatch");

    MultiFactorAuditSamples.all().forEach(bridge::publish);

    Set<String> criticalOnBus = received.stream()
        .filter(event -> event.severity() == JCustosEventSeverity.CRITICAL)
        .map(event -> event.eventType().value())
        .collect(Collectors.toSet());
    assertEquals(critical, criticalOnBus);
  }

  @Test
  @DisplayName("with the bus flag off (the default) nothing is published and the audit trail is unchanged")
  void flagOffForwardsNothing() {
    System.clearProperty(JCustosEventBusFeatureFlag.PROPERTY);
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    StoreBackedJCustosAuditService trail = auditTrail();
    JCustosServiceResolver.setJCustosAuditService(trail);
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.install(bus);

    MultiFactorAuditSamples.all().forEach(JCustosServiceResolver.securityAuditService()::publish);

    assertTrue(received.isEmpty());
    assertEquals(0, bridge.forwardedCount());
    assertEquals(MultiFactorAuditSamples.all().size(), trail.query(AuditQuery.all()).size());
  }

  @Test
  @DisplayName("records outside the multi-factor group are recorded but not forwarded")
  void otherRecordsAreNotForwarded() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    StoreBackedJCustosAuditService trail = auditTrail();
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(trail, bus);

    bridge.publish(new LoginSucceeded(MultiFactorAuditSamples.T0, "alice", "10.0.0.1", "sid"));

    assertTrue(received.isEmpty());
    assertEquals(1, trail.query(AuditQuery.all()).size());
  }

  @Test
  @DisplayName("a bus that refuses the event does not break the security flow and the record stays in the audit trail")
  void refusingBusIsIsolated() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(Set.of()); // producer policy allows nothing
    List<JCustosEvent> received = subscribeAll(bus);
    StoreBackedJCustosAuditService trail = auditTrail();
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(trail, bus);
    MultiFactorAuditEvent record = MultiFactorAuditSamples.all().getLast();

    assertDoesNotThrow(() -> bridge.publish(record));

    assertTrue(received.stream().noneMatch(e -> e instanceof FederatedStepUpSubjectMismatchEvent));
    assertEquals(1, bridge.forwardFailures());
    assertEquals(0, bridge.forwardedCount());
    assertEquals(List.of(record), trail.query(AuditQuery.all()));
  }

  @Test
  @DisplayName("a critical listener that throws is isolated from the security flow")
  void throwingCriticalListenerIsIsolated() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    bus.subscribe(JCustosEvent.class, JCustosEventListenerOptions.criticalListener(), event -> {
      throw new IllegalStateException("listener down");
    });
    StoreBackedJCustosAuditService trail = auditTrail();
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(trail, bus);

    assertDoesNotThrow(() -> bridge.publish(MultiFactorAuditSamples.all().getLast()));
    assertEquals(1, bridge.forwardFailures());
    assertEquals(1, trail.query(AuditQuery.all()).size());
  }

  @Test
  @DisplayName("installing twice forwards every record exactly once")
  void installingTwiceDoesNotStack() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    StoreBackedJCustosAuditService trail = auditTrail();
    JCustosServiceResolver.setJCustosAuditService(trail);
    MultiFactorAuditBusBridge.install(bus);
    MultiFactorAuditBusBridge second = MultiFactorAuditBusBridge.install(bus);

    JCustosServiceResolver.securityAuditService().publish(MultiFactorAuditSamples.all().getFirst());

    assertEquals(1, received.size());
    assertSame(trail, second.delegate());
    assertEquals(TENANT, second.tenant(), "tenant of the bound store-backed service");
  }

  @Test
  @DisplayName("install(context, bus, tenant) wraps the service of an isolated context")
  void installInIsolatedContext() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    JCustosContext context = JCustosContext.createIsolated();
    StoreBackedJCustosAuditService trail = auditTrail();
    context.setJCustosAuditService(trail);
    TenantId other = TenantId.of("tenant-explicit");

    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.install(context, bus, other);
    context.securityAuditService().publish(MultiFactorAuditSamples.all().getFirst());

    assertSame(bridge, context.securityAuditService());
    assertEquals(1, received.size());
    assertInstanceOf(SecurityKeyRegisteredEvent.class, received.getFirst());
    assertEquals(other, received.getFirst().tenantId());
    assertEquals(1, trail.query(AuditQuery.all()).size());
  }

  @Test
  @DisplayName("a record audited again from inside a bus listener is recorded but not forwarded again")
  void reentrantPublishDoesNotLoop() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    StoreBackedJCustosAuditService trail = auditTrail();
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(trail, bus);
    MultiFactorAuditEvent record = MultiFactorAuditSamples.all().getLast();
    // The bus-to-audit direction feeding the same record back into the bridge.
    bus.subscribe(FederatedStepUpSubjectMismatchEvent.class, event -> bridge.publish(record));

    bridge.publish(record);

    assertEquals(1, received.size());
    assertEquals(2, trail.query(AuditQuery.all()).size());
    assertEquals(1, bridge.forwardedCount());
  }

  @Test
  @DisplayName("eventTypes() names exactly the types the mapping produces")
  void eventTypesMatchTheMapping() {
    Set<EventType> produced = new HashSet<>();
    for (MultiFactorAuditEvent record : MultiFactorAuditSamples.all()) {
      produced.add(MultiFactorEvents.from(record, TENANT, null).eventType());
    }
    assertEquals(produced, MultiFactorEvents.eventTypes());
    assertEquals(MultiFactorAuditSamples.all().size(), MultiFactorEvents.eventTypes().size());
  }

  @Test
  @DisplayName("without a request scope the event carries no correlation id")
  void noCorrelationOutsideARequest() {
    enableBus();
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    List<JCustosEvent> received = subscribeAll(bus);
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(auditTrail(), bus);

    bridge.publish(MultiFactorAuditSamples.all().getLast());

    assertNull(((FederatedStepUpSubjectMismatchEvent) received.getFirst()).correlationId());
  }

  @Test
  @DisplayName("query delegates to the wrapped audit trail")
  void queryDelegates() {
    StoreBackedJCustosAuditService trail = auditTrail();
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(trail,
        realBus(MultiFactorEvents.eventTypes()), TENANT, () -> false);
    AuditEvent record = MultiFactorAuditSamples.all().getFirst();
    bridge.publish(record);
    assertEquals(List.of(record), bridge.query(AuditQuery.all()));
  }

  @Test
  @DisplayName("install refuses without a configured audit service and registers nothing, so audit/noop-fallback stays visible (JS-SEC-080)")
  void installRefusesWithoutAuditService() {
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    JCustosContext context = JCustosContext.createIsolated();
    assertTrue(context.findJCustosAuditService().isEmpty(), "precondition: no audit configured");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> MultiFactorAuditBusBridge.install(context, bus, TENANT));

    assertTrue(refused.getMessage().startsWith("events/mfa-bridge-no-audit"), refused.getMessage());
    assertTrue(context.findJCustosAuditService().isEmpty(),
        "the missing audit trail is still reported as missing");
    assertInstanceOf(NoopJCustosAuditService.class, context.securityAuditService());
    StoreBackedJCustosAuditService configuredLater = auditTrail();
    context.setJCustosAuditService(configuredLater);
    assertSame(configuredLater, context.findJCustosAuditService().orElseThrow(),
        "a service configured afterwards is still picked up");
  }

  @Test
  @DisplayName("install(bus) on the default context without an audit service refuses and leaves the resolver unconfigured")
  void installOnDefaultContextRefusesWithoutAuditService() {
    JCustosServiceResolver.setJCustosAuditService(null);
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());

    assertThrows(IllegalStateException.class, () -> MultiFactorAuditBusBridge.install(bus));
    assertThrows(IllegalStateException.class, () -> MultiFactorAuditBusBridge.install(bus, TENANT));

    assertTrue(JCustosServiceResolver.findJCustosAuditService().isEmpty());
    assertInstanceOf(NoopJCustosAuditService.class, JCustosServiceResolver.securityAuditService());
  }

  @Test
  @DisplayName("an explicitly registered Noop audit service counts as no audit: install refuses and wrap refuses the Noop")
  void noopAuditServiceIsRefused() {
    DefaultJCustosEventBus bus = realBus(MultiFactorEvents.eventTypes());
    JCustosContext context = JCustosContext.createIsolated();
    NoopJCustosAuditService noop = new NoopJCustosAuditService();
    context.setJCustosAuditService(noop);

    assertThrows(IllegalStateException.class,
        () -> MultiFactorAuditBusBridge.install(context, bus, null));
    assertSame(noop, context.securityAuditService(), "nothing was registered");
    assertThrows(IllegalArgumentException.class,
        () -> MultiFactorAuditBusBridge.wrap(NoopJCustosAuditService.INSTANCE, bus));
    assertThrows(IllegalArgumentException.class,
        () -> MultiFactorAuditBusBridge.wrap(noop, bus, TENANT, () -> true));
  }

  @Test
  @DisplayName("an AuditEventBusListener built from securityAuditService() after install keeps auditing the tenant of the wrapped service")
  void singleServiceListenerAfterInstallKeepsItsTenant() {
    enableBus();
    DefaultJCustosEventBus mfaBus = realBus(MultiFactorEvents.eventTypes());
    StoreBackedJCustosAuditService trail = auditTrail();
    JCustosServiceResolver.setJCustosAuditService(trail);
    MultiFactorAuditBusBridge.install(mfaBus);
    DefaultJCustosEventBus bus = realBus(Set.of(LoginSucceededEvent.TYPE, LoginFailedEvent.TYPE,
        PermissionDeniedEvent.TYPE));
    // Section 4 of 5-minute-setup-eventbus.md, wired after the bridge was installed.
    AuditEventBusListener listener =
        new AuditEventBusListener(JCustosServiceResolver.securityAuditService());
    listener.subscribeTo(bus);

    EventMetadata meta = EventMetadata.create(TENANT, SubjectId.of("alice"),
        MultiFactorAuditSamples.T0, JCustosEventSeverity.INFO);
    bus.publish(new LoginSucceededEvent(meta, "password"));
    bus.publish(new LoginFailedEvent(meta, "bad-credentials"));
    bus.publish(new PermissionDeniedEvent(meta, "payroll:read"));

    assertEquals(0, listener.unresolvedTenantDrops(), "no event of the real tenant is dropped");
    List<AuditEvent> recorded = trail.query(AuditQuery.all());
    assertEquals(3, recorded.size(), "the three events reach the audit trail: " + recorded);
    assertTrue(recorded.stream().anyMatch(LoginSucceeded.class::isInstance));
    assertTrue(recorded.stream().anyMatch(LoginFailed.class::isInstance));
  }
}
