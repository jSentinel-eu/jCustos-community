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

import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.AuditTenant;
import eu.jsentinel.jcustos.audit.FederatedStepUpSubjectMismatch;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.MultiFactorAuditEvent;
import eu.jsentinel.jcustos.audit.SecurityKeyRemoved;
import eu.jsentinel.jcustos.audit.SecurityKeySignInFailed;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authentication.assurance.AuthenticationProof;
import eu.jsentinel.jcustos.authentication.assurance.InMemoryAuthenticationAssuranceStore;
import eu.jsentinel.jcustos.authentication.assurance.StoreBackedStepUpService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.roles.InMemoryRoleAssignmentStore;
import eu.jsentinel.jcustos.authorization.api.roles.NoopRoleHierarchy;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.account.DefaultSecurityKeyAccountService;
import eu.jsentinel.jcustos.credential.webauthn.policy.RoleSecurityKeyRule;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicy;
import eu.jsentinel.jcustos.credential.webauthn.policy.SecurityKeyPolicyEvaluator;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemorySecurityKeyAccountStateStore;
import eu.jsentinel.jcustos.credential.webauthn.store.InMemoryWebAuthnCredentialStore;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyAccountState;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.events.api.EventProducerId;
import eu.jsentinel.jcustos.events.api.EventType;
import eu.jsentinel.jcustos.events.api.JCustosEvent;
import eu.jsentinel.jcustos.events.api.JCustosEventSeverity;
import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.api.PayloadHashAlgorithm;
import eu.jsentinel.jcustos.events.bus.DefaultJCustosEventBus;
import eu.jsentinel.jcustos.events.bus.PublishPipeline;
import eu.jsentinel.jcustos.events.codec.CanonicalJsonPayloadCodec;
import eu.jsentinel.jcustos.events.codec.RecordReflectionCanonicalizer;
import eu.jsentinel.jcustos.events.keys.InMemoryKeyManagement;
import eu.jsentinel.jcustos.events.producer.AllowListProducerPolicy;
import eu.jsentinel.jcustos.events.replay.InMemoryReplayStore;
import eu.jsentinel.jcustos.events.sequence.InMemorySequenceStore;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.types.FederatedStepUpSubjectMismatchEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeyRemovedEvent;
import eu.jsentinel.jcustos.events.types.SecurityKeySignInFailedEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.SessionId;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.helpers.MessageFormatter;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC022 (CWE-668, CWE-778): in a multi-tenant installation the multi-factor audit records reach
 * the event bus under the tenant of the account they are about - never under the one tenant the
 * bridge was installed for. Real bus (signing pipeline, producer policy, sequence and replay
 * stores), one listener per tenant filtering on {@link JCustosEvent#tenantId()} as the SSE stream
 * and per-tenant forwarders do, a real store-backed audit service and the real security-key
 * account service as producer. No mock framework; the WARN recorder is a JDK dynamic proxy.
 */
@DisplayName("MultiFactorAuditBusBridge - tenant of every forwarded record (SC022)")
class MultiFactorAuditBusBridgeTenantTest {

  private static final EventProducerId PRODUCER = EventProducerId.of("mfa-bridge-tenant-test");
  private static final TenantId TENANT_A = TenantId.of("tenant-a");
  private static final TenantId TENANT_B = TenantId.of("tenant-b");
  private static final String RP_ID = "login.example.com";
  private static final SubjectId BOB = SubjectId.of("bob-of-tenant-b");
  private static final SessionId SESSION = new SessionId("session-bob-1");

  private Optional<JCustosAuditService> previousService;
  private String previousFlag;
  private InMemoryAuditEventStore auditStore;
  private DefaultJCustosEventBus bus;
  private Map<TenantId, List<JCustosEvent>> receivedBy;

  /** Records every WARN line, formatted. */
  private static final class WarnRecorder {
    final List<String> warnings = new CopyOnWriteArrayList<>();
    final Logger logger = (Logger) Proxy.newProxyInstance(Logger.class.getClassLoader(),
        new Class<?>[] {Logger.class}, (proxy, method, args) -> {
          if (method.getDeclaringClass() == Object.class) {
            return switch (method.getName()) {
              case "equals" -> proxy == args[0];
              case "hashCode" -> System.identityHashCode(proxy);
              default -> "WarnRecorder";
            };
          }
          if (method.getName().equals("warn") && args != null && args[0] instanceof String format) {
            Object[] arguments = args.length == 2 && args[1] instanceof Object[] varargs
                ? varargs
                : Arrays.copyOfRange(args, 1, args.length);
            warnings.add(MessageFormatter.arrayFormat(format, arguments).getMessage());
          }
          if (method.getReturnType() == boolean.class) {
            return true;
          }
          if (method.getReturnType() == String.class) {
            return "recording";
          }
          return null;
        });

    long count(String code) {
      return warnings.stream().filter(line -> line.startsWith(code)).count();
    }
  }

  @BeforeEach
  void setUp() {
    previousService = JCustosServiceResolver.findJCustosAuditService();
    previousFlag = System.getProperty(JCustosEventBusFeatureFlag.PROPERTY);
    System.setProperty(JCustosEventBusFeatureFlag.PROPERTY, "true");
    auditStore = new InMemoryAuditEventStore();
    JCustosServiceResolver.setJCustosAuditService(
        new StoreBackedJCustosAuditService(auditStore, TENANT_A));
    bus = realBus();
    receivedBy = Map.of(TenantId.DEFAULT, new CopyOnWriteArrayList<>(),
        TENANT_A, new CopyOnWriteArrayList<>(), TENANT_B, new CopyOnWriteArrayList<>());
    receivedBy.forEach((tenant, received) -> bus.subscribe(JCustosEvent.class, event -> {
      if (tenant.equals(event.tenantId())) {
        received.add(event);
      }
    }));
  }

  @AfterEach
  void restoreGlobalState() {
    JCustosServiceResolver.setJCustosAuditService(previousService.orElse(null));
    if (previousFlag == null) {
      System.clearProperty(JCustosEventBusFeatureFlag.PROPERTY);
    } else {
      System.setProperty(JCustosEventBusFeatureFlag.PROPERTY, previousFlag);
    }
    AuditTenant.resetCurrentThread();
  }

  private static DefaultJCustosEventBus realBus() {
    AllowListProducerPolicy.Builder policy = AllowListProducerPolicy.builder();
    for (EventType type : MultiFactorEvents.eventTypes()) {
      policy.allow(PRODUCER, type);
    }
    PublishPipeline pipeline = new PublishPipeline(
        new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of("eventbus-1")),
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, PRODUCER, new InMemorySequenceStore(),
        new InMemoryReplayStore(), policy.build(),
        Duration.ofMinutes(5), () -> MultiFactorAuditSamples.T0);
    return new DefaultJCustosEventBus(pipeline);
  }

  private List<JCustosEvent> received(TenantId tenant) {
    return receivedBy.get(tenant);
  }

  private static <R extends MultiFactorAuditEvent> R sample(Class<R> type) {
    return MultiFactorAuditSamples.all().stream().filter(type::isInstance).map(type::cast)
        .findFirst().orElseThrow();
  }

  private static void publishInTenant(TenantId tenant, MultiFactorAuditEvent record) {
    AuditTenant.run(tenant, () -> JCustosServiceResolver.securityAuditService().publish(record));
  }

  // ---------------------------------------------------------------------------------------
  // a real producer: the security-key account service of tenant-b

  private static WebAuthnCredentialRecord key(InMemoryWebAuthnCredentialStore keys,
                                              UserHandle handle, int number) {
    byte[] id = ("bob-credential-" + number).getBytes(StandardCharsets.US_ASCII);
    byte[] publicKey = new byte[77];
    Arrays.fill(publicKey, (byte) number);
    return keys.add(new WebAuthnCredentialRecord(TENANT_B, BOB, RP_ID, new CredentialId(id),
        handle, publicKey, 0, Optional.empty(), Set.of(KeyTransport.USB), "packed",
        AttestationTrust.NONE, Optional.of(true), true, false, false, "key " + number,
        KeyStatus.ACTIVE, Instant.now().minusSeconds(60), Optional.empty(), 0L)).getOrThrow();
  }

  @Test
  @DisplayName("Test 1: a key removal of an account of tenant-b reaches the subscribers of"
      + " tenant-b only")
  void producerPathCarriesTheTenantOfTheAccount() {
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.installResolving(bus,
        MultiFactorTenantResolver.auditTenant());
    assertTrue(bridge.isMultiTenant());

    InMemoryWebAuthnCredentialStore keys = new InMemoryWebAuthnCredentialStore();
    InMemorySecurityKeyAccountStateStore states = new InMemorySecurityKeyAccountStateStore();
    UserHandle handle = states.createIfAbsent(SecurityKeyAccountState.initial(TENANT_B, BOB,
        RP_ID, UserHandle.random(new SecureRandom()))).getOrThrow().userHandle();
    WebAuthnCredentialRecord first = key(keys, handle, 1);
    key(keys, handle, 2);
    InMemoryAuthenticationAssuranceStore assurances = new InMemoryAuthenticationAssuranceStore();
    Instant now = Instant.now();
    assurances.recordProof(SESSION, TENANT_B, BOB, AuthenticationProof.deviceBoundKey(now, true),
        now).getOrThrow();
    // the default audit wiring: JCustosServiceResolver::securityAuditService, i.e. the bridge
    DefaultSecurityKeyAccountService accounts = new DefaultSecurityKeyAccountService(keys,
        states, SecurityKeyPolicyEvaluator.of(SecurityKeyPolicy.of(
            List.of(RoleSecurityKeyRule.optional(new RoleName("editor"))))),
        new InMemoryRoleAssignmentStore(), new StoreBackedStepUpService(assurances), RP_ID)
        .withHierarchy(NoopRoleHierarchy.INSTANCE);

    assertTrue(accounts.remove(TENANT_B, BOB, first.credentialId(), SESSION).isSuccess(),
        "the removal succeeds");

    assertEquals(1, received(TENANT_B).size(), "tenant-b receives its own event");
    SecurityKeyRemovedEvent event =
        assertInstanceOf(SecurityKeyRemovedEvent.class, received(TENANT_B).getFirst());
    assertEquals(TENANT_B, event.tenantId());
    assertEquals(BOB.value(), event.subjectId().value());
    assertEquals(List.of(), received(TENANT_A), "nothing reaches tenant-a");
    assertEquals(List.of(), received(TenantId.DEFAULT), "nothing reaches the DEFAULT stream");
    assertEquals(1, bridge.forwardedCount());
    assertEquals(0, bridge.unresolvedTenantDrops());
    assertEquals(Optional.empty(), AuditTenant.current(), "the producer closed its scope");
    assertTrue(auditStore.query(TENANT_A, AuditQuery.all()).stream()
        .anyMatch(envelope -> envelope.event() instanceof SecurityKeyRemoved),
        "the audit trail keeps the record");
  }

  @Test
  @DisplayName("Test 2: the critical subject mismatch and a failed key sign-in of tenant-b"
      + " reach tenant-b only")
  void criticalRecordsReachTheirOwnTenant() {
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.installResolving(bus,
        MultiFactorTenantResolver.auditTenant());

    publishInTenant(TENANT_B, sample(FederatedStepUpSubjectMismatch.class));
    publishInTenant(TENANT_B, sample(SecurityKeySignInFailed.class));

    List<JCustosEvent> ofB = received(TENANT_B);
    assertEquals(2, ofB.size());
    FederatedStepUpSubjectMismatchEvent mismatch =
        assertInstanceOf(FederatedStepUpSubjectMismatchEvent.class, ofB.get(0));
    assertEquals(JCustosEventSeverity.CRITICAL, mismatch.severity());
    assertEquals(TENANT_B, mismatch.tenantId());
    assertInstanceOf(SecurityKeySignInFailedEvent.class, ofB.get(1));
    assertEquals(List.of(), received(TENANT_A));
    assertEquals(List.of(), received(TenantId.DEFAULT));
    assertEquals(2, bridge.forwardedCount());
  }

  @Test
  @DisplayName("Test 3: a record without a tenant is not forwarded, counted, warned once per"
      + " type and kept in the audit trail")
  void unresolvedTenantIsDropped() {
    WarnRecorder warn = new WarnRecorder();
    JCustosAuditService trail = JCustosServiceResolver.securityAuditService();
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrapResolving(trail, bus,
        MultiFactorTenantResolver.auditTenant(), () -> true, warn.logger);
    JCustosServiceResolver.setJCustosAuditService(bridge);
    FederatedStepUpSubjectMismatch record = sample(FederatedStepUpSubjectMismatch.class);

    JCustosServiceResolver.securityAuditService().publish(record);
    JCustosServiceResolver.securityAuditService().publish(record);

    receivedBy.forEach((tenant, received) ->
        assertEquals(List.of(), received, "nothing reaches " + tenant.value()));
    assertEquals(2, bridge.unresolvedTenantDrops());
    assertEquals(0, bridge.forwardedCount());
    assertEquals(1, warn.count(MultiFactorAuditBusBridge.TENANT_UNRESOLVED_CODE),
        "one WARN per record type");
    String line = warn.warnings.getFirst();
    assertTrue(line.contains("FederatedStepUpSubjectMismatch"), line);
    assertFalse(line.contains("expectedSubject-1") || line.contains("presentedSubject-1")
        || line.contains("alice"), "no field values in the log: " + line);
    assertEquals(2, auditStore.query(TENANT_A, AuditQuery.all()).size(),
        "the audit trail keeps both records");
  }

  @Test
  @DisplayName("Test 3b: a resolver that throws or answers null is treated as unresolved")
  void failingResolverIsUnresolved() {
    WarnRecorder warn = new WarnRecorder();
    JCustosAuditService trail = JCustosServiceResolver.securityAuditService();
    MultiFactorAuditBusBridge throwing = MultiFactorAuditBusBridge.wrapResolving(trail, bus,
        record -> {
          throw new IllegalStateException("tenant directory down");
        }, () -> true, warn.logger);
    MultiFactorAuditBusBridge answeringNull = MultiFactorAuditBusBridge.wrapResolving(trail, bus,
        record -> null, () -> true, warn.logger);

    throwing.publish(sample(SecurityKeySignInFailed.class));
    answeringNull.publish(sample(SecurityKeySignInFailed.class));

    receivedBy.forEach((tenant, received) -> assertEquals(List.of(), received));
    assertEquals(1, throwing.unresolvedTenantDrops());
    assertEquals(1, answeringNull.unresolvedTenantDrops());
    assertFalse(warn.warnings.stream().anyMatch(line -> line.contains("tenant directory down")),
        "the resolver's message is not logged");
  }

  @Test
  @DisplayName("Test 4: a single-tenant bridge refuses a record raised for another tenant")
  void singleTenantBridgeRefusesAForeignTenant() {
    WarnRecorder warn = new WarnRecorder();
    JCustosAuditService trail = JCustosServiceResolver.securityAuditService();
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.wrap(trail, bus, TENANT_A,
        () -> true, warn.logger);
    JCustosServiceResolver.setJCustosAuditService(bridge);
    assertFalse(bridge.isMultiTenant());

    publishInTenant(TENANT_B, sample(FederatedStepUpSubjectMismatch.class));
    publishInTenant(TENANT_B, sample(FederatedStepUpSubjectMismatch.class));

    receivedBy.forEach((tenant, received) ->
        assertEquals(List.of(), received, "nothing reaches " + tenant.value()));
    assertEquals(2, bridge.tenantMismatchDrops());
    assertEquals(1, warn.count(MultiFactorAuditBusBridge.TENANT_MISMATCH_CODE));
    assertFalse(warn.warnings.getFirst().contains(TENANT_B.value()),
        "the foreign tenant id is not logged");

    // the single-tenant semantics stay: its own tenant and records without a scope go through
    publishInTenant(TENANT_A, sample(SecurityKeySignInFailed.class));
    JCustosServiceResolver.securityAuditService().publish(sample(SecurityKeySignInFailed.class));
    assertEquals(2, received(TENANT_A).size());
    assertEquals(2, bridge.forwardedCount());
  }

  @Test
  @DisplayName("install(bus, tenant) is a single-tenant bridge: same refusal for a foreign tenant")
  void installWithTenantIsSingleTenant() {
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.install(bus, TENANT_A);

    publishInTenant(TENANT_B, sample(SecurityKeySignInFailed.class));

    assertEquals(List.of(), received(TENANT_A), "tenant-a never sees the record of tenant-b");
    assertEquals(1, bridge.tenantMismatchDrops());
  }

  @Test
  @DisplayName("the single-service AuditEventBusListener refuses a multi-tenant bridge")
  void listenerRefusesAMultiTenantBridge() {
    MultiFactorAuditBusBridge bridge = MultiFactorAuditBusBridge.installResolving(bus,
        MultiFactorTenantResolver.auditTenant());

    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> new AuditEventBusListener(bridge));
    assertTrue(refused.getMessage().contains("resolving"), refused.getMessage());
    // the single-tenant bridge is still accepted
    new AuditEventBusListener(MultiFactorAuditBusBridge.wrap(bridge.delegate(), bus, TENANT_A));
  }

  @Test
  @DisplayName("installing again replaces the bridge, multi-tenant over single-tenant and back")
  void reinstallReplaces() {
    MultiFactorAuditBusBridge.install(bus, TENANT_A);
    MultiFactorAuditBusBridge multi = MultiFactorAuditBusBridge.installResolving(bus,
        MultiFactorTenantResolver.auditTenant());

    publishInTenant(TENANT_B, sample(SecurityKeySignInFailed.class));

    assertEquals(1, received(TENANT_B).size(), "forwarded exactly once, under tenant-b");
    assertEquals(1, multi.forwardedCount());
    assertInstanceOf(StoreBackedJCustosAuditService.class, multi.delegate(),
        "no bridge is stacked on a bridge");
  }
}
