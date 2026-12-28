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

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AuditEvent;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.audit.JCustosAuditService;
import eu.jsentinel.jcustos.audit.LoginFailed;
import eu.jsentinel.jcustos.audit.LoginSucceeded;
import eu.jsentinel.jcustos.audit.StoreBackedJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.events.api.EventMetadata;
import eu.jsentinel.jcustos.events.api.EventProducerId;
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
import eu.jsentinel.jcustos.events.types.LoginFailedEvent;
import eu.jsentinel.jcustos.events.types.LoginSucceededEvent;
import eu.jsentinel.jcustos.events.types.PermissionDeniedEvent;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB52 (CWE-668): the audit bridge assigns each bus event to the audit trail of
 * the event's own tenant — never to the trail of the tenant the one wired
 * service happens to be bound to. Real bus, real in-memory audit store, real
 * store-backed audit services; the logger is a JDK dynamic proxy that records
 * the WARN lines, no mock framework.
 */
@DisplayName("AuditEventBusListener — tenant separation (SB52)")
class AuditEventBusListenerTenantTest {

  private static final Instant T0 = Instant.parse("2026-12-02T10:00:00Z");
  private static final EventProducerId PRODUCER = EventProducerId.of("audit-bridge-test");
  private static final TenantId TENANT_A = TenantId.of("tenant-a");
  private static final TenantId TENANT_B = TenantId.of("tenant-b");
  private static final TenantId TENANT_C = TenantId.of("tenant-c");
  private static final String UNRESOLVED = "events/audit-tenant-unresolved";

  /** Records the format string and arguments of every WARN call. */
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
            StringBuilder line = new StringBuilder(format);
            for (int i = 1; i < args.length; i++) {
              line.append(" | ").append(args[i] instanceof Object[] varargs
                  ? List.of(varargs).toString() : String.valueOf(args[i]));
            }
            warnings.add(line.toString());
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

  private static DefaultJCustosEventBus realBus() {
    PublishPipeline pipeline = new PublishPipeline(
        new InMemoryKeyManagement(new Ed25519SignatureAlgorithm(), KeyId.of("eventbus-1")),
        new RecordReflectionCanonicalizer(), new CanonicalJsonPayloadCodec(),
        PayloadHashAlgorithm.SHA_256, PRODUCER, new InMemorySequenceStore(),
        new InMemoryReplayStore(),
        AllowListProducerPolicy.builder()
            .allow(PRODUCER, LoginSucceededEvent.TYPE)
            .allow(PRODUCER, LoginFailedEvent.TYPE)
            .allow(PRODUCER, PermissionDeniedEvent.TYPE)
            .build(),
        Duration.ofMinutes(5), () -> T0);
    return new DefaultJCustosEventBus(pipeline);
  }

  private static EventMetadata meta(TenantId tenant, String subject) {
    return EventMetadata.create(tenant, SubjectId.of(subject), T0, JCustosEventSeverity.INFO);
  }

  /** Publishes a login success, a login failure and a permission denial of one tenant. */
  private static void publishThree(DefaultJCustosEventBus bus, TenantId tenant) {
    String user = "user-of-" + tenant.value();
    bus.publish(new LoginSucceededEvent(meta(tenant, user), "password"));
    bus.publish(new LoginFailedEvent(meta(tenant, "ceo-of-" + tenant.value()), "bad-credentials"));
    bus.publish(new PermissionDeniedEvent(meta(tenant, user), "payroll:read"));
  }

  private static List<String> subjects(JCustosAuditService service) {
    return service.query(AuditQuery.all()).stream()
        .map(AuditEventBusListenerTenantTest::subjectOf)
        .toList();
  }

  private static String subjectOf(AuditEvent event) {
    return switch (event) {
      case LoginSucceeded e -> e.username();
      case LoginFailed e -> e.username();
      case AccessDenied e -> e.subjectId();
      default -> event.toString();
    };
  }

  private static void assertOnlyTenant(JCustosAuditService service, TenantId tenant) {
    List<String> subjects = subjects(service);
    assertEquals(List.of("user-of-" + tenant.value(), "ceo-of-" + tenant.value(),
        "user-of-" + tenant.value()), subjects,
        "the trail of " + tenant.value() + " must hold exactly its own three events");
  }

  @Test
  @DisplayName("resolving(...) records every event in the trail of its own tenant")
  void resolverSeparatesTenants() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    JCustosAuditService serviceA = new StoreBackedJCustosAuditService(store, TENANT_A);
    JCustosAuditService serviceB = new StoreBackedJCustosAuditService(store, TENANT_B);
    Map<TenantId, JCustosAuditService> auditByTenant = Map.of(TENANT_A, serviceA, TENANT_B, serviceB);
    DefaultJCustosEventBus bus = realBus();
    AuditEventBusListener listener = AuditEventBusListener
        .resolving(tenant -> Optional.ofNullable(auditByTenant.get(tenant)));
    listener.subscribeTo(bus);

    publishThree(bus, TENANT_A);
    publishThree(bus, TENANT_B);

    assertOnlyTenant(serviceA, TENANT_A);
    assertOnlyTenant(serviceB, TENANT_B);
    assertEquals(0, listener.unresolvedTenantDrops());
  }

  @Test
  @DisplayName("an unresolved tenant is dropped and counted, never recorded elsewhere, and warned once")
  void unresolvedTenantIsDroppedNotRedirected() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    JCustosAuditService serviceA = new StoreBackedJCustosAuditService(store, TENANT_A);
    JCustosAuditService serviceB = new StoreBackedJCustosAuditService(store, TENANT_B);
    JCustosAuditService serviceC = new StoreBackedJCustosAuditService(store, TENANT_C);
    JCustosAuditService serviceDefault = new StoreBackedJCustosAuditService(store);
    Map<TenantId, JCustosAuditService> auditByTenant = Map.of(TENANT_A, serviceA, TENANT_B, serviceB);
    WarnRecorder warn = new WarnRecorder();
    DefaultJCustosEventBus bus = realBus();
    AuditEventBusListener listener = AuditEventBusListener.resolving(
        tenant -> Optional.ofNullable(auditByTenant.get(tenant)), new AuditEventMapper(), warn.logger);
    listener.subscribeTo(bus);

    bus.publish(new LoginFailedEvent(meta(TENANT_C, "carol-of-tenant-c"), "bad-credentials"));

    assertTrue(subjects(serviceA).isEmpty());
    assertTrue(subjects(serviceB).isEmpty());
    assertTrue(subjects(serviceC).isEmpty());
    assertTrue(subjects(serviceDefault).isEmpty());
    assertEquals(1, listener.unresolvedTenantDrops());
    assertEquals(1, warn.count(UNRESOLVED));
    String line = warn.warnings.get(0);
    assertTrue(line.contains("tenant-c") && line.contains("LoginFailed"), line);
    assertFalse(line.contains("carol-of-tenant-c"), "no event field values in the WARN: " + line);

    bus.publish(new LoginFailedEvent(meta(TENANT_C, "carol-of-tenant-c"), "bad-credentials"));

    assertEquals(2, listener.unresolvedTenantDrops());
    assertEquals(1, warn.count(UNRESOLVED), "the WARN is emitted once per tenant");
  }

  @Test
  @DisplayName("the set of reported tenants is bounded; beyond it unresolved events are only counted")
  void reportedTenantsAreBounded() {
    WarnRecorder warn = new WarnRecorder();
    AuditEventBusListener listener = AuditEventBusListener.resolving(
        tenant -> Optional.empty(), new AuditEventMapper(), warn.logger);
    int tenants = AuditEventBusListener.MAX_REPORTED_TENANTS + 10;
    for (int i = 0; i < tenants; i++) {
      listener.onJCustosEvent(new LoginSucceededEvent(
          meta(TenantId.of("tenant-" + i), "someone"), "password"));
    }
    assertEquals(tenants, listener.unresolvedTenantDrops());
    assertEquals(AuditEventBusListener.MAX_REPORTED_TENANTS, warn.count(UNRESOLVED));
  }

  @Test
  @DisplayName("forTenant(...): one listener per tenant keeps every trail to its own events")
  void forTenantKeepsTrailsApart() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    JCustosAuditService serviceA = new StoreBackedJCustosAuditService(store, TENANT_A);
    JCustosAuditService serviceB = new StoreBackedJCustosAuditService(store, TENANT_B);
    DefaultJCustosEventBus bus = realBus();
    AuditEventBusListener listenerA = AuditEventBusListener.forTenant(TENANT_A, serviceA);
    AuditEventBusListener listenerB = AuditEventBusListener.forTenant(TENANT_B, serviceB);
    listenerA.subscribeTo(bus);
    listenerB.subscribeTo(bus);

    publishThree(bus, TENANT_A);
    publishThree(bus, TENANT_B);

    assertOnlyTenant(serviceA, TENANT_A);
    assertOnlyTenant(serviceB, TENANT_B);
    assertEquals(0, listenerA.unresolvedTenantDrops(), "foreign tenants are ignored, not counted");
    assertEquals(0, listenerB.unresolvedTenantDrops(), "foreign tenants are ignored, not counted");
  }

  @Test
  @DisplayName("single-service constructor audits only DEFAULT and drops, counts and warns on others")
  void singleServiceAuditsOnlyDefault() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    JCustosAuditService serviceDefault = new StoreBackedJCustosAuditService(store);
    JCustosAuditService serviceB = new StoreBackedJCustosAuditService(store, TENANT_B);
    WarnRecorder warn = new WarnRecorder();
    DefaultJCustosEventBus bus = realBus();
    AuditEventBusListener listener = AuditEventBusListener.singleService(serviceDefault, warn.logger);
    listener.subscribeTo(bus);

    bus.publish(new LoginSucceededEvent(meta(TenantId.DEFAULT, "alice"), "password"));
    bus.publish(new LoginSucceededEvent(meta(TENANT_B, "bob-of-tenant-b"), "password"));

    assertEquals(List.of("alice"), subjects(serviceDefault));
    assertTrue(subjects(serviceB).isEmpty(), "the listener must not write a tenant-b trail either");
    assertEquals(1, listener.unresolvedTenantDrops());
    assertEquals(1, warn.count(UNRESOLVED));
    assertTrue(warn.warnings.get(0).contains("resolving(...) or forTenant(...)"),
        warn.warnings.get(0));
  }

  @Test
  @DisplayName("public single-service constructor: the PoC wiring no longer leaks tenant-b into tenant-a")
  void singleServiceBoundToTenantAuditsOnlyThatTenant() {
    InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    JCustosAuditService serviceA = new StoreBackedJCustosAuditService(store, TENANT_A);
    JCustosAuditService serviceB = new StoreBackedJCustosAuditService(store, TENANT_B);
    DefaultJCustosEventBus bus = realBus();
    AuditEventBusListener listener = new AuditEventBusListener(serviceA);
    listener.subscribeTo(bus);

    publishThree(bus, TENANT_B);
    bus.publish(new LoginSucceededEvent(meta(TenantId.DEFAULT, "alice"), "password"));
    publishThree(bus, TENANT_A);

    assertOnlyTenant(serviceA, TENANT_A);
    assertTrue(subjects(serviceB).isEmpty());
    assertEquals(4, listener.unresolvedTenantDrops());
  }

  @Test
  @DisplayName("a throwing resolver is isolated; the next listener still receives the event")
  void throwingResolverIsIsolated() {
    WarnRecorder warn = new WarnRecorder();
    DefaultJCustosEventBus bus = realBus();
    AuditEventBusListener throwing = AuditEventBusListener.resolving(tenant -> {
      throw new IllegalStateException("resolver down for " + tenant.value());
    }, new AuditEventMapper(), warn.logger);
    throwing.subscribeTo(bus);
    List<JCustosEvent> received = new CopyOnWriteArrayList<>();
    bus.subscribe(JCustosEvent.class, received::add);

    LoginSucceededEvent event = new LoginSucceededEvent(meta(TENANT_A, "alice"), "password");
    assertDoesNotThrow(() -> bus.publish(event));

    assertEquals(List.of(event), received);
    assertEquals(1, warn.count("events/audit-resolver-failed"));
    assertFalse(warn.warnings.get(0).contains("resolver down"),
        "the resolver's exception message is not logged: " + warn.warnings.get(0));
    assertEquals(0, throwing.unresolvedTenantDrops());
  }

  @Test
  @DisplayName("ER58 (CWE-117): the WARN line about a throwing audit sink stays one line")
  void throwingSinkLogsOneLine() {
    WarnRecorder warn = new WarnRecorder();
    JCustosAuditService throwing = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        throw new IllegalStateException("sink a\r\nFORGED level=INFO");
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    };
    AuditEventBusListener listener = AuditEventBusListener.resolving(
        tenant -> Optional.of(throwing), new AuditEventMapper(), warn.logger);

    assertDoesNotThrow(() -> listener.onJCustosEvent(
        new LoginSucceededEvent(meta(TENANT_A, "alice"), "password")));

    assertEquals(1, warn.count("events/audit-sink-failed"));
    String line = warn.warnings.get(0);
    assertFalse(line.contains("\r") || line.contains("\n"), "raw CR/LF left in: " + line);
    // SC065: not even the scrubbed message - it may quote the event the sink was given
    assertFalse(line.contains("FORGED"), "the sink's exception message is not logged: " + line);
    assertTrue(line.contains("IllegalStateException"), line);
  }

  @Test
  @DisplayName("SC065 (CWE-532, CWE-779): a failing audit service under 1000 events logs one"
      + " line without message, user name or stack trace")
  void throwingSinkIsThrottledAndCarriesNoMessage() {
    WarnRecorder warn = new WarnRecorder();
    String message = "Duplicate entry 'alice\n[main] INFO FORGED - login succeeded for admin'"
        + " secret=s3cr3t";
    List<Object> throwables = new CopyOnWriteArrayList<>();
    JCustosAuditService throwing = new JCustosAuditService() {
      @Override
      public void publish(AuditEvent event) {
        throw new IllegalStateException(message);
      }

      @Override
      public List<AuditEvent> query(AuditQuery query) {
        return List.of();
      }
    };
    Logger capturing = (Logger) Proxy.newProxyInstance(Logger.class.getClassLoader(),
        new Class<?>[] {Logger.class}, (proxy, method, args) -> {
          if (method.getName().equals("warn") && args != null) {
            for (Object arg : args) {
              if (arg instanceof Throwable
                  || (arg instanceof Object[] varargs
                      && List.of(varargs).stream().anyMatch(Throwable.class::isInstance))) {
                throwables.add(arg);
              }
            }
          }
          return method.invoke(warn.logger, args);
        });
    AuditEventBusListener listener = AuditEventBusListener.resolving(
        tenant -> Optional.of(throwing), new AuditEventMapper(), capturing);

    for (int i = 0; i < 1000; i++) {
      assertDoesNotThrow(() -> listener.onJCustosEvent(new LoginSucceededEvent(
          meta(TENANT_A, "alice\n[main] INFO FORGED - login succeeded for admin"), "password")));
    }

    assertEquals(1, warn.count("events/audit-sink-failed"), String.valueOf(warn.warnings));
    String line = warn.warnings.get(0);
    assertFalse(line.contains("s3cr3t"), line);
    assertFalse(line.contains("FORGED"), line);
    assertFalse(line.contains("alice"), line);
    assertTrue(line.contains("IllegalStateException"), line);
    assertTrue(throwables.isEmpty(), "no Throwable is handed to the logger: " + throwables);
  }
}
