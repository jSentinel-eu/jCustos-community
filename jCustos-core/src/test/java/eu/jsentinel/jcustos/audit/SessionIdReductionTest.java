/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.audit;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.LogoutScope;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.lang.reflect.Constructor;
import java.lang.reflect.RecordComponent;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL009 (JS-SEC-117, CWE-532, CWE-522): every audit record with a session component reduces a raw
 * session id to its {@link SessionRef} in its constructor, so the ring buffer, the audit store
 * and any other sink hold the reference even when an application's own producer passes the
 * servlet session id or a bearer token. Until 00.87.00 the six classic session records kept
 * what they were given, and the Javadoc of {@link LoginSucceeded} asked for the identifier
 * itself. Real records, sinks, service and store; the architecture check reflects on the real
 * classes of the sealed hierarchy. No mocks.
 */
@DisplayName("Session ids are reduced by the audit records themselves (SL009)")
class SessionIdReductionTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  /** A synthetic raw session id, shaped like a servlet session cookie. */
  private static final String RAW = "node0x3f9a1c7e2b4d5e6f708192a3b4c5d6e7";
  private static final String REF = SessionRef.of(RAW);

  /** Names a record component carrying a session must have. */
  private static final Set<String> SESSION_COMPONENTS = Set.of("sessionId", "sessionRef");

  private static List<Function<String, AuditEvent>> classicSessionRecords() {
    return List.of(
        id -> new LoginSucceeded(T0, "alice", "127.0.0.1", id),
        id -> new SessionCreated(T0, "alice", id),
        id -> new LogoutPerformed(T0, "alice", id, LogoutScope.CurrentSession),
        id -> new LogoutIncomplete(T0, "alice", id, LogoutScope.CurrentSession, 1),
        id -> new SessionExpired(T0, "alice", id, SessionExpired.REASON_IDLE_TIMEOUT),
        id -> new SessionInvalidated(T0, "alice", id, "Rotation"),
        id -> new SessionStale(T0, "alice", id, "/admin", 0L, 1L));
  }

  @TestFactory
  @DisplayName("each classic session record: raw id -> reference; reference and null unchanged")
  Stream<DynamicTest> classicRecordsReduce() {
    return classicSessionRecords().stream().map(factory -> {
      AuditEvent sample = factory.apply(null);
      return DynamicTest.dynamicTest(sample.getClass().getSimpleName(), () -> {
        String fromRaw = session(factory.apply(RAW));
        assertEquals(REF, fromRaw);
        assertTrue(SessionRef.isReference(fromRaw));
        assertSame(REF, session(factory.apply(REF)), "a reference is kept as it is");
        assertNull(session(factory.apply(null)));
      });
    });
  }

  @TestFactory
  @DisplayName("architecture: every AuditEvent record with a session component reduces it")
  Stream<DynamicTest> everySessionComponentIsReduced() {
    return AuditEventFieldsTest.allEvents().stream()
        .filter(event -> sessionComponent(event.getClass()) != null)
        .map(event -> DynamicTest.dynamicTest(event.getClass().getSimpleName(), () -> {
          AuditEvent rebuilt = withSession(event, RAW);
          String value = (String) sessionComponent(rebuilt.getClass()).getAccessor()
              .invoke(rebuilt);
          assertEquals(REF, value, rebuilt.getClass().getSimpleName()
              + " keeps a raw session id in its " + sessionComponent(rebuilt.getClass()).getName());
        }));
  }

  @Test
  @DisplayName("architecture: the fixture covers records with a session component at all")
  void fixtureHasSessionRecords() {
    long withSession = AuditEventFieldsTest.allEvents().stream()
        .filter(event -> sessionComponent(event.getClass()) != null).count();
    assertTrue(withSession >= classicSessionRecords().size(), "found " + withSession);
  }

  @Test
  @DisplayName("end to end: a raw id reaches ring buffer, store and line only as the same reference")
  void endToEnd() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    RingBufferAuditSink ring = new RingBufferAuditSink();
    CompositeAuditService composite = new CompositeAuditService(ring, new LoggingAuditSink(logger));
    InMemoryAuditEventStore store = new InMemoryAuditEventStore(10);
    StoreBackedJCustosAuditService stored = new StoreBackedJCustosAuditService(store);

    LoginSucceeded event = new LoginSucceeded(T0, "alice", "127.0.0.1", RAW);
    composite.publish(event);
    stored.publish(event);

    LoginSucceeded inRing = (LoginSucceeded) ring.query(AuditQuery.all()).getFirst();
    List<AuditEnvelope> envelopes = store.query(TenantId.DEFAULT, AuditQuery.all());
    LoginSucceeded inStore = (LoginSucceeded) envelopes.getFirst().event();
    String line = logger.firstMessage();

    assertEquals(REF, inRing.sessionId());
    assertEquals(REF, inStore.sessionId());
    assertTrue(line.contains(" sessionRef=" + REF), line);
    assertFalse(line.contains(RAW), line);
    assertFalse(inRing.toString().contains(RAW));
    assertFalse(inStore.toString().contains(RAW));
  }

  private static String session(AuditEvent event) {
    try {
      return (String) sessionComponent(event.getClass()).getAccessor().invoke(event);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  private static RecordComponent sessionComponent(Class<?> type) {
    if (!type.isRecord()) {
      return null;
    }
    for (RecordComponent component : type.getRecordComponents()) {
      if (component.getType() == String.class && SESSION_COMPONENTS.contains(component.getName())) {
        return component;
      }
    }
    return null;
  }

  /** The same record through its canonical constructor, with the session component replaced. */
  private static AuditEvent withSession(AuditEvent event, String session) throws Exception {
    RecordComponent[] components = event.getClass().getRecordComponents();
    Class<?>[] types = new Class<?>[components.length];
    Object[] values = new Object[components.length];
    RecordComponent target = sessionComponent(event.getClass());
    for (int i = 0; i < components.length; i++) {
      types[i] = components[i].getType();
      values[i] = components[i].getName().equals(target.getName())
          ? session
          : components[i].getAccessor().invoke(event);
    }
    Constructor<?> canonical = event.getClass().getDeclaredConstructor(types);
    canonical.setAccessible(true);
    return (AuditEvent) canonical.newInstance(values);
  }
}
