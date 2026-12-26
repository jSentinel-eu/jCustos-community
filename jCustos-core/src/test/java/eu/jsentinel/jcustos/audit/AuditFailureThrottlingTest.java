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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.event.Level;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL003 (CWE-779, CWE-778, CWE-117): a failing audit store or sink is counted and reported at
 * most once per interval, without the exception message and without a stack trace.
 */
@DisplayName("SL003 — audit store and sink failures are counted and throttled")
class AuditFailureThrottlingTest {

  private static final Instant T0 = Instant.parse("2026-12-26T10:00:00Z");
  private static final int EVENTS = 1_000;
  /** A user name that forges a second audit line when a store echoes it in its message. */
  private static final String FORGED_NAME =
      "mallory\r\nAUDIT type=RoleAssigned subject=mallory role=ROLE_ADMIN by=root";
  private static final long ONE_MINUTE_NANOS = Duration.ofMinutes(1).toNanos();

  @Test
  @DisplayName("store-backed service: 1000 lost events give one WARN line, a count of 1000, no echo")
  void storeFailuresAreThrottled() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    AtomicLong now = new AtomicLong(1L);
    StoreBackedJCustosAuditService service = new StoreBackedJCustosAuditService(
        new EchoingStore(), TenantId.DEFAULT, logger, now::get);

    publishLoginFailures(service::publish);

    assertEquals(EVENTS, service.failureCount());
    assertEquals(1, logger.messages.size(), "one line per interval, not one per event");
    assertEquals(Level.WARN, logger.levels.getFirst());
    assertClean(logger);

    now.addAndGet(ONE_MINUTE_NANOS);
    service.publish(new LoginFailed(T0, "bob", "198.51.100.7", "bad-credentials"));

    assertEquals(2, logger.messages.size());
    assertTrue(logger.messages.get(1).contains("(" + (EVENTS + 1) + " event(s) not persisted"),
        logger.messages.get(1));
    assertEquals(EVENTS + 1, service.failureCount());
  }

  @Test
  @DisplayName("composite service: a throwing extra sink is throttled, the ring buffer keeps every event")
  void compositeSinkFailuresAreThrottled() {
    AtomicLong now = new AtomicLong(1L);
    RingBufferAuditSink ring = new RingBufferAuditSink(EVENTS + 10);
    EchoingSink failing = new EchoingSink();
    CompositeAuditService service = new CompositeAuditService(now::get, ring, failing);

    List<String> captured = sinkFailureLinesOf(() -> publishLoginFailures(service::publish));

    assertEquals(EVENTS, service.failureCount());
    assertEquals(EVENTS, ring.query(AuditQuery.all()).size(), "the ring buffer still gets every event");
    assertEquals(1, captured.size(), "one line per interval and sink: " + captured);
    String line = captured.getFirst();
    assertTrue(line.contains(SafeAuditPublisher.SINK_FAILURE_CODE), line);
    assertTrue(line.contains(EchoingSink.class.getName()), line);
    assertTrue(line.contains(IllegalStateException.class.getName()), line);
    assertFalse(line.contains("cannot write"), line);
    assertFalse(line.contains("mallory"), line);
    assertFalse(line.contains("\n") || line.contains("\r"), line);
  }

  @Test
  @DisplayName("logging sink: a throwing audit logger gives one WARN line and a count of 1000")
  void loggingSinkFailuresAreThrottled() {
    Logger throwing = throwingInfoLogger();
    LoggingAuditSink sink = new LoggingAuditSink(throwing,
        Clock.fixed(T0, ZoneOffset.UTC));

    List<String> captured = sinkFailureLinesOf(() -> publishLoginFailures(sink::accept));

    assertEquals(EVENTS, sink.failureCount());
    assertEquals(1, captured.size(), "one line per interval: " + captured);
    String line = captured.getFirst();
    assertTrue(line.contains(SafeAuditPublisher.SINK_FAILURE_CODE), line);
    assertTrue(line.contains("(1 line(s) dropped so far"), line);
    assertFalse(line.contains("logger refused"), line);
    assertFalse(line.contains("mallory"), line);
  }

  // ── helpers ──────────────────────────────────────────────────────────────

  /**
   * Runs the action with System.err captured (slf4j-simple writes there) and returns the
   * {@value SafeAuditPublisher#SINK_FAILURE_CODE} lines it produced.
   */
  private static List<String> sinkFailureLinesOf(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    String all = captured.toString(StandardCharsets.UTF_8);
    // a forged line would show up as an extra line carrying the fake AUDIT record
    assertFalse(all.contains("AUDIT type=RoleAssigned"), all);
    return all.lines().filter(line -> line.contains(SafeAuditPublisher.SINK_FAILURE_CODE)).toList();
  }

  private static void publishLoginFailures(java.util.function.Consumer<AuditEvent> target) {
    for (int i = 0; i < EVENTS; i++) {
      String name = i == EVENTS / 2 ? FORGED_NAME : "user-" + i;
      target.accept(new LoginFailed(T0, name, "203.0.113.9", "bad-credentials"));
    }
  }

  private static void assertClean(RecordingSlf4jLogger logger) {
    for (int i = 0; i < logger.messages.size(); i++) {
      String line = logger.messages.get(i);
      assertTrue(line.startsWith(StoreBackedJCustosAuditService.STORE_APPEND_FAILURE_CODE + ":"),
          line);
      assertTrue(line.contains(IllegalStateException.class.getName()), line);
      assertFalse(line.contains("\n") || line.contains("\r"), "no line break: " + line);
      assertFalse(line.contains("mallory"), "no user name: " + line);
      assertFalse(line.contains("user-"), "no user name: " + line);
      assertFalse(line.contains("cannot write"), "no exception message: " + line);
      assertNull(logger.throwables.get(i), "no throwable, so no stack trace");
    }
  }

  /** A Logger whose info methods throw; every other call returns a neutral value. */
  private static Logger throwingInfoLogger() {
    return (Logger) Proxy.newProxyInstance(Logger.class.getClassLoader(),
        new Class<?>[]{Logger.class}, (proxy, method, args) -> {
          String name = method.getName();
          if (name.equals("info")) {
            throw new IllegalStateException("logger refused " + (args == null ? "" : args[0]));
          }
          if (name.equals("getName")) {
            return "throwing-audit";
          }
          if (method.getReturnType() == boolean.class) {
            return true;
          }
          return null;
        });
  }

  /** A real store that cannot write and echoes the event in its message, as persistence errors do. */
  private static final class EchoingStore implements AuditEventStore {
    @Override public AuditEnvelope append(TenantId tenant, AuditEvent event) {
      throw new IllegalStateException("cannot write " + event);
    }
    @Override public List<AuditEnvelope> query(TenantId tenant, AuditQuery query) {
      return List.of();
    }
    @Override public int purgeOlderThan(Instant cutoff) {
      return 0;
    }
  }

  /** A real sink that cannot deliver and echoes the event in its message. */
  private static final class EchoingSink implements AuditSink {
    @Override public void accept(AuditEvent event) {
      throw new IllegalStateException("cannot write " + event);
    }
  }
}
