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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER33 (CWE-778, CWE-755): the shared guard of the core audit producers never throws, never
 * swallows a failure without a trace and never logs a value of the event.
 */
class SafeAuditPublisherTest {

  private static final Instant AT = Instant.parse("2026-12-22T10:00:00Z");
  private static final String USER = "alice-er33";
  private static final String ADDRESS = "203.0.113.7";

  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.setJCustosAuditService(null);
  }

  @Test
  @DisplayName("a throwing sink is reported once at WARN with event type and component, no payload")
  void throwingSinkIsLoggedWithoutPayload() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    SafeAuditPublisher publisher = new SafeAuditPublisher(SafeAuditPublisherTest.class, logger);

    boolean published = publisher.publish(AuditSinkFailureProbe.throwingSink(),
        new LoginFailed(AT, USER, ADDRESS, "credentials-rejected"));

    assertFalse(published);
    assertEquals(1, publisher.failures());
    String line = logger.firstMessage();
    assertEquals(Level.WARN, logger.levels.getFirst());
    assertTrue(line.startsWith(SafeAuditPublisher.SINK_FAILURE_CODE + ":"), line);
    assertTrue(line.contains(" LoginFailed event of SafeAuditPublisherTest "), line);
    assertTrue(line.contains("(1 failed publication(s) so far)"), line);
    assertTrue(line.endsWith(IllegalStateException.class.getName()), line);
    // ER33-D1: the message may echo the event, so it stays out of the line
    assertFalse(line.contains(AuditSinkFailureProbe.SINK_FAILURE_MESSAGE), line);
    assertFalse(line.contains(USER), line);
    assertFalse(line.contains(ADDRESS), line);
  }

  @Test
  @DisplayName("failures within the warning interval are counted, logged once")
  void warningIsRateLimited() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    SafeAuditPublisher publisher = new SafeAuditPublisher(SafeAuditPublisherTest.class, logger);
    JCustosAuditService sink = AuditSinkFailureProbe.throwingSink();

    for (int i = 0; i < 5; i++) {
      publisher.publish(sink, new LoginFailed(AT, USER, ADDRESS, "credentials-rejected"));
    }

    assertEquals(5, publisher.failures());
    assertEquals(1, publisher.warningsLogged());
    assertEquals(1, logger.messages.size(), logger.messages.toString());
  }

  @Test
  @DisplayName("once the warning interval has passed, the next failure is logged again with the count")
  void warningIsLoggedAgainAfterTheInterval() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    AtomicLong nanos = new AtomicLong(1_000L);
    SafeAuditPublisher publisher = new SafeAuditPublisher(
        SafeAuditPublisherTest.class, logger, nanos::get);
    JCustosAuditService sink = AuditSinkFailureProbe.throwingSink();
    LoginFailed event = new LoginFailed(AT, USER, ADDRESS, "credentials-rejected");

    publisher.publish(sink, event);
    nanos.addAndGet(SafeAuditPublisher.WARNING_INTERVAL.toNanos() - 1);
    publisher.publish(sink, event);
    assertEquals(1, logger.messages.size(), "one nanosecond short of the interval: " + logger.messages);
    nanos.addAndGet(1);
    publisher.publish(sink, event);

    assertEquals(3, publisher.failures());
    assertEquals(2, publisher.warningsLogged());
    assertEquals(2, logger.messages.size(), logger.messages.toString());
    assertTrue(logger.messages.get(1).contains("(3 failed publication(s) so far)"),
        logger.messages.get(1));
  }

  @Test
  @DisplayName("a working sink receives the event and nothing is logged")
  void workingSinkIsQuiet() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    SafeAuditPublisher publisher = new SafeAuditPublisher(SafeAuditPublisherTest.class, logger);
    List<AuditEvent> received = new ArrayList<>();
    JCustosAuditService sink = new JCustosAuditService() {
      @Override public void publish(AuditEvent event) { received.add(event); }
      @Override public List<AuditEvent> query(AuditQuery query) { return List.copyOf(received); }
    };
    LoginFailed event = new LoginFailed(AT, USER, ADDRESS, "credentials-rejected");

    assertTrue(publisher.publish(sink, event));

    assertEquals(List.of(event), received);
    assertEquals(0, publisher.failures());
    assertTrue(logger.messages.isEmpty(), logger.messages.toString());
  }

  @Test
  @DisplayName("an event that cannot be built is reported like a failing sink, the caller goes on")
  void unbuildableEventIsReported() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    SafeAuditPublisher publisher = new SafeAuditPublisher(SafeAuditPublisherTest.class, logger);
    List<AuditEvent> received = new ArrayList<>();
    JCustosAuditService sink = new JCustosAuditService() {
      @Override public void publish(AuditEvent event) { received.add(event); }
      @Override public List<AuditEvent> query(AuditQuery query) { return List.of(); }
    };

    // ApiKeyUsed rejects a blank key name in its constructor
    boolean published = publisher.publish(sink, () -> new ApiKeyUsed(AT, USER, " ", "hash"));

    assertFalse(published);
    assertTrue(received.isEmpty());
    String line = logger.firstMessage();
    assertTrue(line.contains(" " + SafeAuditPublisher.UNBUILT_EVENT_TYPE + " event of "), line);
    assertTrue(line.contains(IllegalArgumentException.class.getName()), line);
    assertFalse(line.contains(USER), line);
  }

  @Test
  @DisplayName("a null sink resolves the registered audit service on every call")
  void nullSinkResolvesTheRegisteredService() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    SafeAuditPublisher publisher = new SafeAuditPublisher(SafeAuditPublisherTest.class, logger);
    JCustosServiceResolver.setJCustosAuditService(AuditSinkFailureProbe.throwingSink());

    assertFalse(publisher.publish(null, new LoginFailed(AT, USER, ADDRESS, "credentials-rejected")));

    assertEquals(1, publisher.failures());
    assertTrue(logger.firstMessage().contains(" LoginFailed event "), logger.messages.toString());
  }

  @Test
  @DisplayName("a null event publishes nothing; null arguments of the constructors are rejected")
  void nulls() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    SafeAuditPublisher publisher = new SafeAuditPublisher(SafeAuditPublisherTest.class, logger);

    assertFalse(publisher.publish(AuditSinkFailureProbe.throwingSink(), (AuditEvent) null));
    assertFalse(publisher.publish(AuditSinkFailureProbe.throwingSink(), () -> null));
    assertEquals(0, publisher.failures());
    assertThrows(NullPointerException.class, () -> new SafeAuditPublisher(null));
    assertThrows(NullPointerException.class,
        () -> new SafeAuditPublisher(SafeAuditPublisherTest.class, null));
  }
}
