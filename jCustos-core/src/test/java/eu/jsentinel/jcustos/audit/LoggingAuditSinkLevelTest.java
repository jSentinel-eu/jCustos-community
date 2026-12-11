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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB67 (CWE-778): {@link LoggingAuditSink} notices when {@code INFO} is off for
 * its logger. Without the check a {@code WARN} threshold dropped every audit
 * line silently. Real SLF4J loggers only: {@link RecordingSlf4jLogger} with a
 * level switch as the audit logger, slf4j-simple on {@code System.err} for the
 * framework warning. No mocks, no sleeps - the throttle runs on a settable clock.
 */
@DisplayName("LoggingAuditSink - INFO level check (SB67)")
class LoggingAuditSinkLevelTest {

  private static final Instant T0 = Instant.parse("2026-12-11T10:00:00Z");
  private static final String DISABLED = "audit/logging-sink-disabled";
  private static final String ENABLED = "audit/logging-sink-enabled";

  @Test
  @DisplayName("INFO off at construction: one warning, the event is counted and not written")
  void infoOffAtConstruction() {
    RecordingSlf4jLogger audit = infoOff();
    SettableClock clock = new SettableClock(T0);

    String err = captureStdErr(() -> {
      LoggingAuditSink sink = new LoggingAuditSink(audit, clock);
      sink.accept(roleAssigned());

      assertFalse(sink.isEffective());
      assertEquals(1L, sink.suppressedEvents());
    });

    assertTrue(audit.messages.isEmpty(), "no line reaches the audit logger: " + audit.messages);
    assertEquals(1, occurrences(err, DISABLED), "exactly one warning (from the constructor): " + err);
    assertTrue(err.contains("WARN"), "the warning is logged at WARN: " + err);
    assertTrue(err.contains("'" + LoggingAuditSink.AUDIT_LOGGER_NAME + "'"),
        "the warning names the audit logger: " + err);
  }

  @Test
  @DisplayName("throttle: 1000 events within a minute give one warning, 61 s later a second one with the count")
  void warningIsThrottledToOncePerMinute() {
    RecordingSlf4jLogger audit = infoOff();
    SettableClock clock = new SettableClock(T0);
    LoggingAuditSink[] holder = new LoggingAuditSink[1];

    String first = captureStdErr(() -> {
      holder[0] = new LoggingAuditSink(audit, clock);
      for (int i = 0; i < 1000; i++) {
        holder[0].accept(roleAssigned());
      }
    });
    assertEquals(1, occurrences(first, DISABLED), first);
    assertEquals(1000L, holder[0].suppressedEvents());

    clock.set(T0.plus(Duration.ofSeconds(61)));
    String second = captureStdErr(() -> holder[0].accept(roleAssigned()));
    assertEquals(1, occurrences(second, DISABLED), second);
    assertTrue(second.contains("1001 event(s) suppressed so far"), second);
    assertEquals(1001L, holder[0].suppressedEvents());
    assertTrue(audit.messages.isEmpty(), audit.messages.toString());
  }

  @Test
  @DisplayName("INFO comes back: the audit line is written and the gap is recorded once in the audit stream")
  void levelChangeAtRunTimeRecordsTheGap() {
    RecordingSlf4jLogger audit = infoOff();
    SettableClock clock = new SettableClock(T0);
    LoggingAuditSink[] holder = new LoggingAuditSink[1];
    captureStdErr(() -> {
      holder[0] = new LoggingAuditSink(audit, clock);
      for (int i = 0; i < 5; i++) {
        holder[0].accept(roleAssigned());
      }
    });
    LoggingAuditSink sink = holder[0];

    audit.infoEnabled = true;
    String err = captureStdErr(() -> {
      sink.accept(roleAssigned());
      sink.accept(roleAssigned());
    });

    assertTrue(sink.isEffective());
    assertEquals(5L, sink.suppressedEvents(), "the counter is not reset");
    assertEquals(3, audit.messages.size(), audit.messages.toString());
    assertTrue(audit.messages.get(0).startsWith(ENABLED), audit.messages.toString());
    assertTrue(audit.messages.get(0).contains("5 audit event(s) were not written"),
        audit.messages.get(0));
    assertEquals(Level.WARN, audit.levels.get(0));
    assertEquals(1, audit.messages.stream().filter(m -> m.startsWith(ENABLED)).count(),
        "the gap is recorded exactly once");
    assertTrue(audit.messages.get(1).startsWith("AUDIT type=RoleAssigned"), audit.messages.toString());
    assertTrue(audit.messages.get(2).startsWith("AUDIT type=RoleAssigned"), audit.messages.toString());
    assertEquals(0, occurrences(err, DISABLED), err);

    // switched off again: warned at once, not held back by the earlier warning
    audit.infoEnabled = false;
    String again = captureStdErr(() -> sink.accept(roleAssigned()));
    assertEquals(1, occurrences(again, DISABLED), again);
    assertTrue(again.contains("6 event(s) suppressed so far"), again);
  }

  @Test
  @DisplayName("INFO on: the line is written, no warning, effective, nothing suppressed")
  void infoOnWritesWithoutWarning() {
    RecordingSlf4jLogger audit = new RecordingSlf4jLogger(LoggingAuditSink.AUDIT_LOGGER_NAME);
    LoggingAuditSink[] holder = new LoggingAuditSink[1];

    String err = captureStdErr(() -> {
      holder[0] = new LoggingAuditSink(audit, new SettableClock(T0));
      holder[0].accept(roleAssigned());
    });

    assertTrue(audit.firstMessage().startsWith("AUDIT type=RoleAssigned subject=mallory"),
        audit.messages.toString());
    assertEquals(List.of(Level.INFO), audit.levels);
    assertTrue(holder[0].isEffective());
    assertEquals(0L, holder[0].suppressedEvents());
    assertEquals(0, occurrences(err, DISABLED), err);
    assertEquals(0, occurrences(err, ENABLED), err);
  }

  private static RecordingSlf4jLogger infoOff() {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger(LoggingAuditSink.AUDIT_LOGGER_NAME);
    logger.infoEnabled = false;
    return logger;
  }

  private static RoleAssigned roleAssigned() {
    return new RoleAssigned(T0, "mallory", "ROLE_ADMIN", "mallory");
  }

  private static int occurrences(String text, String needle) {
    Matcher m = Pattern.compile(Pattern.quote(needle)).matcher(text);
    int count = 0;
    while (m.find()) count++;
    return count;
  }

  /** slf4j-simple writes to the System.err current at log time. */
  private static String captureStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return buffer.toString(StandardCharsets.UTF_8);
  }

  /** A real {@link Clock} whose instant the test moves forward. */
  private static final class SettableClock extends Clock {
    private volatile Instant now;

    SettableClock(Instant now) {
      this.now = now;
    }

    void set(Instant at) {
      this.now = at;
    }

    @Override
    public Instant instant() {
      return now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }
  }
}
