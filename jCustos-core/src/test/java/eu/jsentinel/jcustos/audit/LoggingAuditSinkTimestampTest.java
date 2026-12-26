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
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.time.Instant;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL006 (CWE-778, CWE-223): every audit line carries the event time as {@code ts=} - ISO-8601 in
 * UTC, exactly once, after the fields of the record and before {@code corr=}. Until 00.87.00 the
 * line had no time of its own, and slf4j-simple in its default configuration writes none, so the
 * durable audit channel of the demos recorded no time at all. Every permitted record - the
 * classic ones and the {@link MultiFactorAuditEvent} group - through a real
 * {@link LoggingAuditSink} and the recording SLF4J logger of the test tree. No mocks.
 */
@DisplayName("LoggingAuditSink - the event time on every line (SL006)")
class LoggingAuditSinkTimestampTest {

  private static final Instant FIXED = Instant.parse("2026-01-02T03:04:05Z");
  private static final String CORRELATION_ID = "corr-sl006";

  @TestFactory
  @DisplayName("every record: ts= exactly once, the event's own timestamp, before corr=")
  Stream<DynamicTest> everyRecordCarriesItsTimestamp() {
    return AuditEventFieldsTest.allEvents().stream().map(event -> DynamicTest.dynamicTest(
        event.getClass().getSimpleName(), () -> {
          String ts = " ts=" + event.timestamp().toString();
          String line;
          try (AuditCorrelation.Scope ignored = AuditCorrelation.open(CORRELATION_ID)) {
            line = log(event);
          }
          assertEquals(1, occurrences(line, " ts="), line);
          assertTrue(line.endsWith(ts + " corr=" + CORRELATION_ID), line);
          // the fields before ts= are where they were before 00.87.00
          assertEquals(expectedWithoutTimestamp(event) + " corr=" + CORRELATION_ID,
              line.replace(ts, ""), line);
        }));
  }

  @Test
  @DisplayName("a fixed instant appears verbatim; outside a request ts= is the last field")
  void fixedInstantOutsideARequest() {
    String line = log(new RoleAssigned(FIXED, "mallory", "ROLE_ADMIN", "mallory"));
    assertEquals("AUDIT type=RoleAssigned subject=mallory role=ROLE_ADMIN by=mallory"
        + " ts=2026-01-02T03:04:05Z", line);
  }

  @Test
  @DisplayName("a timestamp with fractional seconds keeps its precision")
  void fractionalSecondsAreKept() {
    Instant precise = Instant.parse("2026-01-02T03:04:05.123456789Z");
    String line = log(new AccessDenied(precise, "alice", "/admin", "MissingRole"));
    assertTrue(line.endsWith(" ts=2026-01-02T03:04:05.123456789Z"), line);
  }

  /** The line as it was before SL006: type, the record's scrubbed fields; no ts=, no corr=. */
  private static String expectedWithoutTimestamp(AuditEvent event) {
    StringBuilder sb = new StringBuilder("AUDIT type=").append(event.getClass().getSimpleName());
    AuditEventFields.of(event).fields().forEach((key, value) ->
        sb.append(' ').append(key).append('=').append(LogFieldScrubber.scrub(value)));
    return sb.toString();
  }

  private static int occurrences(String text, String token) {
    int count = 0;
    for (int at = text.indexOf(token); at >= 0; at = text.indexOf(token, at + 1)) {
      count++;
    }
    return count;
  }

  private static String log(AuditEvent event) {
    RecordingSlf4jLogger logger = new RecordingSlf4jLogger();
    new LoggingAuditSink(logger).accept(event);
    return logger.firstMessage();
  }
}
