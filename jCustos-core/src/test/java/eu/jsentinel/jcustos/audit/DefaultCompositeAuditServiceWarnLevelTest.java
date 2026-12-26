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

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB67 (CWE-778) under the real logging backend: a forked JVM runs
 * {@link DefaultCompositeAuditService} with slf4j-simple, once with the default
 * level and once with {@code org.slf4j.simpleLogger.defaultLogLevel=warn}. With
 * the WARN threshold the audit line is gone; until 00.85.00 nothing said so.
 * The slf4j-simple level is read once per JVM, hence the fork. No mocks.
 */
@DisplayName("DefaultCompositeAuditService under a WARN threshold (SB67)")
class DefaultCompositeAuditServiceWarnLevelTest {

  @Test
  @DisplayName("root level WARN: the framework warns, the ring buffer keeps the event, isLoggingEffective() is false")
  void warnThresholdIsReported() throws Exception {
    String out = runForked("-Dorg.slf4j.simpleLogger.defaultLogLevel=warn");

    assertTrue(out.contains("audit/logging-sink-disabled"), out);
    assertTrue(out.contains("RESULT loggingEffective=false ringBuffer=1 suppressed=1"), out);
    assertFalse(out.contains("AUDIT type=RoleAssigned"), out);
  }

  @Test
  @DisplayName("default level INFO: the audit line is written and nothing is reported")
  void infoLevelWritesTheLine() throws Exception {
    String out = runForked();

    assertTrue(out.contains("AUDIT type=RoleAssigned subject=mallory"), out);
    assertTrue(out.contains("RESULT loggingEffective=true ringBuffer=1 suppressed=0"), out);
    assertFalse(out.contains("audit/logging-sink-disabled"), out);
  }

  @Test
  @DisplayName("SL006: slf4j-simple in its default configuration writes no time, the line carries ts= itself")
  void defaultBackendLineCarriesTheEventTime() throws Exception {
    String out = runForked();

    String auditLine = out.lines().filter(line -> line.contains("AUDIT type=RoleAssigned"))
        .findFirst().orElseThrow(() -> new AssertionError(out));
    assertTrue(auditLine.endsWith(" ts=" + DefaultCompositeAuditServiceWarnLevelMain.EVENT_TIME),
        auditLine);
    // the backend itself adds no date: the line starts with the thread name
    assertTrue(auditLine.startsWith("[main] INFO"), auditLine);
  }

  private static String runForked(String... jvmArgs) throws Exception {
    Path java = Path.of(System.getProperty("java.home"), "bin", "java");
    List<String> command = new ArrayList<>();
    command.add(java.toString());
    command.addAll(List.of(jvmArgs));
    command.addAll(List.of("-cp", System.getProperty("java.class.path"),
        DefaultCompositeAuditServiceWarnLevelMain.class.getName()));
    Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
    byte[] output = process.getInputStream().readAllBytes();
    assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the forked JVM finishes");
    String text = new String(output, StandardCharsets.UTF_8);
    assertEquals(0, process.exitValue(), "exit code 0, output:\n" + text);
    return text;
  }
}
