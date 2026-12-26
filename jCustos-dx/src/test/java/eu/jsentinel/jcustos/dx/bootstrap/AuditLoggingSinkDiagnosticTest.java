/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB67 (CWE-778): the bootstrap reports a {@code LoggingAuditSink} whose logger
 * has {@code INFO} disabled as {@code audit/logging-sink-disabled} - ERROR in
 * STRICT without a store, WARNING otherwise and with {@code .storeBacked(...)}.
 * The WARN cases run in a forked JVM with
 * {@code -Dorg.slf4j.simpleLogger.log.eu.jsentinel.jcustos.audit=warn}, because
 * slf4j-simple reads its levels once per JVM; the INFO case runs in the test
 * JVM. Drives the real {@code applyAuditConfiguration}. No mocks.
 */
@DisplayName("audit/logging-sink-disabled (SB67)")
class AuditLoggingSinkDiagnosticTest {

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("audit logger on WARN: STRICT refuses the start, PRODUCTION warns, a store downgrades to WARNING")
  void warnLevelIsReported() throws Exception {
    String out = runForked("-Dorg.slf4j.simpleLogger.log.eu.jsentinel.jcustos.audit=warn");

    assertCase(out, "strict-logging", false, "audit/logging-sink-disabled:ERROR");
    assertCase(out, "production-logging", true, "audit/logging-sink-disabled:WARNING");
    assertCase(out, "strict-logging-store", true, "audit/logging-sink-disabled:WARNING");
    assertCase(out, "production-ringbuffer-only", true, "");
    assertCase(out, "strict-direct-default-composite", false, "audit/logging-sink-disabled:ERROR");
    assertCase(out, "strict-registered-default-composite", false,
        "audit/logging-sink-disabled:ERROR");
    assertCase(out, "strict-registered-default-composite-credential-events", false,
        "audit/logging-sink-disabled:ERROR");
    assertCase(out, "strict-registered-default-composite-credential-events-off", false,
        "audit/logging-sink-disabled:ERROR");
    // the sink itself warned through the framework logger as well
    assertTrue(out.contains("audit/logging-sink-disabled: INFO is disabled for logger"), out);
  }

  @Test
  @DisplayName("audit logger on INFO: no finding in any case")
  void infoLevelIsNotReported() {
    List<String> lines = AuditLoggingSinkDiagnosticMain.runAll();
    String out = String.join("\n", lines);

    assertCase(out, "strict-logging", true, "");
    assertCase(out, "production-logging", true, "");
    assertCase(out, "strict-logging-store", true, "");
    assertCase(out, "production-ringbuffer-only", true, "");
    assertCase(out, "strict-direct-default-composite", true, "");
    assertCase(out, "strict-registered-default-composite", true, "");
    assertCase(out, "strict-registered-default-composite-credential-events", true, "");
    assertCase(out, "strict-registered-default-composite-credential-events-off", true, "");
  }

  private static void assertCase(String out, String name, boolean started, String findings) {
    String expected = "CASE " + name + " started=" + started + " findings=" + findings;
    boolean found = out.lines().anyMatch(expected::equals);
    assertTrue(found, "expected line '" + expected + "' in:\n" + out);
  }

  private static String runForked(String... jvmArgs) throws Exception {
    Path java = Path.of(System.getProperty("java.home"), "bin", "java");
    List<String> command = new java.util.ArrayList<>();
    command.add(java.toString());
    command.addAll(List.of(jvmArgs));
    command.addAll(List.of("-cp", System.getProperty("java.class.path"),
        AuditLoggingSinkDiagnosticMain.class.getName()));
    Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
    byte[] output = process.getInputStream().readAllBytes();
    assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the forked JVM finishes");
    String text = new String(output, StandardCharsets.UTF_8);
    assertEquals(0, process.exitValue(), "exit code 0, output:\n" + text);
    return text;
  }
}
