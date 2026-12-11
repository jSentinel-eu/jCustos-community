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
package eu.jsentinel.jcustos.dx.standalone.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB67 (CWE-778), acceptance step 7: the shipped standalone adapter refuses a
 * {@code STRICT} start when the audit logger {@code eu.jsentinel.jcustos.audit}
 * is below {@code INFO} and no store-backed audit is configured. The WARN case
 * runs {@link StandaloneSecurity#bootstrap()} in a forked JVM with
 * {@code -Dorg.slf4j.simpleLogger.log.eu.jsentinel.jcustos.audit=warn}, because
 * slf4j-simple reads its levels once per JVM; the INFO case runs in the test JVM.
 * No mocks.
 */
@DisplayName("StandaloneSecurity.bootstrap() STRICT - audit logger below INFO (SB67)")
class StandaloneAuditLoggingSinkStrictTest {

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @Test
  @DisplayName("audit logger on WARN: STRICT refuses the start, a store downgrades to WARNING")
  void warnLevelRefusesStrictStart() throws Exception {
    String out = runForked("-Dorg.slf4j.simpleLogger.log.eu.jsentinel.jcustos.audit=warn");

    assertCase(out, "standalone-strict-logging", false, "audit/logging-sink-disabled:ERROR");
    assertCase(out, "standalone-strict-logging-store", true, "audit/logging-sink-disabled:WARNING");
  }

  @Test
  @DisplayName("audit logger on INFO: STRICT starts without the finding")
  void infoLevelStartsStrict() {
    String out = String.join("\n", StandaloneAuditLoggingSinkStrictMain.runAll());

    assertCase(out, "standalone-strict-logging", true, "");
    assertCase(out, "standalone-strict-logging-store", true, "");
  }

  private static void assertCase(String out, String name, boolean started, String findings) {
    String expected = "CASE " + name + " started=" + started + " findings=" + findings;
    assertTrue(out.lines().anyMatch(expected::equals),
        "expected line '" + expected + "' in:\n" + out);
  }

  private static String runForked(String... jvmArgs) throws Exception {
    Path java = Path.of(System.getProperty("java.home"), "bin", "java");
    List<String> command = new ArrayList<>();
    command.add(java.toString());
    command.addAll(List.of(jvmArgs));
    command.addAll(List.of("-cp", System.getProperty("java.class.path"),
        StandaloneAuditLoggingSinkStrictMain.class.getName()));
    Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
    byte[] output = process.getInputStream().readAllBytes();
    assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the forked JVM finishes");
    String text = new String(output, StandardCharsets.UTF_8);
    assertEquals(0, process.exitValue(), "exit code 0, output:\n" + text);
    return text;
  }
}
