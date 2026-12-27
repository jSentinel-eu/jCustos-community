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
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL215 (CWE-778): the standalone bootstrap logs every finding as well - the logging sits in the
 * shared {@code installAtomically} of all three adapters. A {@code PRODUCTION} start without a
 * logout service (the ERROR {@code logout/missing-service}) logs each ERROR once and one summary
 * line; a refused {@code STRICT} start logs its findings before it throws. Real bootstrap, real
 * slf4j-simple output on {@code System.err}; no mocks.
 */
@DisplayName("StandaloneSecurity.bootstrap() - findings are logged (SL215)")
class StandaloneBootstrapFindingsLogTest {

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    StandaloneThreadPropagationContext.reset();
    StandaloneInteractiveLoginContext.reset();
  }

  private static StandaloneJCustosBootstrap configured(JCustosBootstrapMode mode) {
    return StandaloneSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging());
  }

  @Test
  @DisplayName("PRODUCTION starts, and every ERROR finding is one ERROR line, plus one summary")
  void production_logsEveryErrorOnce() {
    AtomicReference<JCustosRuntime> runtime = new AtomicReference<>();
    String log = capturingStdErr(() ->
        runtime.set(configured(JCustosBootstrapMode.PRODUCTION).install()));

    List<JCustosBootstrapWarning> errors = runtime.get().warnings().stream()
        .filter(w -> w.severity() == Severity.ERROR)
        .toList();
    assertTrue(errors.stream().anyMatch(w -> "logout/missing-service".equals(w.code())),
        runtime.get().log());
    for (JCustosBootstrapWarning error : errors) {
      long sameCode = errors.stream().filter(w -> w.code().equals(error.code())).count();
      assertEquals(sameCode, lines(log, " ERROR ", "(PRODUCTION) [ERROR] " + error.code() + ":"),
          error.code() + " in\n" + log);
    }
    assertEquals(1, lines(log, " INFO ", "jCustos bootstrap (PRODUCTION): FAIL"), log);
  }

  @Test
  @DisplayName("STRICT refuses, and the ERROR lines are logged before the exception leaves install()")
  void strict_logsTheRefusalBeforeThrowing() {
    AtomicReference<JCustosBootstrapException> refused = new AtomicReference<>();
    String log = capturingStdErr(() -> refused.set(assertThrows(JCustosBootstrapException.class,
        () -> configured(JCustosBootstrapMode.STRICT).install())));

    List<JCustosBootstrapWarning> errors = refused.get().warnings().stream()
        .filter(w -> w.severity() == Severity.ERROR)
        .toList();
    assertFalse(errors.isEmpty(), refused.get().getMessage());
    for (JCustosBootstrapWarning error : errors) {
      assertTrue(lines(log, " ERROR ", "(STRICT) [ERROR] " + error.code() + ":") >= 1,
          error.code() + " in\n" + log);
    }
    assertEquals(1, lines(log, " ERROR ", "jCustos bootstrap (STRICT): start refused | "), log);
  }

  private static long lines(String log, String level, String fragment) {
    return log.lines().filter(line -> line.contains(level) && line.contains(fragment)).count();
  }

  private static String capturingStdErr(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }
}
