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
package eu.jsentinel.jcustos.dx.vaadin.bootstrap;

import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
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
 * SL215 (CWE-778, CWE-1188): {@code install()} logs every bootstrap finding on the level of its
 * severity and a summary line, also in {@code PRODUCTION}, where an error does not stop the
 * start, and in {@code STRICT} before the refusal leaves {@code install()}. Until 00.87.00 the
 * findings reached only the returned runtime, and an application that discarded it - as the
 * starter's Javadoc example did - started without a single line. Real bootstrap, real
 * slf4j-simple output on {@code System.err}; no mocks.
 */
@DisplayName("VaadinSecurity.bootstrap() - findings are logged (SL215)")
class VaadinBootstrapFindingsLogTest {

  private static final String SESSION_VIEW_WITHOUT_REQUIREMENT =
      "session-management-view-without-requirement";

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    VaadinSessionRevocation.useSessionStore(null);
    VaadinAuthenticationAssurance.reset();
    SubjectStores.reset();
  }

  @SuppressWarnings("deprecation")
  private static VaadinJCustosBootstrap misconfigured(JCustosBootstrapMode mode) {
    // no logout service, and the session inventory without an access requirement
    return VaadinSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .audit(a -> a.logging())
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .sessionManagementView();
  }

  @Test
  @DisplayName("PRODUCTION starts, and every ERROR finding is one ERROR line, plus one summary")
  void production_logsEveryErrorOnce() {
    AtomicReference<JCustosRuntime> runtime = new AtomicReference<>();
    String log = capturingStdErr(() ->
        runtime.set(misconfigured(JCustosBootstrapMode.PRODUCTION).install()));

    List<JCustosBootstrapWarning> errors = runtime.get().warnings().stream()
        .filter(w -> w.severity() == Severity.ERROR)
        .toList();
    assertTrue(errors.stream().anyMatch(w -> SESSION_VIEW_WITHOUT_REQUIREMENT.equals(w.code())),
        runtime.get().log());
    assertTrue(errors.stream().anyMatch(w -> "logout/missing-service".equals(w.code())),
        runtime.get().log());
    for (JCustosBootstrapWarning error : errors) {
      long sameCode = errors.stream().filter(w -> w.code().equals(error.code())).count();
      assertEquals(sameCode, lines(log, " ERROR ", "(PRODUCTION) [ERROR] " + error.code() + ":"),
          error.code() + " in\n" + log);
    }
    assertEquals(1, lines(log, " INFO ", "jCustos bootstrap (PRODUCTION): FAIL"), log);
    assertTrue(log.contains("Fix: "), log);
  }

  @Test
  @DisplayName("STRICT refuses, and the ERROR lines are logged before the exception leaves install()")
  void strict_logsTheRefusalBeforeThrowing() {
    AtomicReference<JCustosBootstrapException> refused = new AtomicReference<>();
    String log = capturingStdErr(() -> refused.set(assertThrows(JCustosBootstrapException.class,
        () -> misconfigured(JCustosBootstrapMode.STRICT).install())));

    List<JCustosBootstrapWarning> errors = refused.get().warnings().stream()
        .filter(w -> w.severity() == Severity.ERROR)
        .toList();
    assertTrue(errors.stream().anyMatch(w -> SESSION_VIEW_WITHOUT_REQUIREMENT.equals(w.code())),
        refused.get().getMessage());
    for (JCustosBootstrapWarning error : errors) {
      assertTrue(lines(log, " ERROR ", "(STRICT) [ERROR] " + error.code() + ":") >= 1,
          error.code() + " in\n" + log);
    }
    assertEquals(1, lines(log, " ERROR ", "jCustos bootstrap (STRICT): start refused | "), log);
  }

  @Test
  @DisplayName("DEVELOPMENT logs the session-inventory finding at WARN, not at ERROR")
  void development_logsAtWarn() {
    String log = capturingStdErr(() -> misconfigured(JCustosBootstrapMode.DEVELOPMENT).install());

    assertEquals(1, lines(log, " WARN ", "(DEVELOPMENT) [WARNING] "
        + SESSION_VIEW_WITHOUT_REQUIREMENT + ":"), log);
    assertFalse(log.lines().anyMatch(line -> line.contains(" ERROR ")
        && line.contains(SESSION_VIEW_WITHOUT_REQUIREMENT)), log);
    assertEquals(1, lines(log, " INFO ", "jCustos bootstrap (DEVELOPMENT): "), log);
  }

  @Test
  @DisplayName("the starter Javadoc example keeps the runtime of install()")
  void starterJavadocExampleKeepsTheRuntime() throws Exception {
    java.nio.file.Path starter = java.nio.file.Path.of("..", "jCustos-vaadin-starter", "src",
        "main", "java", "eu", "jsentinel", "jcustos", "starter", "profile",
        "VaadinJCustosStarter.java");
    String source = java.nio.file.Files.readString(starter, StandardCharsets.UTF_8);
    assertTrue(source.contains("JCustosRuntime runtime = VaadinSecurity.bootstrap()"), source);
    assertFalse(source.contains("VaadinSecurity.bootstrap().use(VaadinJCustosStarter"
        + ".productionDefaults()) ... .install();"), "the example discards the runtime");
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
