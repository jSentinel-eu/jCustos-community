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

import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServlet;
import com.vaadin.flow.server.VaadinServletService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.runtime.Health;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC089 (CWE-1188): {@code install()} compares the jCustos mode with Vaadin's production mode.
 * The service is a real {@link VaadinServletService}; its deployment configuration is a JDK
 * proxy that answers {@code isProductionMode()} and nothing else, so no production bundle is
 * needed.
 */
@DisplayName("SC089 - a development profile in a Vaadin production build is reported")
class DevelopmentModeInProductionTest {

  private static final String MISMATCH = VaadinProductionModeCheck.CODE_DEVELOPMENT_MODE_IN_PRODUCTION;
  private static final String UNAVAILABLE = VaadinProductionModeCheck.CODE_CHECK_UNAVAILABLE;

  private String previousProperty;

  @BeforeEach
  void remember() {
    previousProperty = System.getProperty(VaadinProductionModeCheck.PRODUCTION_MODE_PROPERTY);
    System.clearProperty(VaadinProductionModeCheck.PRODUCTION_MODE_PROPERTY);
    reset();
  }

  @AfterEach
  void restore() {
    if (previousProperty == null) {
      System.clearProperty(VaadinProductionModeCheck.PRODUCTION_MODE_PROPERTY);
    } else {
      System.setProperty(VaadinProductionModeCheck.PRODUCTION_MODE_PROPERTY, previousProperty);
    }
    reset();
  }

  private static void reset() {
    CurrentInstance.clearAll();
    JCustosServiceResolver.resetAll();
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    SubjectStores.reset();
    VaadinProductionModeCheck.takePendingCheck();
  }

  @Test
  @DisplayName("Vaadin in production mode, jCustos in DEVELOPMENT: WARNING, health DEGRADED, one WARN line")
  void productionModeWithDevelopmentMode() {
    useService(true);
    AtomicReference<JCustosRuntime> runtime = new AtomicReference<>();
    String log = capturingStdErr(() -> runtime.set(bootstrap(JCustosBootstrapMode.DEVELOPMENT).install()));

    JCustosBootstrapWarning mismatch = only(runtime.get(), MISMATCH);
    assertEquals(Severity.WARNING, mismatch.severity());
    assertTrue(mismatch.suggestedFix().contains("productionDefaults()"), mismatch.suggestedFix());
    assertNotEquals(Health.HEALTHY, runtime.get().healthCheck().overall(),
        "a WARNING makes the health check DEGRADED at least");
    assertEquals(1, log.lines().filter(l -> l.contains(" WARN ") && l.contains(MISMATCH)).count(), log);
    assertFalse(codes(runtime.get()).contains(UNAVAILABLE));
    assertFalse(VaadinProductionModeCheck.takePendingCheck(), "the check was made, nothing is pending");
  }

  @Test
  @DisplayName("Vaadin in development mode: neither finding")
  void developmentOnBothSides() {
    useService(false);
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();

    assertFalse(codes(runtime).contains(MISMATCH), codes(runtime).toString());
    assertFalse(codes(runtime).contains(UNAVAILABLE), codes(runtime).toString());
  }

  @Test
  @DisplayName("Vaadin in production mode, jCustos in PRODUCTION or STRICT: neither finding")
  void productionOnBothSides() {
    useService(true);
    JCustosRuntime production = bootstrap(JCustosBootstrapMode.PRODUCTION).install();
    assertFalse(codes(production).contains(MISMATCH), codes(production).toString());
    assertFalse(codes(production).contains(UNAVAILABLE), codes(production).toString());
  }

  @Test
  @DisplayName("no current service and no system property: INFO production-mode-check-unavailable, pending for serviceInit")
  void noServiceNoProperty() {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();

    JCustosBootstrapWarning unavailable = only(runtime, UNAVAILABLE);
    assertEquals(Severity.INFO, unavailable.severity());
    assertFalse(codes(runtime).contains(MISMATCH));
    assertTrue(VaadinProductionModeCheck.takePendingCheck(), "serviceInit is to repeat the check");
    assertFalse(VaadinProductionModeCheck.takePendingCheck(), "once");
  }

  @Test
  @DisplayName("no current service, vaadin.productionMode=true: WARNING development-mode-in-production")
  void noServiceButProperty() {
    System.setProperty(VaadinProductionModeCheck.PRODUCTION_MODE_PROPERTY, "true");
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();

    assertEquals(Severity.WARNING, only(runtime, MISMATCH).severity());
    assertFalse(codes(runtime).contains(UNAVAILABLE));
    assertFalse(VaadinProductionModeCheck.takePendingCheck());
  }

  @Test
  @DisplayName("no current service, vaadin.productionMode=false: not taken as development mode - INFO, still pending for serviceInit")
  void noServicePropertyFalseStaysPending() {
    // the build information or a servlet init parameter can still put Vaadin in production mode
    System.setProperty(VaadinProductionModeCheck.PRODUCTION_MODE_PROPERTY, "false");
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();

    assertEquals(Severity.INFO, only(runtime, UNAVAILABLE).severity());
    assertFalse(codes(runtime).contains(MISMATCH));
    assertTrue(VaadinProductionModeCheck.takePendingCheck(),
        "serviceInit is to repeat the check with the real service");
  }

  @Test
  @DisplayName("a defaulted mode in Vaadin's production mode: bootstrap/mode-defaulted only, no second finding")
  void defaultedModeIsReportedOnce() {
    useService(true);
    JCustosRuntime runtime = VaadinSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .install();

    assertEquals(JCustosBootstrapMode.COMMUNITY_DEFAULTS, runtime.mode());
    assertTrue(codes(runtime).contains("bootstrap/mode-defaulted"), codes(runtime).toString());
    assertFalse(codes(runtime).contains(MISMATCH), codes(runtime).toString());
    assertFalse(codes(runtime).contains(UNAVAILABLE), codes(runtime).toString());
  }

  // ── support ──

  private static VaadinJCustosBootstrap bootstrap(JCustosBootstrapMode mode) {
    return VaadinSecurity.bootstrap()
        .mode(mode)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>());
  }

  /** Makes a real, uninitialised servlet service current whose configuration tells the mode. */
  private static void useService(boolean productionMode) {
    VaadinService.setCurrent(new VaadinServletService(new VaadinServlet(), configuration(productionMode)));
  }

  static DeploymentConfiguration configuration(boolean productionMode) {
    return (DeploymentConfiguration) Proxy.newProxyInstance(
        DeploymentConfiguration.class.getClassLoader(), new Class<?>[] {DeploymentConfiguration.class},
        (proxy, method, args) -> switch (method.getName()) {
          case "isProductionMode" -> productionMode;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == args[0];
          case "toString" -> "DeploymentConfiguration[productionMode=" + productionMode + "]";
          default -> defaultValue(method.getReturnType(), method, proxy, args);
        });
  }

  private static Object defaultValue(Class<?> type, java.lang.reflect.Method method, Object proxy,
                                     Object[] args) throws Throwable {
    if (method.isDefault()) {
      return java.lang.reflect.InvocationHandler.invokeDefault(proxy, method, args);
    }
    if (type == boolean.class) {
      return false;
    }
    if (type == int.class) {
      return 0;
    }
    if (type == long.class) {
      return 0L;
    }
    return null;
  }

  private static List<String> codes(JCustosRuntime runtime) {
    return runtime.warnings().stream().map(JCustosBootstrapWarning::code).toList();
  }

  private static JCustosBootstrapWarning only(JCustosRuntime runtime, String code) {
    List<JCustosBootstrapWarning> found = runtime.warnings().stream()
        .filter(w -> code.equals(w.code())).toList();
    assertEquals(1, found.size(), code + " in " + codes(runtime));
    return found.get(0);
  }

  private static String capturingStdErr(Runnable action) {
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
}
