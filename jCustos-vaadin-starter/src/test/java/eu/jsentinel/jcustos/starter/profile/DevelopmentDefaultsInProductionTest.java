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
package eu.jsentinel.jcustos.starter.profile;

import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinProductionModeCheck;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC089 (CWE-1188): {@code developmentDefaults()} in a Vaadin production build. The bootstrap
 * reports it, and {@link VaadinJCustosStarter#serviceInit} repeats the check the bootstrap had to
 * skip without a current service. Real Vaadin services; the production mode comes from a JDK
 * proxy over the real deployment configuration of the browserless service.
 */
@DisplayName("SC089 - the starter reports developmentDefaults() in a Vaadin production build")
class DevelopmentDefaultsInProductionTest {

  private static final String STARTER_CODE = VaadinJCustosServiceInit.DEVELOPMENT_MODE_IN_PRODUCTION;

  private VaadinServletService mockService;

  @BeforeEach
  void start() {
    reset();
    MockVaadin.setup(new Routes());
    mockService = (VaadinServletService) VaadinService.getCurrent();
  }

  @AfterEach
  void stop() {
    MockVaadin.tearDown();
    reset();
  }

  private static void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    VaadinRouteContext.reset();
    VaadinProductionModeCheck.takePendingCheck();
  }

  @Test
  @DisplayName("developmentDefaults() with a current service in production mode: WARNING bootstrap/development-mode-in-production")
  void developmentDefaultsWithProductionService() {
    VaadinService.setCurrent(productionView(mockService));

    JCustosRuntime runtime = developmentBootstrap();

    assertEquals(JCustosBootstrapMode.DEVELOPMENT, runtime.mode());
    assertTrue(codes(runtime).contains(VaadinProductionModeCheck.CODE_DEVELOPMENT_MODE_IN_PRODUCTION),
        codes(runtime).toString());
  }

  @Test
  @DisplayName("bootstrap without a service, then serviceInit on a production service: the parts are unchanged, one WARN starter/development-mode-in-production")
  void serviceInitRepeatsTheSkippedCheck() {
    Set<VaadinJCustosServiceInit.Part> reference =
        VaadinJCustosStarter.serviceInit(new ServiceInitEvent(mockService), LoginTarget.class);
    CurrentInstance.clearAll();
    JCustosRuntime runtime = developmentBootstrap();
    assertTrue(codes(runtime).contains(VaadinProductionModeCheck.CODE_CHECK_UNAVAILABLE),
        codes(runtime).toString());

    VaadinService.setCurrent(mockService);
    AtomicReference<Set<VaadinJCustosServiceInit.Part>> parts = new AtomicReference<>();
    String log = capturingStdErr(() -> parts.set(VaadinJCustosStarter.serviceInit(
        new ServiceInitEvent(productionView(mockService)), LoginTarget.class)));

    assertEquals(reference, parts.get(), "the check changes no part");
    assertEquals(1, log.lines().filter(l -> l.contains(" WARN ") && l.contains(STARTER_CODE)).count(),
        log);
    String again = capturingStdErr(() -> VaadinJCustosStarter.serviceInit(
        new ServiceInitEvent(productionView(mockService)), LoginTarget.class));
    assertFalse(again.contains(STARTER_CODE), "the skipped check is repeated once: " + again);
  }

  @Test
  @DisplayName("bootstrap without a service, then serviceInit on a development service: no warning")
  void serviceInitOnDevelopmentServiceStaysQuiet() {
    CurrentInstance.clearAll();
    developmentBootstrap();
    VaadinService.setCurrent(mockService);

    String log = capturingStdErr(() -> VaadinJCustosStarter.serviceInit(
        new ServiceInitEvent(mockService), LoginTarget.class));

    assertFalse(log.contains(STARTER_CODE), log);
  }

  // ── support ──

  private static JCustosRuntime developmentBootstrap() {
    return VaadinSecurity.bootstrap()
        .use(VaadinJCustosStarter.developmentDefaults())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .install();
  }

  /**
   * A servlet service over the servlet of {@code delegate} whose deployment configuration is the
   * delegate's, except that it reports production mode.
   */
  private static VaadinServletService productionView(VaadinServletService delegate) {
    DeploymentConfiguration real = delegate.getDeploymentConfiguration();
    DeploymentConfiguration production = (DeploymentConfiguration) Proxy.newProxyInstance(
        DeploymentConfiguration.class.getClassLoader(), new Class<?>[] {DeploymentConfiguration.class},
        (proxy, method, args) -> {
          if ("isProductionMode".equals(method.getName()) && method.getParameterCount() == 0) {
            return true;
          }
          try {
            return method.invoke(real, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
    return new VaadinServletService(delegate.getServlet(), production) {
      @Override
      public com.vaadin.flow.server.VaadinContext getContext() {
        return delegate.getContext();
      }

      @Override
      public com.vaadin.flow.router.Router getRouter() {
        return delegate.getRouter();
      }
    };
  }

  private static List<String> codes(JCustosRuntime runtime) {
    return runtime.warnings().stream().map(JCustosBootstrapWarning::code).toList();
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

  /** The reroute target of the version check. */
  public static class LoginTarget extends Div {
  }
}
