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

import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockService;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.di.Instantiator;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.ServiceException;
import com.vaadin.flow.server.VaadinServiceInitListener;
import com.vaadin.flow.server.VaadinServletService;
import eu.jsentinel.jcustos.ApplicationServiceInitListener;
import eu.jsentinel.jcustos.authorization.RetiredSessionIdGuard;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.impl.AuthorizationListener;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticReportBuilder;
import eu.jsentinel.jcustos.dx.diagnostics.DiscoveredService;
import eu.jsentinel.jcustos.dx.diagnostics.DuplicateService;
import eu.jsentinel.jcustos.dx.diagnostics.MissingRecommendedService;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.VaadinDiagnosticContributor;
import eu.jsentinel.jcustos.session.vaadin.CoreListeners;
import eu.jsentinel.jcustos.session.vaadin.SessionLifetimeListener;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC103 (CWE-636, CWE-1188): route authorisation, deny-by-default and the session checks of the
 * Vaadin layer are installed only by the core listeners of {@code jCustos-vaadin}, through its
 * {@code META-INF/services} file. A merged jar that kept the application's file of the same
 * name instead, or an {@code Instantiator} that leaves the service-loader listeners out, started
 * without them - in STRICT as well - and no finding said so.
 *
 * <p>Nothing is simulated around the service: {@code VaadinServlet.init} creates a real
 * {@code VaadinServletService}, whose {@code init()} calls the listeners. Its
 * {@code Instantiator} is the real one, wrapped in a JDK dynamic proxy that removes the
 * listeners of the {@code eu.jsentinel.jcustos} packages from {@code getServiceInitListeners()}
 * - the state a merged jar without merged service files leaves - and appends the application's
 * bootstrap listener. No mocking framework.
 */
@DisplayName("SC103 - install() reports missing core listeners of jCustos-vaadin")
class CoreListenerMissingBootstrapTest {

  private static final String MISSING = "vaadin/core-listener-missing";
  private static final String DUPLICATE = "vaadin/core-listener-duplicate";
  private static final String UNAVAILABLE = "vaadin/core-listener-check-unavailable";

  private MockVaadinServlet servlet;

  @BeforeEach
  @AfterEach
  void reset() {
    if (servlet != null) {
      servlet.destroy();
      servlet = null;
    }
    CurrentInstance.clearAll();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  /** What the bootstrap reported inside serviceInit, or how it refused. */
  private record Outcome(JCustosRuntime runtime, JCustosBootstrapException refused,
                         Set<Class<?>> missingAtDiagnosis) {

    List<JCustosBootstrapWarning> warnings() {
      return refused != null ? refused.warnings() : runtime.warnings();
    }

    Optional<JCustosBootstrapWarning> finding(String code) {
      return warnings().stream().filter(w -> code.equals(w.code())).findFirst();
    }
  }

  @Test
  @DisplayName("STRICT without the core listeners refuses the start and names them")
  void strict_withoutCoreListeners_refusesTheStart() {
    Outcome outcome = start(JCustosBootstrapMode.STRICT, Filter.DROP_JCUSTOS);

    assertNotNull(outcome.refused(), "until 00.87.00 install() returned normally here");
    JCustosBootstrapWarning missing = outcome.finding(MISSING).orElseThrow(() ->
        new AssertionError(outcome.warnings().toString()));
    assertEquals(Severity.ERROR, missing.severity());
    for (Class<?> listener : List.of(AuthorizationListener.class, SessionLifetimeListener.class,
        RetiredSessionIdGuard.class, ApplicationServiceInitListener.class)) {
      assertTrue(missing.message().contains(listener.getSimpleName()),
          listener.getSimpleName() + " not named: " + missing.message());
    }
    assertEquals(VaadinDiagnosticContributor.CORE_LISTENER_MISSING_FIX, missing.suggestedFix());
  }

  @Test
  @DisplayName("PRODUCTION without the core listeners reports an ERROR")
  void production_withoutCoreListeners_isError() {
    Outcome outcome = start(JCustosBootstrapMode.PRODUCTION, Filter.DROP_JCUSTOS);

    assertEquals(Severity.ERROR, outcome.finding(MISSING).orElseThrow().severity(),
        outcome.warnings().toString());
  }

  @Test
  @DisplayName("DEVELOPMENT without the core listeners reports a WARNING; the diagnostics see the gap too")
  void development_withoutCoreListeners_isWarning() {
    Outcome outcome = start(JCustosBootstrapMode.DEVELOPMENT, Filter.DROP_JCUSTOS);

    assertEquals(Severity.WARNING, outcome.finding(MISSING).orElseThrow().severity(),
        outcome.warnings().toString());
    assertEquals(Set.copyOf(CoreListeners.REQUIRED), outcome.missingAtDiagnosis(),
        "no core listener marked the service");
  }

  @Test
  @DisplayName("counter-check: with the full service-loader set neither missing nor duplicate")
  void fullSet_noFinding() {
    Outcome outcome = start(JCustosBootstrapMode.STRICT, Filter.KEEP);

    assertTrue(outcome.refused() == null || outcome.finding(MISSING).isEmpty(),
        outcome.warnings().toString());
    assertFalse(outcome.finding(MISSING).isPresent(), outcome.warnings().toString());
    assertFalse(outcome.finding(DUPLICATE).isPresent(), outcome.warnings().toString());
    assertFalse(outcome.finding(UNAVAILABLE).isPresent(), outcome.warnings().toString());
  }

  @Test
  @DisplayName("AuthorizationListener twice in the Instantiator is vaadin/core-listener-duplicate")
  void duplicateAuthorizationListener_isReported() {
    Outcome outcome = start(JCustosBootstrapMode.DEVELOPMENT, Filter.DUPLICATE_AUTHORIZATION);

    JCustosBootstrapWarning duplicate = outcome.finding(DUPLICATE).orElseThrow(() ->
        new AssertionError(outcome.warnings().toString()));
    assertEquals(Severity.WARNING, duplicate.severity());
    assertTrue(duplicate.message().contains("AuthorizationListener"), duplicate.message());
    assertFalse(outcome.finding(MISSING).isPresent(), outcome.warnings().toString());
  }

  @Test
  @DisplayName("install() outside a service reports that the check is unavailable")
  void outsideAService_checkUnavailable() {
    JCustosRuntime runtime = bootstrap(JCustosBootstrapMode.DEVELOPMENT).install();

    JCustosBootstrapWarning unavailable = runtime.warnings().stream()
        .filter(w -> UNAVAILABLE.equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(runtime.warnings().toString()));
    assertEquals(Severity.INFO, unavailable.severity());
  }

  @Test
  @DisplayName("the diagnostics report vaadin/core-listener-missing for a service the listeners never marked")
  void diagnostics_reportMissingCoreListeners() {
    Recorder recorder = new Recorder();
    start(JCustosBootstrapMode.DEVELOPMENT, Filter.DROP_JCUSTOS,
        () -> new VaadinDiagnosticContributor().contribute(recorder));

    assertTrue(recorder.warnings.stream().anyMatch(w -> MISSING.equals(w.code())),
        recorder.warnings.toString());
  }

  @Test
  @DisplayName("counter-check: the diagnostics stay silent when the core listeners marked the service")
  void diagnostics_silentWithCoreListeners() {
    Recorder recorder = new Recorder();
    start(JCustosBootstrapMode.DEVELOPMENT, Filter.KEEP,
        () -> new VaadinDiagnosticContributor().contribute(recorder));

    assertTrue(recorder.warnings.stream().noneMatch(w -> MISSING.equals(w.code())),
        recorder.warnings.toString());
  }

  /** Records what a contributor reports. */
  private static final class Recorder implements DiagnosticReportBuilder {
    final List<ServiceWarning> warnings = new ArrayList<>();

    @Override
    public DiagnosticReportBuilder addDiscovered(DiscoveredService entry) {
      return this;
    }

    @Override
    public DiagnosticReportBuilder addMissing(MissingRecommendedService entry) {
      return this;
    }

    @Override
    public DiagnosticReportBuilder addDuplicate(DuplicateService entry) {
      return this;
    }

    @Override
    public DiagnosticReportBuilder addWarning(ServiceWarning warning) {
      warnings.add(warning);
      return this;
    }
  }

  // ── fixtures ──

  private enum Filter { KEEP, DROP_JCUSTOS, DUPLICATE_AUTHORIZATION }

  private static VaadinJCustosBootstrap bootstrap(JCustosBootstrapMode mode) {
    return VaadinSecurity.bootstrap()
        .mode(mode)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .denyByDefault(true);
  }

  private Outcome start(JCustosBootstrapMode mode, Filter filter) {
    return start(mode, filter, () -> { });
  }

  /** Starts a service whose own init listener runs the bootstrap, then {@code during}. */
  private Outcome start(JCustosBootstrapMode mode, Filter filter, Runnable during) {
    AtomicReference<Outcome> outcome = new AtomicReference<>();
    VaadinServiceInitListener application = event -> {
      JCustosRuntime runtime = null;
      JCustosBootstrapException refused = null;
      try {
        runtime = bootstrap(mode).install();
      } catch (JCustosBootstrapException e) {
        refused = e;
      }
      during.run();
      outcome.set(new Outcome(runtime, refused, CoreListeners.missing(event.getSource())));
    };
    servlet = new FilteringServlet(filter, application);
    MockVaadin.setupServlet(servlet, Set.of());
    assertNotNull(outcome.get(), "the application listener must have run");
    return outcome.get();
  }

  /** A browserless servlet whose service gets the filtered Instantiator. */
  private static final class FilteringServlet extends MockVaadinServlet {
    private final transient Filter filter;
    private final transient VaadinServiceInitListener application;

    FilteringServlet(Filter filter, VaadinServiceInitListener application) {
      super(new Routes(), MockedUI::new);
      this.filter = filter;
      this.application = application;
    }

    @Override
    protected VaadinServletService createServletService(DeploymentConfiguration configuration) {
      VaadinServletService service = new MockService(this, configuration, MockedUI::new) {
        @Override
        protected Instantiator createInstantiator() throws ServiceException {
          return filtered(super.createInstantiator(), filter, application);
        }
      };
      try {
        service.init();
      } catch (ServiceException e) {
        throw new IllegalStateException(e);
      }
      return service;
    }
  }

  /** The delegate's listeners, filtered as {@code filter} says, then the application's. */
  private static Instantiator filtered(Instantiator delegate, Filter filter,
                                       VaadinServiceInitListener application) {
    return (Instantiator) Proxy.newProxyInstance(
        Instantiator.class.getClassLoader(), new Class<?>[] {Instantiator.class},
        (proxy, method, args) -> {
          if ("getServiceInitListeners".equals(method.getName()) && method.getParameterCount() == 0) {
            Stream<VaadinServiceInitListener> listeners = delegate.getServiceInitListeners();
            Stream<VaadinServiceInitListener> kept = switch (filter) {
              case KEEP -> listeners;
              case DROP_JCUSTOS -> listeners.filter(listener ->
                  !listener.getClass().getName().startsWith("eu.jsentinel.jcustos."));
              case DUPLICATE_AUTHORIZATION -> Stream.concat(listeners,
                  Stream.of(new AuthorizationListener()));
            };
            return Stream.concat(kept, Stream.of(application));
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }
}
