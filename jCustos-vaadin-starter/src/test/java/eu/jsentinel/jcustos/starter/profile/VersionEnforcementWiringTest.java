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

import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.LoginSessionRotation;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.dx.diagnostics.JCustosDiagnostics;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.dx.vaadin.diagnostics.VaadinDiagnosticContributor;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.JCustosVersionEnforcer;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.ObservableJCustosVersionStore;
import eu.jsentinel.jcustos.session.vaadin.JCustosVersionEnforcerListener;
import eu.jsentinel.jcustos.session.vaadin.VaadinJCustosVersionContext;
import eu.jsentinel.jcustos.session.vaadin.VersionEnforcement;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockService;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.ServiceException;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletContext;
import com.vaadin.flow.server.VaadinServletService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB91 (CWE-636, CWE-613): a {@code JCustosVersionStore} registered by the bootstrap is enforced
 * only by a {@link JCustosVersionEnforcerListener}. A missing {@code VaadinJCustosStarter.serviceInit(...)}
 * call is reported - by the diagnostics and by a WARN line at the first login - and a call that
 * runs ahead of the bootstrap still enforces the drift, because the starter's listener resolves
 * the store per request.
 * <p>
 * A real Vaadin service on the browserless servlet stand-ins, the real bootstrap, the real
 * login sequence ({@link LoginSessionRotation#afterLogin()}), in-memory stores and the
 * test kit's authorisation service. The service parts are wired at service creation, as a
 * {@code VaadinServiceInitListener} wires them. Log output is read from {@code System.err},
 * where slf4j-simple writes it.
 */
@DisplayName("SB91 - a version store without the enforcer is reported; the starter enforces in any order")
class VersionEnforcementWiringTest {

  private static final String ALICE = "alice";
  private static final JCustosVersionKey ALICE_KEY =
      new JCustosVersionKey(TenantId.DEFAULT, new SubjectId(ALICE));

  /** How the application wires the service parts. */
  private enum Wiring {
    /** Only the bootstrap; no starter call, no listener. */
    BOOTSTRAP_ONLY,
    /** The documented order: bootstrap, then {@code VaadinJCustosStarter.serviceInit(...)}. */
    BOOTSTRAP_THEN_STARTER,
    /** The starter call ahead of the bootstrap, as with two unordered SPI listeners. */
    STARTER_THEN_BOOTSTRAP,
    /** Bootstrap, then {@code new JCustosVersionEnforcerListener(...).register(event)}. */
    BOOTSTRAP_THEN_LISTENER_BY_HAND
  }

  private final InMemorySubjectStore subjects = new InMemorySubjectStore();
  private final FakeAuthorizationService<String> authorization = new FakeAuthorizationService<>();
  private InMemoryJCustosVersionStore versions;
  private JCustosRuntime runtime;

  /** Strong references: Vaadin's CurrentInstance holds session and UI weakly. */
  private VaadinSession session;
  private UI ui;

  @BeforeEach
  void reset() {
    tearDownVaadin();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    LoginListeners.reset();
    SubjectStores.setSubjectStore(subjects);
    authorization.putRoles(ALICE, Set.of(new RoleName("ADMIN")));
    versions = new InMemoryJCustosVersionStore();
  }

  @AfterEach
  void stop() {
    try {
      tearDownVaadin();
    } finally {
      JCustosServiceResolver.resetAll();
      SubjectStores.reset();
      LoginListeners.reset();
    }
  }

  // ── 1. starter missing ─────────────────────────────────────────

  @Test
  @DisplayName("1 - bootstrap only: vaadin/version-enforcer-missing, and one WARN line over two logins")
  void bootstrapOnly_isReported() {
    start(Wiring.BOOTSTRAP_ONLY, true);

    String log = capturingStdErr(() -> {
      login();
      LoginSessionRotation.afterLogin();
    });

    assertTrue(VaadinJCustosVersionContext.current(session).isPresent(),
        "the snapshot is still captured - the login is not blocked");
    assertEquals(1, occurrences(log, LoginSessionRotation.ENFORCER_MISSING_WARNING), log);
    assertTrue(diagnosticCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING),
        diagnosticCodes().toString());
    assertTrue(runtimeCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER),
        "the runtime report tells that the store needs the listener: " + runtime.log());
    assertFalse(VersionEnforcement.isRegistered(VaadinService.getCurrent()));
  }

  @Test
  @DisplayName("1 - counter-check: without the listener a drift is not enforced (what the report warns about)")
  void bootstrapOnly_driftIsNotEnforced() {
    start(Wiring.BOOTSTRAP_ONLY, true);
    capturingStdErr(this::login);
    ui.navigate(AdminView.class);
    assertInstanceOf(AdminView.class, activeView());

    versions.increment(ALICE_KEY);
    ui.navigate(AdminUsersView.class);

    assertInstanceOf(AdminUsersView.class, activeView());
    assertTrue(subjects.currentSubject(String.class).isPresent());
  }

  // ── 2. starter ahead of the bootstrap ──────────────────────────

  @Test
  @DisplayName("2 - starter before bootstrap: the drift is enforced, nothing is reported")
  void starterBeforeBootstrap_driftIsEnforced() {
    start(Wiring.STARTER_THEN_BOOTSTRAP, true);

    String log = capturingStdErr(this::login);

    assertDriftEnforced();
    assertFalse(log.contains(LoginSessionRotation.ENFORCER_MISSING_WARNING), log);
    assertFalse(diagnosticCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING));
    assertFalse(runtimeCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER),
        "the listener is already registered when the bootstrap runs: " + runtime.log());
  }

  @Test
  @DisplayName("2 - starter before bootstrap with an observable store: the missing change bridge is a WARN line")
  void starterBeforeBootstrap_observableStore_bridgeWarning() {
    ObservableJCustosVersionStore observable = new ObservableJCustosVersionStore(versions);
    startWith(Wiring.STARTER_THEN_BOOTSTRAP, observable);

    String log = capturingStdErr(() -> {
      login();
      LoginSessionRotation.afterLogin();
    });

    assertEquals(1, occurrences(log, LoginSessionRotation.CHANGE_BRIDGE_MISSING_WARNING), log);
    assertFalse(log.contains(LoginSessionRotation.ENFORCER_MISSING_WARNING), log);
  }

  // ── 3. documented order ────────────────────────────────────────

  @Test
  @DisplayName("3 - bootstrap then starter (documented): the drift is enforced, nothing is reported")
  void documentedOrder_driftIsEnforced() {
    start(Wiring.BOOTSTRAP_THEN_STARTER, true);

    String log = capturingStdErr(this::login);

    assertDriftEnforced();
    assertFalse(log.contains(LoginSessionRotation.ENFORCER_MISSING_WARNING), log);
    assertFalse(log.contains(LoginSessionRotation.CHANGE_BRIDGE_MISSING_WARNING), log);
    assertFalse(diagnosticCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING));
  }

  // ── 4. registered by hand ──────────────────────────────────────

  @Test
  @DisplayName("4 - listener registered by hand with register(event): no finding, no WARN line, drift enforced")
  void listenerByHand_driftIsEnforced() {
    start(Wiring.BOOTSTRAP_THEN_LISTENER_BY_HAND, true);

    String log = capturingStdErr(this::login);

    assertDriftEnforced();
    assertFalse(log.contains(LoginSessionRotation.ENFORCER_MISSING_WARNING), log);
    assertFalse(diagnosticCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING));
  }

  // ── 5. no store ────────────────────────────────────────────────

  @Test
  @DisplayName("5 - no version store, with the starter: no finding, no WARN line, navigation unchanged")
  void noStore_noOp() {
    start(Wiring.BOOTSTRAP_THEN_STARTER, false);

    String log = capturingStdErr(this::login);
    ui.navigate(AdminView.class);
    versions.increment(ALICE_KEY);
    ui.navigate(AdminUsersView.class);

    assertTrue(VaadinJCustosVersionContext.current(session).isEmpty(), "no store, no snapshot");
    assertInstanceOf(AdminUsersView.class, activeView());
    assertTrue(subjects.currentSubject(String.class).isPresent());
    assertEquals(VaadinSessionState.OPEN, session.getState());
    assertFalse(log.contains(LoginSessionRotation.ENFORCER_MISSING_WARNING), log);
    assertFalse(diagnosticCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCER_MISSING));
    assertFalse(runtimeCodes().contains(VaadinDiagnosticContributor.VERSION_ENFORCEMENT_NEEDS_LISTENER));
  }

  // ── helpers ────────────────────────────────────────────────────

  /** Logs alice in: the subject is bound, then the library's post-login sequence runs. */
  private void login() {
    subjects.setCurrentSubject(ALICE, String.class);
    LoginSessionRotation.afterLogin();
  }

  /** Admin view granted; after the version bump the next navigation ends the session. */
  private void assertDriftEnforced() {
    assertTrue(VaadinJCustosVersionContext.current(session).isPresent(), "the login captured a snapshot");
    ui.navigate(AdminView.class);
    assertInstanceOf(AdminView.class, activeView(), "granted before the revocation");

    versions.increment(ALICE_KEY);
    ui.navigate(AdminUsersView.class);

    assertInstanceOf(LoginPage.class, activeView(), "a drifted session is sent to the login route");
    assertTrue(subjects.currentSubject(String.class).isEmpty(), "the subject is dropped");
    assertNotEquals(VaadinSessionState.OPEN, session.getState(), "the Vaadin session is closed");
  }

  private void start(Wiring wiring, boolean withVersionStore) {
    startWith(wiring, withVersionStore ? versions : null);
  }

  private void startWith(Wiring wiring, JCustosVersionStore store) {
    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(LoginPage.class, AdminView.class, AdminUsersView.class));
    MockVaadin.setup(MockedUI::new, new WiringServlet(routes, wiring, store));
    session = VaadinSession.getCurrent();
    ui = UI.getCurrent();
  }

  private JCustosRuntime bootstrap(JCustosVersionStore store) {
    VaadinJCustosBootstrap bootstrap = VaadinSecurity.bootstrap()
        .use(VaadinJCustosStarter.productionDefaults())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(authorization)
        .loginRoute(LoginPage.ROUTE);
    SubjectIdResolver<String> resolver = SubjectId::new;
    if (store != null) {
      bootstrap.sessions(s -> s.securityVersion(store).subjectIdResolver(resolver));
    } else {
      bootstrap.sessions(s -> s.subjectIdResolver(resolver));
    }
    return bootstrap.install();
  }

  private Component activeView() {
    return (Component) ui.getInternals().getActiveRouterTargetsChain().getFirst();
  }

  private static List<String> diagnosticCodes() {
    return JCustosDiagnostics.inspect().warnings().stream().map(ServiceWarning::code).toList();
  }

  private List<String> runtimeCodes() {
    return runtime.warnings().stream().map(JCustosBootstrapWarning::code).toList();
  }

  private static int occurrences(String text, String fragment) {
    Matcher matcher = Pattern.compile(Pattern.quote(fragment)).matcher(text);
    int count = 0;
    while (matcher.find()) {
      count++;
    }
    return count;
  }

  private static void tearDownVaadin() {
    if (VaadinService.getCurrent() != null) {
      MockVaadin.tearDown();
    }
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

  /**
   * Wires the service parts while the service is created, as a service-init listener does. The
   * session is a plain {@link VaadinSession}, not the browserless one that re-creates itself on
   * {@code close()}, so a session the drift check ends stays ended.
   */
  private final class WiringServlet extends MockVaadinServlet {
    private final Wiring wiring;
    private final JCustosVersionStore store;

    WiringServlet(Routes routes, Wiring wiring, JCustosVersionStore store) {
      super(routes, MockedUI::new);
      this.wiring = wiring;
      this.store = store;
    }

    @Override
    protected VaadinServletService createServletService(DeploymentConfiguration configuration) {
      VaadinServletService service = new MockService(this, configuration, MockedUI::new) {
        @Override
        protected VaadinSession createVaadinSession(VaadinRequest request) {
          return new VaadinSession(this);
        }
      };
      try {
        service.init();
      } catch (ServiceException e) {
        throw new IllegalStateException(e);
      }
      getRoutes().register((VaadinServletContext) service.getContext());
      // as in VaadinService.init(): the init listeners run with the service as the current one
      VaadinService.setCurrent(service);
      ServiceInitEvent event = new ServiceInitEvent(service);
      switch (wiring) {
        case BOOTSTRAP_ONLY -> runtime = bootstrap(store);
        case BOOTSTRAP_THEN_STARTER -> {
          runtime = bootstrap(store);
          VaadinJCustosStarter.serviceInit(event, LoginPage.class);
        }
        case STARTER_THEN_BOOTSTRAP -> {
          VaadinJCustosStarter.serviceInit(event, LoginPage.class);
          runtime = bootstrap(store);
        }
        case BOOTSTRAP_THEN_LISTENER_BY_HAND -> {
          runtime = bootstrap(store);
          new JCustosVersionEnforcerListener(
              new JCustosVersionEnforcer(store, JCustosServiceResolver.securityAuditService()),
              LoginPage.class).register(event);
        }
      }
      return service;
    }
  }

  // ── fixtures ───────────────────────────────────────────────────

  @Route(LoginPage.ROUTE)
  @PublicRoute
  public static class LoginPage extends Div {
    static final String ROUTE = "sb91/login";
  }

  @Route("sb91/admin")
  @RequiresRole("ADMIN")
  public static class AdminView extends Div {
  }

  @Route("sb91/admin/users")
  @RequiresRole("ADMIN")
  public static class AdminUsersView extends Div {
  }
}
