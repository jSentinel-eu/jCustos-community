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
package eu.jsentinel.jcustos.starter.profile;

import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.session.vaadin.CoreListeners;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosServiceInit.Options;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosServiceInit.Part;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockService;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.di.Instantiator;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.ServiceException;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinServiceInitListener;
import com.vaadin.flow.server.VaadinServletContext;
import com.vaadin.flow.server.VaadinServletService;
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
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC103 (CWE-636, CWE-1188): an application whose merged jar lost the
 * {@code META-INF/services} file of {@code jCustos-vaadin} started without route authorisation
 * and without the session checks, with every view open. {@code VaadinJCustosStarter.serviceInit}
 * now installs {@link CoreListeners#guard}: at the first UI it finds the missing core listeners,
 * logs {@code vaadin/core-listener-missing} once at ERROR and sends every navigation to the
 * error view.
 *
 * <p>Real browserless service, real router, real bootstrap and starter. The service's real
 * {@code Instantiator} is wrapped in a JDK dynamic proxy that removes the listeners of the
 * {@code eu.jsentinel.jcustos} packages - the state of a merged jar without merged service
 * files. No mocking framework.
 */
@DisplayName("SC103 - without the core listeners the starter refuses every navigation")
class CoreListenerGuardBrowserlessTest {

  private final InMemorySubjectStore subjects = new InMemorySubjectStore();
  private UI ui;
  private Set<Part> installed;

  @BeforeEach
  void start() {
    reset();
    SubjectStores.setSubjectStore(subjects);
  }

  @AfterEach
  void stop() {
    try {
      MockVaadin.tearDown();
    } finally {
      reset();
    }
  }

  private static void reset() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SessionManagementContext.reset();
    VaadinRouteContext.reset();
    VaadinSessionRevocation.useSessionStore(null);
    VaadinAuthenticationAssurance.reset();
  }

  @Test
  @DisplayName("core listeners missing: a restricted view is not shown, the error view answers")
  void missingCoreListeners_restrictedViewRefused() {
    String log = capturingStdErr(() -> startVaadin(false));
    assertTrue(installed.contains(Part.CORE_LISTENER_GUARD), installed.toString());

    capturingStdErr(() -> ui.navigate(AdminView.class));

    assertFalse(activeView() instanceof AdminView,
        "until 00.87.00 the view was shown: no AuthorizationListener checked the navigation");
    assertInstanceOf(HasErrorParameter.class, activeView());
    assertTrue(log.contains(CoreListeners.CORE_LISTENER_MISSING), log);
  }

  @Test
  @DisplayName("core listeners missing: an open view is refused too, and the ERROR line is logged once")
  void missingCoreListeners_everyNavigationRefused_loggedOnce() {
    String log = capturingStdErr(() -> {
      startVaadin(false);
      ui.navigate(StartView.class);
      // a second UI of the same service: the init listeners run again, the ERROR line does not
      ui.getSession().getService().fireUIInitListeners(new MockedUI());
      ui.navigate(StartView.class);
    });

    assertFalse(activeView() instanceof StartView, "every navigation is refused");
    assertEquals(1, occurrences(log, CoreListeners.CORE_LISTENER_MISSING + ": the core listeners"),
        log);
  }

  @Test
  @DisplayName("core listeners missing: an @Route view that also implements HasErrorParameter is refused as a route")
  void missingCoreListeners_routeThatIsAlsoErrorViewRefused() {
    capturingStdErr(() -> startVaadin(false));

    capturingStdErr(() -> ui.navigate(RouteAndErrorView.class));

    assertFalse(activeView() instanceof RouteAndErrorView,
        "the interface alone must not let a route through; only an error navigation passes");
    assertInstanceOf(InternalServerError.class, activeView());
  }

  @Test
  @DisplayName("counter-check: with the core listeners the guard lets navigation through")
  void coreListenersPresent_navigationUnchanged() {
    String log = capturingStdErr(() -> startVaadin(true));
    assertTrue(installed.contains(Part.CORE_LISTENER_GUARD), installed.toString());
    assertEquals(Set.of(), CoreListeners.missing(ui.getSession().getService()));

    capturingStdErr(() -> ui.navigate(StartView.class));

    assertInstanceOf(StartView.class, activeView());
    assertFalse(log.contains(CoreListeners.CORE_LISTENER_MISSING + ": the core listeners"), log);
  }

  // ── helpers ──

  private void startVaadin(boolean withCoreListeners) {
    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(StartView.class, AdminView.class, RouteAndErrorView.class));
    routes.getErrorRoutes().add(InternalServerError.class);
    ApplicationServlet servlet = new ApplicationServlet(routes, withCoreListeners);
    MockVaadin.setup(MockedUI::new, servlet);
    installed = servlet.installed;
    ui = UI.getCurrent();
  }

  private HasElement activeView() {
    return ui.getInternals().getActiveRouterTargetsChain().getFirst();
  }

  private static int occurrences(String text, String part) {
    int count = 0;
    for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + part.length())) {
      count++;
    }
    return count;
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

  // ── fixtures ──

  @Route("sc103/start")
  public static class StartView extends Div {
  }

  @Route("sc103/admin")
  @RequiresRole("ADMIN")
  public static class AdminView extends Div {
  }

  /** A route that is an error view as well; registered as a route only. */
  @Route("sc103/route-and-error")
  public static class RouteAndErrorView extends Div
      implements HasErrorParameter<UnsupportedOperationException> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event,
                                 ErrorParameter<UnsupportedOperationException> parameter) {
      return HttpStatus.INTERNAL_SERVER_ERROR.code();
    }
  }

  /** The browserless servlet; optionally without the core listeners, then bootstrap and starter. */
  private static final class ApplicationServlet extends MockVaadinServlet {
    private final boolean withCoreListeners;
    private Set<Part> installed;

    ApplicationServlet(Routes routes, boolean withCoreListeners) {
      super(routes, MockedUI::new);
      this.withCoreListeners = withCoreListeners;
    }

    @Override
    protected VaadinServletService createServletService(DeploymentConfiguration configuration) {
      VaadinServletService service = new MockService(this, configuration, MockedUI::new) {
        @Override
        protected Instantiator createInstantiator() throws ServiceException {
          Instantiator real = super.createInstantiator();
          return withCoreListeners ? real : withoutJCustosListeners(real);
        }
      };
      getRoutes().register((VaadinServletContext) service.getContext());
      try {
        service.init();
      } catch (ServiceException e) {
        throw new IllegalStateException(e);
      }
      VaadinJCustosBootstrap builder = VaadinSecurity.bootstrap()
          .mode(JCustosBootstrapMode.DEVELOPMENT)
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(new FakeAuthorizationService<String>());
      builder.install();
      installed = VaadinJCustosStarter.serviceInit(new ServiceInitEvent(service), StartView.class,
          Options.defaults());
      return service;
    }
  }

  /** The real listeners without those of jCustos. */
  private static Instantiator withoutJCustosListeners(Instantiator delegate) {
    return (Instantiator) Proxy.newProxyInstance(
        Instantiator.class.getClassLoader(), new Class<?>[] {Instantiator.class},
        (proxy, method, args) -> {
          if ("getServiceInitListeners".equals(method.getName()) && method.getParameterCount() == 0) {
            Stream<VaadinServiceInitListener> listeners = delegate.getServiceInitListeners();
            return listeners.filter(listener ->
                !listener.getClass().getName().startsWith("eu.jsentinel.jcustos."));
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }
}
