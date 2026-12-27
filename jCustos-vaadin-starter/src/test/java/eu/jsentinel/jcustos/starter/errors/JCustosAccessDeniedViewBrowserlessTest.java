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
package eu.jsentinel.jcustos.starter.errors;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authentication.assurance.vaadin.VaadinAuthenticationAssurance;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinJCustosBootstrap;
import eu.jsentinel.jcustos.dx.vaadin.bootstrap.VaadinSecurity;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import eu.jsentinel.jcustos.session.vaadin.VaadinSessionRevocation;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosServiceInit.Options;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosServiceInit.Part;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.Tag;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.router.NavigationEvent;
import com.vaadin.flow.router.NavigationTrigger;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinServletService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL209 (CWE-684, CWE-209, CWE-778): a navigation the authorisation listener denies is rerouted
 * to the error view for {@link SecurityException}. Until 00.87.00 jCustos registered none, so
 * the error view for {@code Exception} answered the denial - status 500 and an ERROR line per
 * denial - and the view of {@code .errorView(...)} was never used. Real bootstrap, real
 * {@code AuthorizationListener} of the service, real router with Vaadin's
 * {@link InternalServerError} among the error routes, a real subject with the role {@code USER}
 * on a route that requires {@code ADMIN}; no mocking framework.
 */
@DisplayName("SL209 - a denied navigation shows the access-denied view, not a server error")
class JCustosAccessDeniedViewBrowserlessTest {

  private final InMemorySubjectStore subjects = new InMemorySubjectStore();
  private final FakeAuthorizationService<String> authorization = new FakeAuthorizationService<>();
  private UI ui;
  private Set<Part> installedParts;

  @BeforeEach
  void start() {
    reset();
    SubjectStores.setSubjectStore(subjects);
    authorization.putRoles("alice", Set.of(new RoleName("USER")));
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
  @DisplayName("the view of .errorView(...) is shown for a denial, not InternalServerError")
  void configuredErrorView_isShown() {
    String log = capturingStdErr(() ->
        startVaadin(b -> b.errorView(MyAccessDeniedView.class), Options.defaults(), false));
    assertTrue(installedParts.contains(Part.ACCESS_DENIED_VIEW), installedParts + "\n" + log);

    String navigation = capturingStdErr(this::openAdmin);

    assertInstanceOf(MyAccessDeniedView.class, activeView(),
        "until 00.87.00 the configured view was never used");
    assertFalse(navigation.contains("Unhandled navigation error"), navigation);
  }

  @Test
  @DisplayName("without .errorView(...) JCustosAccessDeniedView answers: 403, no exception text, WARN")
  void defaultView_answers403WithoutTheException() {
    startVaadin(b -> { }, Options.defaults(), false);
    assertTrue(installedParts.contains(Part.ACCESS_DENIED_VIEW), installedParts.toString());

    String navigation = capturingStdErr(this::openAdmin);

    assertInstanceOf(JCustosAccessDeniedView.class, activeView(),
        "until 00.87.00 the error view for Exception answered with 500");
    String page = pageText();
    assertEquals(JCustosAccessDeniedView.FALLBACK_MESSAGE, activeView().getElement().getText());
    for (String leak : List.of("SecurityException", "Access denied", "\tat ", "root cause")) {
      assertFalse(page.contains(leak), "the page leaked '" + leak + "': " + page);
    }
    assertTrue(navigation.lines().anyMatch(line -> line.contains(" WARN ")
        && line.contains("Navigation denied, answered with 403")), navigation);
    assertFalse(navigation.lines().anyMatch(line -> line.contains(" ERROR ")
        && line.contains("navigation")), navigation);
    assertEquals(HttpStatus.FORBIDDEN.code(), statusOf(new JCustosAccessDeniedView()));
  }

  @Test
  @DisplayName("control: withoutAccessDeniedView() leaves the error view for Exception, status 500")
  void withoutAccessDeniedView_theServerErrorStays() {
    String log = capturingStdErr(() ->
        startVaadin(b -> { }, Options.defaults().withoutAccessDeniedView(), false));
    assertFalse(installedParts.contains(Part.ACCESS_DENIED_VIEW), installedParts.toString());
    assertTrue(log.contains("starter/access-denied-view-skipped ("
        + JCustosAccessDeniedView.NOT_WANTED + ")"), log);

    String navigation = capturingStdErr(this::openAdmin);

    assertInstanceOf(JCustosInternalErrorView.class, activeView(),
        "precondition: until 00.87.00 every denial ended here");
    assertTrue(navigation.contains("Unhandled navigation error"), navigation);
  }

  @Test
  @DisplayName("an error view of the application for SecurityException is kept; a different configured one is reported")
  void ownErrorView_isKept() {
    String log = capturingStdErr(() ->
        startVaadin(b -> b.errorView(MyAccessDeniedView.class), Options.defaults(), true));

    assertFalse(installedParts.contains(Part.ACCESS_DENIED_VIEW), installedParts.toString());
    assertTrue(log.contains(JCustosAccessDeniedView.ERROR_VIEW_CONFLICT), log);
    capturingStdErr(this::openAdmin);
    assertInstanceOf(ApplicationAccessDeniedView.class, activeView());
  }

  @Test
  @DisplayName("an error view of the application for SecurityException is kept over the default view")
  void ownErrorView_isKeptOverTheDefault() {
    String log = capturingStdErr(() -> startVaadin(b -> { }, Options.defaults(), true));

    assertTrue(log.contains(JCustosAccessDeniedView.OWN_ERROR_VIEW), log);
    capturingStdErr(this::openAdmin);
    assertInstanceOf(ApplicationAccessDeniedView.class, activeView());
  }

  // ── helpers ──

  private void openAdmin() {
    ui.navigate(AdminView.class);
    assertFalse(activeView() instanceof AdminView, "the denial itself holds");
  }

  private void startVaadin(Consumer<VaadinJCustosBootstrap> configuration, Options options,
                           boolean ownErrorView) {
    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(StartView.class, AdminView.class));
    routes.getErrorRoutes().add(InternalServerError.class);
    if (ownErrorView) {
      routes.getErrorRoutes().add(ApplicationAccessDeniedView.class);
    }
    ApplicationServlet servlet = new ApplicationServlet(routes, options, b -> {
      b.mode(JCustosBootstrapMode.DEVELOPMENT)
          .authentication(FakeAuthenticationService.forType(String.class))
          .authorization(authorization);
      configuration.accept(b);
    });
    MockVaadin.setup(MockedUI::new, servlet);
    installedParts = servlet.installed;
    ui = UI.getCurrent();
    ui.navigate(StartView.class);
    subjects.setCurrentSubject("alice", String.class);
  }

  private int statusOf(Component view) {
    NavigationEvent navigation = new NavigationEvent(ui.getInternals().getRouter(),
        new Location("sl209/admin"), ui, NavigationTrigger.PROGRAMMATIC);
    BeforeEnterEvent event = new BeforeEnterEvent(navigation, view.getClass(), List.of());
    @SuppressWarnings("unchecked")
    HasErrorParameter<SecurityException> errorView = (HasErrorParameter<SecurityException>) view;
    return errorView.setErrorParameter(event,
        new ErrorParameter<>(SecurityException.class, new SecurityException("Access denied")));
  }

  private HasElement activeView() {
    return ui.getInternals().getActiveRouterTargetsChain().getFirst();
  }

  private String pageText() {
    return activeView().getElement().getTextRecursively() + "\n"
        + ui.getElement().getTextRecursively();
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

  @Route("sl209/start")
  public static class StartView extends Div {
  }

  @Route("sl209/admin")
  @RequiresRole("ADMIN")
  public static class AdminView extends Div {
  }

  /** The access-denied view an operator passes to {@code .errorView(...)}. */
  @Tag(Tag.DIV)
  public static class MyAccessDeniedView extends Component
      implements HasErrorParameter<SecurityException> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event,
                                 ErrorParameter<SecurityException> parameter) {
      getElement().setText("No access.");
      return HttpStatus.FORBIDDEN.code();
    }
  }

  /** The application's own error view for SecurityException. */
  @Tag(Tag.DIV)
  public static class ApplicationAccessDeniedView extends Component
      implements HasErrorParameter<SecurityException> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event,
                                 ErrorParameter<SecurityException> parameter) {
      getElement().setText("Not for you.");
      return HttpStatus.FORBIDDEN.code();
    }
  }

  /** The browserless servlet; bootstraps and wires the starter at service init. */
  private static final class ApplicationServlet extends MockVaadinServlet {
    private final Options options;
    private final Consumer<VaadinJCustosBootstrap> bootstrap;
    private Set<Part> installed;

    ApplicationServlet(Routes routes, Options options, Consumer<VaadinJCustosBootstrap> bootstrap) {
      super(routes, MockedUI::new);
      this.options = options;
      this.bootstrap = bootstrap;
    }

    @Override
    protected VaadinServletService createServletService(DeploymentConfiguration configuration) {
      VaadinServletService service = super.createServletService(configuration);
      VaadinJCustosBootstrap builder = VaadinSecurity.bootstrap();
      bootstrap.accept(builder);
      builder.install();
      installed = VaadinJCustosStarter.serviceInit(new ServiceInitEvent(service), StartView.class,
          options);
      return service;
    }
  }
}
