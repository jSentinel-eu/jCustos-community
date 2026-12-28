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

import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosServiceInit.Options;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosServiceInit.Part;
import eu.jsentinel.jcustos.starter.profile.VaadinJCustosStarter;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.function.DeploymentConfiguration;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.BeforeEnterObserver;
import com.vaadin.flow.router.BeforeEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.HasUrlParameter;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.ServiceInitEvent;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL213 (CWE-209): an exception thrown while a view is created or entered never reaches the
 * session's error handler; Vaadin's router shows the error view registered for it. With the
 * starter installed through {@link VaadinJCustosStarter#serviceInit}, that view is
 * {@link JCustosInternalErrorView}: the page shows a reference, the log the stack trace. The
 * Vaadin service runs on the browserless servlet stand-ins with a real router and Vaadin's
 * {@link InternalServerError} among the error routes, as in every application. No mocking
 * framework; log output is read from {@code System.err}, where slf4j-simple writes it.
 */
@DisplayName("SL213 - an exception while entering a view shows a reference, not its root cause")
class JCustosInternalErrorViewBrowserlessTest {

  private static final String PRODUCTION_MODE_PROPERTY = "vaadin.productionMode";
  private static final String SECRET = "pw-SECRET-4711";
  private static final String LEAKY_MESSAGE =
      "UPDATE accounts SET password='" + SECRET + "' failed for alice@example.test";
  private static final Pattern LOGGED_REFERENCE =
      Pattern.compile("Unhandled navigation error, reference ([A-Z2-7]{16})");
  private static final List<String> LEAKS =
      List.of(SECRET, "example.test", "UPDATE accounts", "root cause", "IllegalStateException");

  private UI ui;
  private Set<Part> installedParts;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  @AfterEach
  void stop() {
    try {
      MockVaadin.tearDown();
    } finally {
      System.clearProperty(PRODUCTION_MODE_PROPERTY);
      JCustosServiceResolver.resetAll();
      SubjectStores.reset();
    }
  }

  @ParameterizedTest(name = "productionMode={0}")
  @ValueSource(booleans = {true, false})
  @DisplayName("a constructor that throws: the reference page, the stack trace in the log")
  void throwingConstructor_showsTheReference(boolean productionMode) {
    startVaadin(productionMode, Options.defaults(), false);

    String log = capturingStdErr(() -> ui.navigate(ConstructorFailingView.class));

    assertReferencePage(log, ConstructorFailingView.class);
  }

  @ParameterizedTest(name = "productionMode={0}")
  @ValueSource(booleans = {true, false})
  @DisplayName("a beforeEnter that throws with a leaking cause: the reference page")
  void throwingBeforeEnter_showsTheReference(boolean productionMode) {
    startVaadin(productionMode, Options.defaults(), false);

    String log = capturingStdErr(() -> ui.navigate(BeforeEnterFailingView.class));

    assertReferencePage(log, BeforeEnterFailingView.class);
  }

  @ParameterizedTest(name = "productionMode={0}")
  @ValueSource(booleans = {true, false})
  @DisplayName("a setParameter that throws: the reference page")
  void throwingSetParameter_showsTheReference(boolean productionMode) {
    startVaadin(productionMode, Options.defaults(), false);

    String log = capturingStdErr(() -> ui.navigate(ParameterFailingView.class, "4711"));

    assertReferencePage(log, ParameterFailingView.class);
  }

  @Test
  @DisplayName("control: withoutErrorView() keeps Vaadin's InternalServerError, which writes the root cause into the page")
  void withoutErrorView_internalServerErrorStays() {
    String startLog = capturingStdErr(() -> startVaadin(true, Options.defaults().withoutErrorView(), false));

    assertFalse(installedParts.contains(Part.ERROR_VIEW), installedParts.toString());
    assertTrue(startLog.contains("starter/error-view-skipped"), startLog);
    capturingStdErr(() -> ui.navigate(ConstructorFailingView.class));
    assertInstanceOf(InternalServerError.class, activeView());
    assertFalse(activeView() instanceof JCustosInternalErrorView);
    assertTrue(pageText().contains(SECRET),
        "precondition: until 00.87.00 this page was shown, in production mode as well: " + pageText());
  }

  @Test
  @DisplayName("an error view of the application for Exception is kept; the part is reported as skipped")
  void ownErrorView_isKept() {
    String startLog = capturingStdErr(() -> startVaadin(true, Options.defaults(), true));

    assertFalse(installedParts.contains(Part.ERROR_VIEW), installedParts.toString());
    assertTrue(startLog.contains(JCustosInternalErrorView.OWN_ERROR_VIEW), startLog);
    capturingStdErr(() -> ui.navigate(ConstructorFailingView.class));
    assertInstanceOf(ApplicationErrorView.class, activeView());
  }

  @Test
  @DisplayName("the default installation reports the part and keeps the session's error handler")
  void defaults_reportTheErrorViewAndTheHandler() {
    startVaadin(true, Options.defaults(), false);

    assertTrue(installedParts.contains(Part.ERROR_VIEW), installedParts.toString());
    assertTrue(installedParts.contains(Part.ERROR_HANDLER), installedParts.toString());
    assertInstanceOf(JCustosErrorHandler.class, ui.getSession().getErrorHandler());
  }

  @ParameterizedTest(name = "productionMode={0}")
  @ValueSource(booleans = {true, false})
  @DisplayName("SC095: an access check that fails shows the reference the authorisation listener logged")
  void failingAccessCheck_showsTheListenersReference(boolean productionMode) {
    startVaadin(productionMode, Options.defaults(), false);

    String log = capturingStdErr(() -> ui.navigate(CheckFailingView.ROUTE));

    assertFalse(activeView() instanceof CheckFailingView, "the protected view is not rendered");
    assertInstanceOf(JCustosAccessDeniedView.class, activeView(),
        "the denial ends in the error view for SecurityException");
    Matcher logged = Pattern.compile("Access check for " + CheckFailingView.ROUTE
        + " failed, reference ([A-Z2-7]{16})").matcher(log);
    assertTrue(logged.find(), "the listener logs the failure with a reference: " + log);
    assertEquals(MessageFormat.format(JCustosErrorHandler.FALLBACK_MESSAGE, logged.group(1)),
        activeView().getElement().getText(), "exactly the logged reference is shown");
    for (String leak : LEAKS) {
      assertFalse(pageText().contains(leak), "the page leaked '" + leak + "': " + pageText());
    }
    assertTrue(log.contains(LEAKY_MESSAGE), "the log keeps the message");
  }

  // ── helpers ──

  private void assertReferencePage(String log, Class<? extends Component> failingView) {
    assertInstanceOf(JCustosInternalErrorView.class, activeView(),
        "until 00.87.00 Vaadin's InternalServerError was shown");
    Matcher logged = LOGGED_REFERENCE.matcher(log);
    assertTrue(logged.find(), "the error is logged with a reference: " + log);
    String reference = logged.group(1);
    assertEquals(MessageFormat.format(JCustosErrorHandler.FALLBACK_MESSAGE, reference),
        activeView().getElement().getText(), "the page shows the reference sentence and nothing else");
    for (String leak : LEAKS) {
      assertFalse(pageText().contains(leak), "the page leaked '" + leak + "': " + pageText());
    }
    assertTrue(log.contains(LEAKY_MESSAGE), "the log keeps the message");
    assertTrue(log.contains("\tat " + failingView.getName()), "the log keeps the stack trace: " + log);
  }

  private void startVaadin(boolean productionMode, Options options, boolean ownErrorView) {
    System.setProperty(PRODUCTION_MODE_PROPERTY, Boolean.toString(productionMode));
    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(StartView.class, ConstructorFailingView.class,
        BeforeEnterFailingView.class, ParameterFailingView.class, CheckFailingView.class));
    routes.getErrorRoutes().add(InternalServerError.class);
    if (ownErrorView) {
      routes.getErrorRoutes().add(ApplicationErrorView.class);
    }
    ApplicationServlet servlet = new ApplicationServlet(routes, options);
    MockVaadin.setup(MockedUI::new, servlet);
    installedParts = servlet.installed;
    assertEquals(productionMode, VaadinService.getCurrent().getDeploymentConfiguration().isProductionMode(),
        "precondition: the service runs in the intended mode");
    ui = UI.getCurrent();
    ui.navigate(StartView.class);
  }

  private HasElement activeView() {
    return ui.getInternals().getActiveRouterTargetsChain().getFirst();
  }

  private String pageText() {
    return activeView().getElement().getTextRecursively() + "\n" + ui.getElement().getTextRecursively();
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

  @Route("sl213/start")
  public static class StartView extends Div {
  }

  @Route("sl213/constructor")
  public static class ConstructorFailingView extends Div {
    public ConstructorFailingView() {
      throw new IllegalStateException(LEAKY_MESSAGE);
    }
  }

  @Route("sl213/before-enter")
  public static class BeforeEnterFailingView extends Div implements BeforeEnterObserver {
    @Override
    public void beforeEnter(BeforeEnterEvent event) {
      throw new IllegalStateException("load failed", new RuntimeException(LEAKY_MESSAGE));
    }
  }

  @Route("sl213/parameter")
  public static class ParameterFailingView extends Div implements HasUrlParameter<String> {
    @Override
    public void setParameter(BeforeEvent event, String parameter) {
      throw new IllegalStateException(LEAKY_MESSAGE);
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(FailingEvaluator.class)
  public @interface FailingCheck {
  }

  /** An evaluator whose policy backend is down (SC095). */
  public static final class FailingEvaluator implements AccessEvaluator<FailingCheck> {
    @Override
    public AccessDecision evaluate(AccessContext context, FailingCheck annotation) {
      throw new IllegalStateException(LEAKY_MESSAGE);
    }
  }

  @Route(CheckFailingView.ROUTE)
  @FailingCheck
  public static class CheckFailingView extends Div {
    static final String ROUTE = "sl213/check-failing";
  }

  /** The application's own error view for every exception. */
  public static class ApplicationErrorView extends Div implements HasErrorParameter<Exception> {
    @Override
    public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<Exception> parameter) {
      setText("Something went wrong.");
      return 500;
    }
  }

  /** The browserless servlet; wires the starter at service init like an application does. */
  private static final class ApplicationServlet extends MockVaadinServlet {
    private final Options options;
    private Set<Part> installed;

    ApplicationServlet(Routes routes, Options options) {
      super(routes, MockedUI::new);
      this.options = options;
    }

    @Override
    protected VaadinServletService createServletService(DeploymentConfiguration configuration) {
      VaadinServletService service = super.createServletService(configuration);
      installed = VaadinJCustosStarter.serviceInit(new ServiceInitEvent(service), StartView.class, options);
      return service;
    }
  }
}
