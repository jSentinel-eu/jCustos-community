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
package eu.jsentinel.jcustos.authorization.impl.checkfailure;

import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authorization.NavigationCheckFailedException;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC095 (CWE-209, CWE-497): a route-dependent access check that fails - an evaluator that
 * throws or cannot be instantiated, an error type without an accessible no-argument
 * constructor - never puts its exception in front of the visitor. The Vaadin service runs in
 * production mode on the browserless servlet stand-ins, with a real router, the jCustos
 * listeners registered through {@code META-INF/services} and Vaadin's
 * {@link InternalServerError} as the error view for every exception, as in an application
 * without an error view of its own. Until 00.87.00 that view showed the message or the root
 * cause of the exception. No mocking framework; the log is the slf4j-simple output on
 * {@code System.err}.
 */
@DisplayName("SC095 - a failing access check shows a reference, not its exception")
class NavigationFailureDisclosureBrowserlessTest {

  private static final String PRODUCTION_MODE_PROPERTY = "vaadin.productionMode";
  private static final String LEAK = "policy backend connection to "
      + "jdbc:postgresql://db.internal:5432/sessions refused";
  private static final Pattern PAGE_REFERENCE =
      Pattern.compile(Pattern.quote(NavigationCheckFailedException.MESSAGE_PREFIX) + "([A-Z2-7]{16})");
  private static final List<String> LEAKS = List.of("db.internal", "jdbc:", "IllegalStateException",
      "ConnectException", "root cause", "secret-config");

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private UI ui;

  @BeforeEach
  void start() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    JCustosServiceResolver.setJCustosAuditService(audit);
    System.setProperty(PRODUCTION_MODE_PROPERTY, "true");
    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(HomeView.class, ReportsView.class, ConstructorView.class,
        TenantView.class, TenantNoMessageView.class));
    routes.getErrorRoutes().add(InternalServerError.class);
    MockVaadin.setup(MockedUI::new, new MockVaadinServlet(routes, MockedUI::new));
    assertTrue(VaadinService.getCurrent().getDeploymentConfiguration().isProductionMode(),
        "precondition: production mode");
    ui = UI.getCurrent();
    ui.navigate(HomeView.class);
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

  @Test
  @DisplayName("an evaluator that throws: the page shows the reference of the log line, no message, no cause")
  void throwingEvaluator_showsTheReference() {
    String log = capturingStdErr(() -> ui.navigate(ReportsView.ROUTE));

    assertNotOn(ReportsView.class);
    String reference = assertReferencePage();
    assertTrue(log.contains("Access check for " + ReportsView.ROUTE + " failed, reference " + reference),
        "the log names the reference shown: " + log);
    assertTrue(log.contains(LEAK), "the log keeps the message");
    assertTrue(log.contains("\tat " + BackendEvaluator.class.getName()), "the log keeps the stack trace");
    AccessDenied denied = audit.single(AccessDenied.class);
    assertEquals("Misconfigured:java.lang.IllegalStateException", denied.reason(),
        "the audit names the exception class only");
  }

  @Test
  @DisplayName("an evaluator whose constructor throws: the same reference page")
  void throwingInstantiation_showsTheReference() {
    String log = capturingStdErr(() -> ui.navigate(ConstructorView.ROUTE));

    assertNotOn(ConstructorView.class);
    String reference = assertReferencePage();
    assertTrue(log.contains("reference " + reference), log);
    assertTrue(audit.single(AccessDenied.class).reason().startsWith("Misconfigured:"));
  }

  @Test
  @DisplayName("an error type with a private constructor: the generic denial, no reflection details")
  void privateErrorType_withMessage_genericDenial() {
    String log = capturingStdErr(() -> ui.navigate(TenantView.ROUTE));

    assertNotOn(TenantView.class);
    String page = pageText();
    for (String leak : List.of("IllegalAccessException", "VaadinAccessDecisionMapper",
        "TenantDeniedException", "root cause", "private")) {
      assertFalse(page.contains(leak), "the page leaked '" + leak + "': " + page);
    }
    assertTrue(page.contains("Access denied"), page);
    assertTrue(log.contains("The error type " + TenantDeniedException.class.getName()
        + " of an access denial cannot be instantiated"), log);
  }

  @Test
  @DisplayName("an error type with a private constructor and no message: no 'Unable to create an instance'")
  void privateErrorType_withoutMessage_genericDenial() {
    capturingStdErr(() -> ui.navigate(TenantNoMessageView.ROUTE));

    assertNotOn(TenantNoMessageView.class);
    String page = pageText();
    assertFalse(page.contains("Unable to create an instance"), page);
    assertFalse(page.contains("TenantDeniedException"), page);
    assertTrue(page.contains("Access denied"), page);
  }

  // ── helpers ──

  private String assertReferencePage() {
    assertInstanceOf(InternalServerError.class, activeView(), "the error view for SecurityException");
    String page = pageText();
    for (String leak : LEAKS) {
      assertFalse(page.contains(leak), "the page leaked '" + leak + "': " + page);
    }
    Matcher matcher = PAGE_REFERENCE.matcher(page);
    assertTrue(matcher.find(), "the page shows a reference: " + page);
    return matcher.group(1);
  }

  private void assertNotOn(Class<?> protectedView) {
    assertFalse(protectedView.isInstance(activeView()), "the protected view must not be rendered");
  }

  private HasElement activeView() {
    return ui.getInternals().getActiveRouterTargetsChain().getFirst();
  }

  private String pageText() {
    return activeView().getElement().getTextRecursively();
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

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(BackendEvaluator.class)
  public @interface BackendGuarded {
  }

  /** Consults a policy backend that is down. */
  public static final class BackendEvaluator implements AccessEvaluator<BackendGuarded> {
    @Override
    public AccessDecision evaluate(AccessContext context, BackendGuarded annotation) {
      throw new IllegalStateException(LEAK, new ConnectException("db.internal:5432"));
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(FailingConstructorEvaluator.class)
  public @interface ConstructorGuarded {
  }

  /** An evaluator whose construction fails. */
  public static final class FailingConstructorEvaluator implements AccessEvaluator<ConstructorGuarded> {
    public FailingConstructorEvaluator() {
      throw new IllegalStateException("secret-config db.internal");
    }

    @Override
    public AccessDecision evaluate(AccessContext context, ConstructorGuarded annotation) {
      return AccessDecision.granted();
    }
  }

  /** An error type with only a private constructor. */
  public static final class TenantDeniedException extends RuntimeException {
    private TenantDeniedException() {
      super("tenant");
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(PrivateErrorEvaluator.class)
  public @interface TenantGuarded {
  }

  public static final class PrivateErrorEvaluator implements AccessEvaluator<TenantGuarded> {
    @Override
    public AccessDecision evaluate(AccessContext context, TenantGuarded annotation) {
      return AccessDecision.deniedWithError(TenantDeniedException.class, "tenant");
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(PrivateErrorNoMessageEvaluator.class)
  public @interface TenantNoMessageGuarded {
  }

  public static final class PrivateErrorNoMessageEvaluator implements AccessEvaluator<TenantNoMessageGuarded> {
    @Override
    public AccessDecision evaluate(AccessContext context, TenantNoMessageGuarded annotation) {
      return AccessDecision.deniedWithError(TenantDeniedException.class, null);
    }
  }

  @Route("sc095/home")
  public static class HomeView extends Div {
  }

  @Route(ReportsView.ROUTE)
  @BackendGuarded
  public static class ReportsView extends Div {
    static final String ROUTE = "sc095/reports";
  }

  @Route(ConstructorView.ROUTE)
  @ConstructorGuarded
  public static class ConstructorView extends Div {
    static final String ROUTE = "sc095/constructor";
  }

  @Route(TenantView.ROUTE)
  @TenantGuarded
  public static class TenantView extends Div {
    static final String ROUTE = "sc095/tenant";
  }

  @Route(TenantNoMessageView.ROUTE)
  @TenantNoMessageGuarded
  public static class TenantNoMessageView extends Div {
    static final String ROUTE = "sc095/tenant-no-message";
  }
}
