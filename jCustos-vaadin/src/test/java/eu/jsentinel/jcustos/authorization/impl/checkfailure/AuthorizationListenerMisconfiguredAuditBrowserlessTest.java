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
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.PrintStream;
import java.io.OutputStream;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * SC082 (CWE-778): a navigation refused because its decision could not be taken leaves an
 * {@code AccessDenied} with the reason {@code Misconfigured:<exception class>} and the simple
 * class name of the navigation target as route - the key of the method path (SB13) and of the
 * REST filter. Until 00.86.00 a restriction that could not be resolved (more than one restriction
 * on a class) left the listener as an exception and no audit event.
 *
 * <p>Production mode on the browserless servlet stand-ins, a real router, the jCustos listeners
 * registered through {@code META-INF/services}, Vaadin's {@link InternalServerError} as the
 * error view, the {@code RecordingAuditSink} of {@code jCustos-test}. No mocking framework.
 */
@DisplayName("SC082 - the Vaadin AuthorizationListener audits a refusal by exception as Misconfigured")
class AuthorizationListenerMisconfiguredAuditBrowserlessTest {

  private static final String PRODUCTION_MODE_PROPERTY = "vaadin.productionMode";
  private static final String REASON = "Misconfigured:java.lang.IllegalStateException";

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
    routes.getRoutes().addAll(List.of(StartView.class, DoublyRestrictedView.class,
        FailingView.class, DeniedView.class));
    routes.getErrorRoutes().add(InternalServerError.class);
    MockVaadin.setup(MockedUI::new, new MockVaadinServlet(routes, MockedUI::new));
    ui = UI.getCurrent();
    ui.navigate(StartView.class);
    audit.clear();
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
  @DisplayName("(2) a route class with two restrictions: not rendered, one AccessDenied Misconfigured, route = simple class name")
  void twoRestrictions_areAudited() {
    quietly(() -> ui.navigate(DoublyRestrictedView.ROUTE));

    assertFalse(activeView() instanceof DoublyRestrictedView, "the view must not be rendered");
    assertInstanceOf(InternalServerError.class, activeView());
    AccessDenied denied = audit.single(AccessDenied.class);
    assertEquals(REASON, denied.reason(), "until 00.86.00 no event at all");
    assertEquals(DoublyRestrictedView.class.getSimpleName(), denied.route());
    assertNull(denied.subjectId());
  }

  @Test
  @DisplayName("(1) an evaluator that throws: one AccessDenied Misconfigured with the simple class name as route")
  void throwingEvaluator_isAudited() {
    quietly(() -> ui.navigate(FailingView.ROUTE));

    assertFalse(activeView() instanceof FailingView);
    AccessDenied denied = audit.single(AccessDenied.class);
    assertEquals(REASON, denied.reason());
    assertEquals(FailingView.class.getSimpleName(), denied.route());
  }

  @Test
  @DisplayName("(3) an ordinary denial stays one AccessDenied with its own reason, no Misconfigured besides")
  void ordinaryDenial_isNotMisconfigured() {
    quietly(() -> ui.navigate(DeniedView.ROUTE));

    assertFalse(activeView() instanceof DeniedView);
    AccessDenied denied = audit.single(AccessDenied.class);
    assertFalse(denied.reason().startsWith("Misconfigured:"), denied.reason());
  }

  // ── helpers ──

  private HasElement activeView() {
    return ui.getInternals().getActiveRouterTargetsChain().getFirst();
  }

  /** The listener logs the failure with its stack trace on {@code System.err}; keep the build log readable. */
  private static void quietly(Runnable action) {
    PrintStream original = System.err;
    System.setErr(new PrintStream(OutputStream.nullOutputStream()));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
  }

  // ── fixtures ──

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(FailingEvaluator.class)
  public @interface FailingGuarded {
  }

  /** An evaluator whose backend is down. */
  public static final class FailingEvaluator implements AccessEvaluator<FailingGuarded> {
    @Override
    public AccessDecision evaluate(AccessContext context, FailingGuarded annotation) {
      throw new IllegalStateException("backend down");
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(DenyingEvaluator.class)
  public @interface DenyingGuarded {
  }

  /** Denies every navigation. */
  public static final class DenyingEvaluator implements AccessEvaluator<DenyingGuarded> {
    @Override
    public AccessDecision evaluate(AccessContext context, DenyingGuarded annotation) {
      return AccessDecision.deniedWithError(SecurityException.class, "Access denied");
    }
  }

  @Route("sc082/start")
  public static class StartView extends Div {
  }

  @Route(DoublyRestrictedView.ROUTE)
  @RequiresRole("ADMIN")
  @RequiresPermission("reports:read")
  public static class DoublyRestrictedView extends Div {
    static final String ROUTE = "sc082/doubly-restricted";
  }

  @Route(FailingView.ROUTE)
  @FailingGuarded
  public static class FailingView extends Div {
    static final String ROUTE = "sc082/failing";
  }

  @Route(DeniedView.ROUTE)
  @DenyingGuarded
  public static class DeniedView extends Div {
    static final String ROUTE = "sc082/denied";
  }
}
