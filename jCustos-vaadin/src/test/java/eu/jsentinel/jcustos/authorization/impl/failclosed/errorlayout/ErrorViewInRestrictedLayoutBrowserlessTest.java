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
package eu.jsentinel.jcustos.authorization.impl.failclosed.errorlayout;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authorization.DeniedErrorNavigationException;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.impl.AuthorizationListenerAccess;
import eu.jsentinel.jcustos.authorization.impl.failclosed.ScopedErrorViewFilter;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.ViewPackages;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.BeforeEnterEvent;
import com.vaadin.flow.router.ErrorNavigationEvent;
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Location;
import com.vaadin.flow.router.NavigationTrigger;
import com.vaadin.flow.router.ParentLayout;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.router.RouteParameters;
import com.vaadin.flow.router.Router;
import com.vaadin.flow.router.RouterLayout;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB62 (CWE-636, CWE-285): an application error view inside a restricted
 * {@link RouterLayout}. The first navigation is denied with the error decision; on the error
 * navigation the same layout restriction denies again, and the error view for that denial is
 * the error view in progress. Vaadin skips a reroute to the navigation in progress, so the
 * fail-closed fallback used to render the error view inside the restricted layout for the
 * very visitor the layout denies.
 * <p>
 * Driven through {@code UI.navigate} over the real router, the real
 * {@code AuthorizationListener}, a real {@link AccessEvaluator} and a recording audit sink.
 * The error view of this package is admitted to the route registry only for this test
 * ({@link ScopedErrorViewFilter}).
 */
@DisplayName("SB62 - an error view inside a restricted layout is never rendered for a denied visitor")
@ViewPackages
class ErrorViewInRestrictedLayoutBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    LoginListeners.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    AdminLayout.INSTANCES.set(0);
    SecretView.INSTANCES.set(0);
    AccessDeniedView.INSTANCES.set(0);
    ScopedErrorViewFilter.reset();
    ScopedErrorViewFilter.enable(AccessDeniedView.class);
    super.initVaadinEnvironment();
  }

  @AfterEach
  void cleanUp() {
    ScopedErrorViewFilter.reset();
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    LoginListeners.reset();
  }

  private static List<HasElement> activeChain() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain;
  }

  /** A real before-enter event of the error navigation to {@link AccessDeniedView}. */
  private static BeforeEnterEvent errorNavigationToAccessDeniedView() {
    UI ui = UI.getCurrent();
    Router router = ui.getInternals().getRouter();
    ErrorNavigationEvent navigation = new ErrorNavigationEvent(router,
        new Location(SecretView.ROUTE), ui, NavigationTrigger.PROGRAMMATIC,
        new ErrorParameter<>(SecurityException.class, new SecurityException("Access denied")));
    return new BeforeEnterEvent(navigation, AccessDeniedView.class, RouteParameters.empty(),
        List.of(AdminLayout.class));
  }

  @Test
  @DisplayName("precondition: the error view for SecurityException is the error view inside the restricted layout")
  void precondition_errorViewIsRegistered() {
    var target = UI.getCurrent().getInternals().getRouter()
        .getErrorNavigationTarget(new SecurityException("probe"));

    assertTrue(target.isPresent());
    assertEquals(AccessDeniedView.class, target.get().getNavigationTarget());
  }

  @Test
  @DisplayName("a denied visitor gets neither the restricted layout nor the error view inside it")
  void deniedNavigation_rendersNothingOfTheRestrictedLayout() {
    UI.getCurrent().navigate(SecretView.ROUTE);

    assertEquals(0, SecretView.INSTANCES.get(), "the protected view must never be instantiated");
    assertEquals(0, AdminLayout.INSTANCES.get(),
        "the restricted layout must never be instantiated for a denied visitor");
    assertEquals(0, AccessDeniedView.INSTANCES.get(),
        "the error view inside the restricted layout must never be instantiated");
    List<HasElement> chain = activeChain();
    assertTrue(chain.stream().noneMatch(AdminLayout.class::isInstance),
        "the active chain must not contain the restricted layout: " + chain);
    assertInstanceOf(InternalServerError.class, chain.get(0),
        "Vaadin falls back to its built-in error view");
    // The denial of SecretView, the denied error navigation, and the error navigation Vaadin
    // starts for DeniedErrorNavigationException (a SecurityException) - also denied, also
    // aborted, after which Vaadin falls back to InternalServerError.
    assertEquals(List.of("SecretView", "AccessDeniedView", "AccessDeniedView"),
        audit.all(AccessDenied.class).stream().map(AccessDenied::route).toList());
  }

  @Test
  @DisplayName("post-condition: a denial left without a target on the denied error navigation aborts the navigation")
  void postCondition_errorNavigationToItself_aborts() {
    BeforeEnterEvent event = errorNavigationToAccessDeniedView();
    assertTrue(event.isErrorEvent(), "precondition: an error navigation");

    assertThrows(DeniedErrorNavigationException.class, () ->
        AuthorizationListenerAccess.failClosedIfUnhandled(
            AccessDecision.deniedWithError(SecurityException.class, "Access denied"), event));
    assertFalse(event.hasRerouteTarget(), "no reroute to the navigation in progress is set");
  }

  @Test
  @DisplayName("mapper: the error decision on the denied error navigation aborts instead of rerouting to itself")
  void mapper_errorDecisionToItself_aborts() {
    BeforeEnterEvent event = errorNavigationToAccessDeniedView();

    DeniedErrorNavigationException aborted = assertThrows(DeniedErrorNavigationException.class,
        () -> AuthorizationListenerAccess.applyMapper(
            AccessDecision.deniedWithError(SecurityException.class, "Access denied"), event));
    assertEquals("Access denied", aborted.getMessage(), "the message stays generic");
    assertFalse(event.hasRerouteTarget());
  }

  @Test
  @DisplayName("wouldRerouteToItself: true on the error navigation to the error view, false on the protected route")
  void wouldRerouteToItself() {
    assertTrue(AuthorizationListenerAccess.wouldRerouteToItself(
        errorNavigationToAccessDeniedView(), new SecurityException()));

    UI ui = UI.getCurrent();
    BeforeEnterEvent routeEvent = new BeforeEnterEvent(ui.getInternals().getRouter(),
        NavigationTrigger.PROGRAMMATIC, new Location(SecretView.ROUTE), SecretView.class, ui,
        List.of(AdminLayout.class));
    assertFalse(AuthorizationListenerAccess.wouldRerouteToItself(
        routeEvent, new SecurityException()));
  }

  // ── Fixtures ───────────────────────────────────────────────────

  /** Denies every visitor with the error decision - what {@code Forbidden} is mapped to. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(DenyWithErrorEvaluator.class)
  public @interface AdminsOnly {
  }

  /** Evaluator of {@link AdminsOnly}; instantiated by Vaadin's instantiator. */
  public static class DenyWithErrorEvaluator implements AccessEvaluator<AdminsOnly> {
    @Override
    public AccessDecision evaluate(AccessContext context, AdminsOnly annotation) {
      return AccessDecision.deniedWithError(SecurityException.class, "Access denied");
    }
  }

  /** The restricted application shell. */
  @AdminsOnly
  public static class AdminLayout extends Div implements RouterLayout {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public AdminLayout() {
      INSTANCES.incrementAndGet();
      add(new Div("ADMIN MENU"));
    }
  }

  @Route(value = SecretView.ROUTE, layout = AdminLayout.class)
  public static class SecretView extends Div {
    static final String ROUTE = "fc-errlayout/admin/secret";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public SecretView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** The application's access-denied page, rendered inside the restricted shell. */
  @ScopedErrorViewFilter.Scoped
  @ParentLayout(AdminLayout.class)
  public static class AccessDeniedView extends Div implements HasErrorParameter<SecurityException> {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public AccessDeniedView() {
      INSTANCES.incrementAndGet();
    }

    @Override
    public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<SecurityException> parameter) {
      setText("You are not allowed to see this page.");
      return HttpStatus.FORBIDDEN.code();
    }
  }
}
