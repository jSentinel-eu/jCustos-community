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
package eu.jsentinel.jcustos.authorization.impl.failclosed.errorview;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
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
import com.vaadin.flow.router.ErrorParameter;
import com.vaadin.flow.router.HasErrorParameter;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Route;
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

/**
 * SB62 (CWE-636, CWE-285): the restriction sits on the application error view itself, not on
 * a layout. A visitor the restriction denies used to get the error view rendered after all,
 * because the fail-closed fallback rerouted the denied error navigation to itself and Vaadin
 * skipped that reroute.
 * <p>
 * Real router, real {@code AuthorizationListener}, real evaluator, recording audit sink; the
 * error view is admitted to the route registry only for this test
 * ({@link ScopedErrorViewFilter}).
 */
@DisplayName("SB62 - a restricted error view is never rendered for a visitor its restriction denies")
@ViewPackages
class RestrictedErrorViewBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    LoginListeners.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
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

  @Test
  @DisplayName("the denied navigation ends in Vaadin's built-in error view; the restricted error view is never instantiated")
  void deniedNavigation_restrictedErrorViewIsNotRendered() {
    UI.getCurrent().navigate(SecretView.ROUTE);

    assertEquals(0, SecretView.INSTANCES.get(), "the protected view must never be instantiated");
    assertEquals(0, AccessDeniedView.INSTANCES.get(),
        "the restricted error view must never be instantiated for a visitor it denies");
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty());
    assertInstanceOf(InternalServerError.class, chain.get(0));
    assertEquals(List.of("SecretView", "AccessDeniedView", "AccessDeniedView"),
        audit.all(AccessDenied.class).stream().map(AccessDenied::route).toList());
  }

  // ── Fixtures ───────────────────────────────────────────────────

  /** Denies every visitor with the error decision. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(DenyWithErrorEvaluator.class)
  public @interface StaffOnly {
  }

  /** Evaluator of {@link StaffOnly}; instantiated by Vaadin's instantiator. */
  public static class DenyWithErrorEvaluator implements AccessEvaluator<StaffOnly> {
    @Override
    public AccessDecision evaluate(AccessContext context, StaffOnly annotation) {
      return AccessDecision.deniedWithError(SecurityException.class, "Access denied");
    }
  }

  @StaffOnly
  @Route(SecretView.ROUTE)
  public static class SecretView extends Div {
    static final String ROUTE = "fc-errview/secret";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public SecretView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** An error view without a layout that carries a restriction of its own. */
  @StaffOnly
  @ScopedErrorViewFilter.Scoped
  public static class AccessDeniedView extends Div implements HasErrorParameter<SecurityException> {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public AccessDeniedView() {
      INSTANCES.incrementAndGet();
    }

    @Override
    public int setErrorParameter(BeforeEnterEvent event, ErrorParameter<SecurityException> parameter) {
      setText("Access denied.");
      return HttpStatus.FORBIDDEN.code();
    }
  }
}
