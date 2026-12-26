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
package eu.jsentinel.jcustos.authorization.impl.misbound;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.ViewPackages;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.router.RouterLayout;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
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
 * SL021 (CWE-1188, CWE-862) through Browserless navigation: a route, or the layout of a route,
 * carries a consumer-defined restriction whose {@code @JCustosAnnotation} names a class that is
 * no evaluator. The scanner used to take that binding for "no restriction", so the view was
 * served to an anonymous visitor. Now the navigation is refused and the view is never
 * instantiated. A binding declared {@code ADVICE} stays no restriction. The real router, the
 * real {@code AuthorizationListener}; the route registry holds only the fixtures of this
 * package.
 */
@DisplayName("SL021 - a route with a restriction bound to a non-evaluator is not served")
@ViewPackages
class MisboundRestrictionBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    LoginListeners.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setLoginRouteName("mb/signin");
    MisboundView.INSTANCES.set(0);
    ViewInMisboundLayout.INSTANCES.set(0);
    MisboundLayout.INSTANCES.set(0);
    AdvisedView.INSTANCES.set(0);
    super.initVaadinEnvironment();
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    LoginListeners.reset();
  }

  /** Navigates; a refusal may surface as an exception of the navigation or as an error view. */
  private static void navigate(String route) {
    try {
      UI.getCurrent().navigate(route);
    } catch (RuntimeException refused) {
      // the refusal of the listener, propagated by the router - the view is not served either way
    }
  }

  private static List<HasElement> activeChain() {
    return UI.getCurrent().getInternals().getActiveRouterTargetsChain();
  }

  @Test
  @DisplayName("a misbound restriction on the view: the view is never instantiated")
  void misboundView_isNotServed() {
    navigate("mb/misbound");

    assertEquals(0, MisboundView.INSTANCES.get(),
        "up to 00.86.00 the view was served to anybody");
    assertFalse(activeChain().stream().anyMatch(MisboundView.class::isInstance));
    assertInstanceOf(InternalServerError.class, activeChain().getFirst(),
        "refused as broken, not as a route that does not exist");
  }

  @Test
  @DisplayName("a misbound restriction on the layout: neither layout nor view is instantiated")
  void misboundLayout_isNotServed() {
    navigate("mb/in-misbound-layout");

    assertEquals(0, ViewInMisboundLayout.INSTANCES.get());
    assertEquals(0, MisboundLayout.INSTANCES.get());
    assertFalse(activeChain().stream().anyMatch(ViewInMisboundLayout.class::isInstance));
    assertInstanceOf(InternalServerError.class, activeChain().getFirst());
  }

  @Test
  @DisplayName("deny-by-default does not change the refusal of a misbound view")
  void misboundView_isNotServedUnderDenyByDefault() {
    JCustosServiceResolver.setDenyByDefault(true);

    navigate("mb/misbound");

    assertEquals(0, MisboundView.INSTANCES.get());
  }

  @Test
  @DisplayName("an advice-only binding is no restriction: served without deny-by-default, "
      + "refused under it")
  void adviceOnlyView_followsDenyByDefault() {
    UI.getCurrent().navigate("mb/advised");
    assertInstanceOf(AdvisedView.class, activeChain().getFirst());

    JCustosServiceResolver.setDenyByDefault(true);
    UI.getCurrent().navigate("mb/advised");
    assertFalse(activeChain().getFirst() instanceof AdvisedView,
        "under deny-by-default the un-restricted view is refused like an unannotated one");
    assertEquals(1, AdvisedView.INSTANCES.get(), "only the first navigation served the view");
  }

  // ── fixtures ───────────────────────────────────────────────────

  /** Meant as a check; implements neither AccessEvaluator nor AuthorizationEvaluator. */
  public static final class AuditorCheck {
    /** Instantiable, as an evaluator would be. */
    public AuditorCheck() {
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(AuditorCheck.class)
  public @interface AuditorsOnly {
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(value = AuditorCheck.class, kind = JCustosAnnotation.Kind.ADVICE)
  public @interface AuditNote {
  }

  @AuditorsOnly
  @Route("mb/misbound")
  public static class MisboundView extends Div {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public MisboundView() {
      INSTANCES.incrementAndGet();
    }
  }

  @AuditorsOnly
  public static class MisboundLayout extends Div implements RouterLayout {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public MisboundLayout() {
      INSTANCES.incrementAndGet();
    }
  }

  @Route(value = "mb/in-misbound-layout", layout = MisboundLayout.class)
  public static class ViewInMisboundLayout extends Div {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public ViewInMisboundLayout() {
      INSTANCES.incrementAndGet();
    }
  }

  @AuditNote
  @Route("mb/advised")
  public static class AdvisedView extends Div {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public AdvisedView() {
      INSTANCES.incrementAndGet();
    }
  }

  @PublicRoute
  @Route("mb/signin")
  public static class SigninView extends Div {
  }
}
