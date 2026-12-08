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
package eu.jsentinel.jcustos.authorization.impl.failclosed.errorcontrol;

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
import com.vaadin.flow.router.ParentLayout;
import com.vaadin.flow.router.Route;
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

/**
 * SB62 counter-check: an application error view without a restriction, rendered in a layout
 * without a restriction, is still shown for a denial. The abort of SB62 only applies when
 * the error view for a denial is the denied error navigation itself.
 */
@DisplayName("SB62 - an unrestricted error view in an unrestricted layout is still rendered")
@ViewPackages
class UnrestrictedErrorViewBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    LoginListeners.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    PublicShell.INSTANCES.set(0);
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
  @DisplayName("the denial ends in the application's error view inside its unrestricted layout")
  void denial_rendersTheUnrestrictedErrorView() {
    UI.getCurrent().navigate(SecretView.ROUTE);

    assertEquals(0, SecretView.INSTANCES.get());
    assertEquals(1, AccessDeniedView.INSTANCES.get(), "the error view is rendered once");
    assertEquals(1, PublicShell.INSTANCES.get(), "inside its unrestricted layout");
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty());
    assertInstanceOf(AccessDeniedView.class, chain.get(0));
    assertInstanceOf(PublicShell.class, chain.get(1));
    assertEquals("SecretView", audit.single(AccessDenied.class).route());
  }

  // ── Fixtures ───────────────────────────────────────────────────

  /** Denies every visitor with the error decision. */
  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.TYPE)
  @JCustosAnnotation(DenyWithErrorEvaluator.class)
  public @interface Locked {
  }

  /** Evaluator of {@link Locked}; instantiated by Vaadin's instantiator. */
  public static class DenyWithErrorEvaluator implements AccessEvaluator<Locked> {
    @Override
    public AccessDecision evaluate(AccessContext context, Locked annotation) {
      return AccessDecision.deniedWithError(SecurityException.class, "Access denied");
    }
  }

  /** An application shell without a restriction. */
  public static class PublicShell extends Div implements RouterLayout {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public PublicShell() {
      INSTANCES.incrementAndGet();
    }
  }

  @Locked
  @Route(value = SecretView.ROUTE, layout = PublicShell.class)
  public static class SecretView extends Div {
    static final String ROUTE = "fc-errcontrol/secret";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public SecretView() {
      INSTANCES.incrementAndGet();
    }
  }

  @ScopedErrorViewFilter.Scoped
  @ParentLayout(PublicShell.class)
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
