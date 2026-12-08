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
package eu.jsentinel.jcustos.authorization.impl.failclosed.errorforbidden;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.impl.StubAuthorizationService;
import eu.jsentinel.jcustos.authorization.impl.failclosed.ScopedErrorViewFilter;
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
import com.vaadin.flow.router.ParentLayout;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.router.RouterLayout;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB62 (CWE-636, CWE-285), the variant of the attack scenario: {@code @RequiresRole("ADMIN")}
 * on the application shell, the application's access-denied page rendered in the same shell,
 * and a signed-in subject without the role. The authorisation service answers
 * {@code Forbidden} for the protected route and again for the error navigation; the shell
 * used to be rendered around the access-denied page.
 * <p>
 * The counter-checks: an anonymous visitor is still sent to the login route, and a subject
 * with the role still gets the protected view inside the shell.
 */
@DisplayName("SB62 - Forbidden on the error navigation into a role-restricted shell renders nothing of the shell")
@ViewPackages
class ForbiddenErrorViewInShellBrowserlessTest extends BrowserlessTest {

  private final RecordingAuditSink audit = new RecordingAuditSink();

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    LoginListeners.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setLoginRouteName(SigninView.ROUTE);
    StubAuthorizationService.clear();
    StubAuthorizationService.put("user", Set.of(new RoleName("USER")), Set.of());
    StubAuthorizationService.put("admin", Set.of(new RoleName("ADMIN")), Set.of());
    AdminShell.INSTANCES.set(0);
    UsersView.INSTANCES.set(0);
    AccessDeniedView.INSTANCES.set(0);
    SigninView.INSTANCES.set(0);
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
    StubAuthorizationService.clear();
  }

  private static List<HasElement> activeChain() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain;
  }

  private static void signIn(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  @Test
  @DisplayName("a subject without the role gets neither the shell nor the access-denied page inside it")
  void forbidden_rendersNothingOfTheShell() {
    signIn("user");

    UI.getCurrent().navigate(UsersView.ROUTE);

    assertEquals(0, UsersView.INSTANCES.get(), "the protected view must never be instantiated");
    assertEquals(0, AdminShell.INSTANCES.get(),
        "the role-restricted shell must never be instantiated for a subject without the role");
    assertEquals(0, AccessDeniedView.INSTANCES.get());
    List<HasElement> chain = activeChain();
    assertTrue(chain.stream().noneMatch(AdminShell.class::isInstance),
        "the active chain must not contain the restricted shell: " + chain);
    assertInstanceOf(InternalServerError.class, chain.get(0));
    List<AccessDenied> denied = audit.all(AccessDenied.class);
    assertEquals(List.of("UsersView", "AccessDeniedView", "AccessDeniedView"),
        denied.stream().map(AccessDenied::route).toList());
    assertTrue(denied.stream().allMatch(d -> d.reason().startsWith("Forbidden")),
        "every denial is the Forbidden of the authorisation service: " + denied);
  }

  @Test
  @DisplayName("counter-check: an anonymous visitor is still sent to the login route")
  void unauthenticated_isStillSentToTheLoginRoute() {
    UI.getCurrent().navigate(UsersView.ROUTE);

    assertEquals(0, UsersView.INSTANCES.get());
    assertEquals(0, AdminShell.INSTANCES.get());
    assertEquals(0, AccessDeniedView.INSTANCES.get());
    assertEquals(1, SigninView.INSTANCES.get());
    assertInstanceOf(SigninView.class, activeChain().get(0));
    assertEquals("UsersView", audit.single(AccessDenied.class).route());
  }

  @Test
  @DisplayName("counter-check: a subject with the role gets the protected view inside the shell")
  void admin_isStillGranted() {
    signIn("admin");

    UI.getCurrent().navigate(UsersView.ROUTE);

    List<HasElement> chain = activeChain();
    assertInstanceOf(UsersView.class, chain.get(0));
    assertInstanceOf(AdminShell.class, chain.get(1));
    assertEquals("UsersView", audit.single(AccessGranted.class).route());
    assertTrue(audit.all(AccessDenied.class).isEmpty());
  }

  // ── Fixtures ───────────────────────────────────────────────────

  /** The application shell, restricted to administrators. */
  @RequiresRole("ADMIN")
  public static class AdminShell extends Div implements RouterLayout {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public AdminShell() {
      INSTANCES.incrementAndGet();
      add(new Div("ADMIN MENU: users | roles | sessions"));
    }
  }

  @Route(value = UsersView.ROUTE, layout = AdminShell.class)
  public static class UsersView extends Div {
    static final String ROUTE = "fc-errforbidden/admin/users";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public UsersView() {
      INSTANCES.incrementAndGet();
    }
  }

  @Route(SigninView.ROUTE)
  public static class SigninView extends Div {
    static final String ROUTE = "fc-errforbidden/signin";
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public SigninView() {
      INSTANCES.incrementAndGet();
    }
  }

  /** The application's access-denied page, rendered inside the restricted shell. */
  @ScopedErrorViewFilter.Scoped
  @ParentLayout(AdminShell.class)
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
