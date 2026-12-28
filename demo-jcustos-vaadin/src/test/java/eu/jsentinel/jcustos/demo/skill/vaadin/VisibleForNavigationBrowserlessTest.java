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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.roles.StaticRoleHierarchy;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.InMemoryUserDirectory;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.User;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.model.UserDirectoryProvider;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.VisibleFor;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.MyLoginView;
import eu.jsentinel.jcustos.demo.skill.vaadin.views.PublicHomeView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL104 (JS-SEC-011, CWE-863): the navigation of a generated application decides
 * {@code @VisibleFor} as the library's {@code RoleBasedAccessEvaluator} does. The demo's real
 * bootstrap - deny-by-default included - the real authorisation listener and the demo's
 * {@code RoleAccessEvaluator}, rendered from the skill template; the subject is bound in the real
 * subject store. The two routes below exist in the tests only.
 */
@DisplayName("SL104 — @VisibleFor in the navigation of the Vaadin skill demo")
class VisibleForNavigationBrowserlessTest extends BrowserlessTest {

  private static final String SYNTHETIC_PASSWORD = "synthetic-test-password";

  @BeforeAll
  static void isolateStorage() {
    TestDirectories.isolateStorage();
  }

  @BeforeEach
  void setUp() {
    System.clearProperty(InMemoryUserDirectory.INSECURE_DEMO_ACCOUNTS_PROPERTY);
    SkillDemoTestSupport.runDemoBootstrap();
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.setRoleHierarchy(null);
    UserDirectoryProvider.setDirectory(TestDirectories.fresh());
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("an anonymous visitor of a @VisibleFor({}) route ends on the login view")
  void anonymousVisitorOfAnEmptyListIsSentToLogin() {
    assertTrue(JCustosServiceResolver.isDenyByDefault(), "precondition: the demo's bootstrap ran");
    navigate(PublicHomeView.class);

    UI.getCurrent().navigate(AnySignedInFixture.class);

    assertInstanceOf(MyLoginView.class, activeView(),
        "an empty role list means any signed-in subject, never anyone");
  }

  @Test
  @DisplayName("a signed-in USER reaches the @VisibleFor({}) route")
  void signedInUserReachesAnEmptyList() {
    navigate(PublicHomeView.class);
    signIn(new User(2L, "user", EnumSet.of(AuthorizationRole.USER)));

    UI.getCurrent().navigate(AnySignedInFixture.class);

    assertInstanceOf(AnySignedInFixture.class, activeView());
  }

  @Test
  @DisplayName("without a hierarchy a USER is sent from a @VisibleFor(ADMIN) route to the public home")
  void userWithoutHierarchyIsDenied() {
    navigate(PublicHomeView.class);
    signIn(new User(3L, "user", EnumSet.of(AuthorizationRole.USER)));

    UI.getCurrent().navigate(AdminOnlyFixture.class);

    assertInstanceOf(PublicHomeView.class, activeView());
  }

  @Test
  @DisplayName("a role that implies ADMIN in the configured hierarchy reaches a @VisibleFor(ADMIN) route")
  void impliedRoleReachesTheRoute() {
    // synthetic hierarchy: the demo's enum knows ADMIN and USER only, so USER is made to imply ADMIN
    JCustosServiceResolver.setRoleHierarchy(StaticRoleHierarchy.builder()
        .role(new RoleName(AuthorizationRole.USER.name()))
        .inheritsFrom(new RoleName(AuthorizationRole.ADMIN.name()))
        .build());
    navigate(PublicHomeView.class);
    signIn(new User(4L, "user", EnumSet.of(AuthorizationRole.USER)));

    UI.getCurrent().navigate(AdminOnlyFixture.class);

    assertInstanceOf(AdminOnlyFixture.class, activeView(),
        "the hierarchy must count, as in RoleBasedAccessEvaluator");
  }

  // ── Helpers ────────────────────────────────────────────────────

  /**
   * Stores the account in the demo's directory - the authorisation service reads the roles from
   * there on every check - and binds it in the real subject store.
   */
  private static void signIn(User user) {
    UserDirectoryProvider.directory().addUser("account-" + user.id(), SYNTHETIC_PASSWORD, user);
    SubjectStores.subjectStore().setCurrentSubject(user, User.class);
  }

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain.get(0);
  }

  /** A route for every signed-in subject, as a developer would write it. */
  @Route("test/sl104-any-signed-in")
  @VisibleFor({})
  public static class AnySignedInFixture extends Composite<Div> {
  }

  /** A route for administrators. */
  @Route("test/sl104-admin-only")
  @VisibleFor(AuthorizationRole.ADMIN)
  public static class AdminOnlyFixture extends Composite<Div> {
  }
}
