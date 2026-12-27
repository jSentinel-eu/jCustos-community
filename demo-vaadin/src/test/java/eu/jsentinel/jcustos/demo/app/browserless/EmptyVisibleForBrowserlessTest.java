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
package eu.jsentinel.jcustos.demo.app.browserless;

import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.app.security.bootstrap.BootstrapWiring;
import eu.jsentinel.jcustos.demo.app.security.model.DemoUserDirectoryProvider;
import eu.jsentinel.jcustos.demo.app.security.model.MyUser;
import eu.jsentinel.jcustos.demo.app.security.roles.AuthorizationRole;
import eu.jsentinel.jcustos.demo.app.security.roles.VisibleFor;
import eu.jsentinel.jcustos.demo.app.views.MyLoginView;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Composite;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.flow.router.Route;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL084 (CWE-863): a route with an empty {@code @VisibleFor({})} admits any signed-in subject
 * and never an anonymous visitor. The navigation runs through the real authorisation listener
 * and the demo's real {@code MyRoleAccessEvaluator}; the sign-in runs through the real
 * {@link MyLoginView}.
 */
@DisplayName("SL084 — @VisibleFor({}) admits signed-in subjects only")
class EmptyVisibleForBrowserlessTest extends BrowserlessTest {

  /** The accounts exist before the Vaadin service starts, so the bootstrap finds an administrator. */
  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    try {
      System.setProperty("security.bootstrap.mode", "DISABLED");
      resetBootstrapWiringSingleton();

      JCustosServiceResolver.resetAll();
      DemoUserDirectoryProvider.reset();
      DemoUserDirectoryProvider.directory().addUser("plain", "plain",
          new MyUser(7L, "Plain", EnumSet.of(AuthorizationRole.USER)));
      // the DISABLED bootstrap refuses to start without an administrator
      DemoUserDirectoryProvider.directory().addUser("admin", "admin-pass-1",
          new MyUser(1L, "Admin", EnumSet.of(AuthorizationRole.ADMIN, AuthorizationRole.USER)));
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
    super.initVaadinEnvironment();
  }

  @AfterEach
  void tearDown() {
    JCustosServiceResolver.resetAll();
    DemoUserDirectoryProvider.reset();
  }

  @Test
  @DisplayName("an anonymous visitor to a @VisibleFor({}) route is sent to the login view")
  void anonymousIsSentToLogin() {
    navigate(MyLoginView.class);

    UI.getCurrent().navigate(EmptyVisibleForFixture.class);

    assertInstanceOf(MyLoginView.class, activeView(),
        "an empty role list means any signed-in subject, never anyone");
  }

  @Test
  @DisplayName("after signing in through the login view the @VisibleFor({}) route is reachable")
  void signedInSubjectIsAdmitted() {
    navigate(MyLoginView.class);
    test($view(TextField.class).id(LoginView.TF_USERNAME_ID)).setValue("plain");
    test($view(PasswordField.class).id(LoginView.PF_PASSWORD_ID)).setValue("plain");
    test($view(Button.class).id(LoginView.BTN_LOGIN_ID)).click();
    assertTrue(SubjectStores.subjectStore().currentSubject(MyUser.class).isPresent(),
        "precondition: the real login path signed the subject in");

    UI.getCurrent().navigate(EmptyVisibleForFixture.class);

    assertInstanceOf(EmptyVisibleForFixture.class, activeView());
  }

  // ── Helpers ────────────────────────────────────────────────────

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain.get(0);
  }

  private static void resetBootstrapWiringSingleton() throws ReflectiveOperationException {
    var field = BootstrapWiring.class.getDeclaredField("current");
    field.setAccessible(true);
    field.set(null, null);
  }

  @Route("test/empty-visible-for")
  @VisibleFor({})
  public static class EmptyVisibleForFixture extends Composite<Div> {
  }
}
