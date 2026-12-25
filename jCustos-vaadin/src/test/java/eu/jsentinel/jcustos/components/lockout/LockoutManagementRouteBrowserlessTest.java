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
package eu.jsentinel.jcustos.components.lockout;

import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.browserless.ViewPackages;
import com.vaadin.flow.component.HasElement;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.Route;
import eu.jsentinel.jcustos.audit.AccessDenied;
import eu.jsentinel.jcustos.audit.RoleRevoked;
import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.impl.StubAuthorizationService;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LockoutInfo;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptAdministration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptConfiguration;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.components.LockoutManagementView;
import eu.jsentinel.jcustos.components.SecuredVisibility;
import eu.jsentinel.jcustos.components.SessionManagementScope;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB07 (CWE-645), acceptance criterion 6, through the real router: an application route that
 * subclasses {@link LockoutManagementView} and carries
 * {@code @RequiresPermission(LoginAttemptAdministration.PERMISSION)}, exactly as the view's
 * Javadoc shows it. Browserless navigation runs the real {@code AuthorizationListener}: without
 * the permission the view is never instantiated; with it the grid lists the locked account, and
 * a click on its Unlock button lifts the lockout, attributed to the administrator who clicked.
 * No mocks: a real {@link InMemoryLoginAttemptPolicy}, the in-memory subject store and the
 * stub services this module's tests register through {@code META-INF/services}.
 */
@DisplayName("SB07 - the locked-accounts route is reachable with admin:lockouts only, and Unlock lifts the lockout")
@ViewPackages
class LockoutManagementRouteBrowserlessTest extends BrowserlessTest {

  private static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");
  private static final String ROUTE = "lk/lockouts";

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private InMemoryLoginAttemptPolicy policy;

  @BeforeEach
  @Override
  protected void initVaadinEnvironment() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(new InMemorySubjectStore());
    LoginListeners.reset();
    JCustosServiceResolver.setJCustosAuditService(audit);
    JCustosServiceResolver.setLoginRouteName("lk/signin");
    JCustosServiceResolver.<String>setSubjectIdResolver(SubjectId::of);
    policy = new InMemoryLoginAttemptPolicy(
        LoginAttemptConfiguration.defaults(), Clock.fixed(T0, ZoneOffset.UTC), audit);
    JCustosServiceResolver.setLoginAttemptPolicy(policy);

    StubAuthorizationService.clear();
    StubAuthorizationService.put("operator", Set.of(new RoleName("ADMIN")),
        Set.of(new PermissionName(LoginAttemptAdministration.PERMISSION)));
    StubAuthorizationService.put("user", Set.of(new RoleName("ADMIN")), Set.of());

    AdminLockoutsView.INSTANCES.set(0);
    super.initVaadinEnvironment();
  }

  @AfterEach
  void cleanUp() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    LoginListeners.reset();
    StubAuthorizationService.clear();
  }

  private static void signIn(String subject) {
    SubjectStores.subjectStore().setCurrentSubject(subject, String.class);
  }

  private static HasElement activeView() {
    List<HasElement> chain = UI.getCurrent().getInternals().getActiveRouterTargetsChain();
    assertFalse(chain.isEmpty(), "a view must be active after the navigation");
    return chain.getFirst();
  }

  private void lock(String user) {
    for (int i = 0; i < LoginAttemptConfiguration.defaults().failureThreshold(); i++) {
      LoginAttemptContext guess = new LoginAttemptContext(user, "198.51.100." + (i + 1), null, T0);
      assertEquals(LoginAttemptDecision.allowed(), policy.beforeAttempt(guess));
      policy.recordFailure(guess);
    }
  }

  private LoginAttemptDecision ownerAtHome(String user) {
    return policy.peek(new LoginAttemptContext(user, "192.0.2.10", null, T0));
  }

  @Test
  @DisplayName("anonymous: rerouted to the login route; the view is never instantiated")
  void anonymousIsSentToTheLogin() {
    lock("admin");

    UI.getCurrent().navigate(ROUTE);

    assertInstanceOf(SigninView.class, activeView());
    assertEquals(0, AdminLockoutsView.INSTANCES.get(), "the view must never be instantiated");
  }

  @Test
  @DisplayName("an administrator without admin:lockouts is denied - no view, AccessDenied audited, the lockout stays")
  void withoutThePermissionTheViewIsNotReachable() {
    lock("admin");
    signIn("user");

    UI.getCurrent().navigate(ROUTE);

    assertInstanceOf(InternalServerError.class, activeView());
    assertEquals(0, AdminLockoutsView.INSTANCES.get(), "the view must never be instantiated");
    assertEquals("AdminLockoutsView", audit.single(AccessDenied.class).route());
    assertTrue(audit.all(RoleRevoked.class).isEmpty());
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, ownerAtHome("admin"));
  }

  @Test
  @DisplayName("with admin:lockouts: the grid lists admin; clicking Unlock lifts it, attributed to the operator, and bob stays locked")
  void withThePermissionUnlockIsClickedThroughTheGrid() {
    lock("admin");
    lock("bob");
    signIn("operator");

    UI.getCurrent().navigate(ROUTE);

    AdminLockoutsView view = assertInstanceOf(AdminLockoutsView.class, activeView());
    var grid = test(view.grid());
    int adminRow = IntStream.range(0, grid.size())
        .filter(row -> grid.getRow(row).scope() == LockoutInfo.Scope.ACCOUNT
            && grid.getRow(row).userName().equals("admin"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("the locked account admin is listed"));

    Button unlock = (Button) grid.renderCellComponent(adminRow, "action");
    test(unlock).click();

    assertEquals(LoginAttemptDecision.allowed(), ownerAtHome("admin"),
        "the rightful user is admitted again");
    assertInstanceOf(LoginAttemptDecision.LockedOut.class, ownerAtHome("bob"),
        "the other lockout stays");
    assertTrue(IntStream.range(0, grid.size())
            .noneMatch(row -> grid.getRow(row).userName().equals("admin")),
        "the grid was refreshed after the click");
    RoleRevoked event = audit.single(RoleRevoked.class);
    assertEquals("admin", event.subjectId());
    assertEquals(LoginAttemptAdministration.AUDIT_ROLE_ACCOUNT_LOCKOUT, event.role());
    assertEquals("operator", event.revokedBy(), "the unlock is attributed to who clicked");
    assertTrue(view.statusText().startsWith("Unlocked"), view.statusText());
  }

  // ── Fixtures: what an application writes ──────────────────────

  /** The route of the view's Javadoc. */
  @Route(ROUTE)
  @RequiresPermission(LoginAttemptAdministration.PERMISSION)
  public static class AdminLockoutsView extends LockoutManagementView {
    static final AtomicInteger INSTANCES = new AtomicInteger();

    public AdminLockoutsView() {
      // a single-tenant application: the explicit scope that accepts the default tenant (SC013)
      super(LoginAttemptAdministration.of(JCustosServiceResolver.loginAttemptPolicy())
          .orElseThrow(), SecuredVisibility.Requirement.none(),
          SessionManagementScope.currentTenantAllowingDefault());
      INSTANCES.incrementAndGet();
    }
  }

  @Route("lk/signin")
  public static class SigninView extends Div {
  }
}
