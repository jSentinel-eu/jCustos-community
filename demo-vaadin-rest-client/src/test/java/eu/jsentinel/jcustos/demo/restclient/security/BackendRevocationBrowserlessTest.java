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
package eu.jsentinel.jcustos.demo.restclient.security;

import eu.jsentinel.jcustos.audit.AccessGranted;
import eu.jsentinel.jcustos.audit.PolicyEvaluated;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendException;
import eu.jsentinel.jcustos.demo.restclient.backend.HttpDemoBackendClient;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUser;
import eu.jsentinel.jcustos.demo.restclient.backend.RemoteUserEntry;
import eu.jsentinel.jcustos.demo.restclient.views.MainView;
import eu.jsentinel.jcustos.demo.restclient.views.MyLoginView;
import eu.jsentinel.jcustos.demo.restclient.views.standalone.AdminRolesView;
import eu.jsentinel.jcustos.demo.restclient.views.standalone.AdminStatusView;
import eu.jsentinel.jcustos.demo.restclient.views.standalone.AuditView;
import eu.jsentinel.jcustos.demo.restclient.views.standalone.ResourcePolicyDemoView;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.internal.PendingJavaScriptInvocation;
import com.vaadin.flow.component.internal.UIInternals;
import com.vaadin.flow.component.combobox.ComboBox;
import com.vaadin.flow.component.grid.Grid;
import com.vaadin.flow.component.orderedlayout.HorizontalLayout;
import com.vaadin.flow.component.tabs.Tab;
import com.vaadin.flow.component.tabs.Tabs;
import com.vaadin.flow.data.renderer.ComponentRenderer;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.VaadinSessionState;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

import static eu.jsentinel.jcustos.demo.restclient.security.BackendSessionTestSupport.button;
import static eu.jsentinel.jcustos.demo.restclient.security.BackendSessionTestSupport.descendant;
import static eu.jsentinel.jcustos.demo.restclient.security.BackendSessionTestSupport.inSession;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB76 (CWE-613, CWE-672, CWE-863): a revocation at the backend reaches the Vaadin tier.
 * Until 00.85.00 the tier cached the roles and permissions of the login for the whole
 * session and answered a {@code 401} of the backend with a hint only, so a demoted, deleted
 * or signed-out administrator kept every view the tier guards locally.
 *
 * <p>A real {@code demo-rest} runs on loopback; the user signs in through the real
 * {@link MyLoginView}; a second administrator changes the backend through a second real
 * client. The revalidation interval is {@code PT0S} here, so every navigation asks the
 * backend; the throttle has a test of its own
 * ({@code BackendRevalidationThrottleBrowserlessTest}). No mocks.
 *
 * <p><strong>The login landing.</strong> Where the session ends, the product reloads the page
 * of the ended session at the login view ({@code setLocation("login")}; on a navigation it
 * forwards to the login view as well). Browserless mirrors the reload: its
 * {@code MockVaadinSession.close()} replaces the closed session at once with a new session and
 * a new UI, which loads the location of the old one - as the browser does after the reload.
 * The tests assert both halves: the reload instruction queued on the UI of the ended session
 * (copied when the mock detaches that UI, since the mock then discards the queue) and the new
 * UI showing {@link MyLoginView}. One browserless artefact remains on the navigation path:
 * because the mock detaches the old UI from its session immediately - a servlet container
 * keeps the closing session attached until the response is written - the forward on the old
 * UI can no longer render there, and the router logs a failure while rendering its error
 * view. That failure is caught in {@link #navigateEndingTheSession(Class)} and is not the
 * product's answer; the reload and the new UI are.
 */
@DisplayName("SB76 — a revocation at the backend ends the Vaadin session")
class BackendRevocationBrowserlessTest extends BrowserlessTest {

  private static DemoRestServer server;
  private static HttpDemoBackendClient backend;

  private final RecordingAuditSink audit = new RecordingAuditSink();
  private String adminToken;
  private String user;
  /** Strong reference: Vaadin's CurrentInstance holds the session weakly. */
  private VaadinSession session;

  @BeforeAll
  static void startBackend() throws IOException {
    // read by BackendSnapshotRevalidator when the browserless service starts
    System.setProperty(BackendSnapshotRevalidator.INTERVAL_PROPERTY, "PT0S");
    server = BackendSessionTestSupport.startBackend();
    backend = BackendSessionTestSupport.clientFor(server);
  }

  @AfterAll
  static void stopBackend() {
    System.clearProperty(BackendSnapshotRevalidator.INTERVAL_PROPERTY);
    BackendClientProvider.reset();
    if (server != null) {
      server.stop();
    }
  }

  @BeforeEach
  void setUp() {
    BackendSessionTestSupport.runDemoBootstrap();
    JCustosServiceResolver.setJCustosAuditService(audit);
    BackendClientProvider.setClient(backend);
    adminToken = BackendSessionTestSupport.login(backend, "admin", "admin");
    user = BackendSessionTestSupport.createAdministrator(backend, adminToken);
  }

  @AfterEach
  void tearDown() {
    BackendClientProvider.setClient(backend);
    BackendSessionTestSupport.resetSecurity();
  }

  @Test
  @DisplayName("demoted at the backend: the next navigation to /audit ends the session on the login view")
  void roleChangeEndsTheSession() {
    signIn();
    assertTrue(permissions().contains("audit:read"), "baseline: an administrator reads the audit log");

    backend.setUserRole(adminToken, user, "ROLE_VIEWER");
    navigateEndingTheSession(AuditView.class);

    assertSessionEnded();
    assertNotGranted("AuditView");
  }

  @Test
  @DisplayName("deleted at the backend: the next navigation to /admin ends the session on the login view")
  void deletionEndsTheSession() {
    signIn();

    backend.deleteUser(adminToken, user);
    navigateEndingTheSession(AdminStatusView.class);

    assertSessionEnded();
    assertNotGranted("AdminStatusView");
  }

  @Test
  @DisplayName("a 401 from an action of the backend operation card ends the session, not just a hint")
  void unauthenticatedActionInTheOperationCardEndsTheSession() {
    signIn();
    MainView main = assertInstanceOf(MainView.class, getCurrentView());
    selectTab(main, "Documents");

    backend.logout(ClientJCustosContext.token().orElseThrow());
    LoginLanding before = watchLoginLanding();
    button(main, "List documents").click();

    assertSessionEnded();
    assertLoginLanding(before);
  }

  @Test
  @DisplayName("a 401 from the role administration (Apply) ends the session, not just a warning")
  void unauthenticatedActionInTheRoleAdministrationEndsTheSession() {
    signIn();
    AdminRolesView view = assertInstanceOf(AdminRolesView.class, navigate(AdminRolesView.class),
        "the administrator must reach /admin/roles");

    backend.logout(ClientJCustosContext.token().orElseThrow());
    HorizontalLayout editor = roleEditor(view, "viewer");
    @SuppressWarnings("unchecked")
    ComboBox<String> select = (ComboBox<String>) editor.getComponentAt(0);
    select.setValue("ROLE_EDITOR");
    LoginLanding before = watchLoginLanding();
    button(editor, "Apply").click();

    assertSessionEnded();
    assertLoginLanding(before);
  }

  @Test
  @DisplayName("a 401 when the role administration reloads its list (Refresh) ends the session")
  void unauthenticatedRefreshEndsTheSession() {
    signIn();
    AdminRolesView view = assertInstanceOf(AdminRolesView.class, navigate(AdminRolesView.class),
        "the administrator must reach /admin/roles");

    backend.logout(ClientJCustosContext.token().orElseThrow());
    LoginLanding before = watchLoginLanding();
    button(view, "Refresh").click();

    assertSessionEnded();
    assertLoginLanding(before);
  }

  @Test
  @DisplayName("deleted at the backend while /audit is open: Refresh ends the session and reads nothing")
  void auditRefreshInsideTheOpenViewEndsTheSession() {
    signIn();
    AuditView view = assertInstanceOf(AuditView.class, navigate(AuditView.class),
        "the administrator must reach /audit");

    backend.deleteUser(adminToken, user);
    LoginLanding before = watchLoginLanding();
    button(view, "Refresh").click();

    assertSessionEnded();
    assertLoginLanding(before);
    assertEquals(0, rows(view), "no audit event is read with the revoked rights");
  }

  @Test
  @DisplayName("deleted at the backend while /audit is open: a filter change ends the session as well")
  void auditFilterInsideTheOpenViewEndsTheSession() {
    signIn();
    AuditView view = assertInstanceOf(AuditView.class, navigate(AuditView.class));

    backend.deleteUser(adminToken, user);
    LoginLanding before = watchLoginLanding();
    @SuppressWarnings("unchecked")
    ComboBox<Class<?>> typeFilter = descendant(view, ComboBox.class, c -> "Type".equals(c.getLabel()))
        .orElseThrow(() -> new AssertionError("no type filter"));
    typeFilter.setValue(SessionInvalidated.class);

    assertSessionEnded();
    assertLoginLanding(before);
    assertEquals(0, rows(view), "no audit event is read with the revoked rights");
  }

  @Test
  @DisplayName("rights narrowed at the backend while /audit is open: Refresh reads nothing and leaves the view")
  void auditRefreshWithNarrowedRightsLeavesTheView() {
    // a viewer whose cached snapshot still claims audit:read - the backend says otherwise
    String viewer = BackendSessionTestSupport.createUser(backend, adminToken, "ROLE_VIEWER");
    signIn(viewer);
    // somewhere other than the home view, leaving an event in the ring buffer
    assertInstanceOf(ResourcePolicyDemoView.class, navigate(ResourcePolicyDemoView.class));
    RemoteUser confirmed = ClientJCustosContext.user().orElseThrow();
    java.util.Set<eu.jsentinel.jcustos.authorization.api.permissions.PermissionName> widened =
        new java.util.HashSet<>(confirmed.permissions());
    widened.add(new eu.jsentinel.jcustos.authorization.api.permissions.PermissionName(AuditView.PERMISSION));
    SubjectStores.subjectStore().setCurrentSubject(
        new RemoteUser(confirmed.subjectId(), confirmed.displayName(), confirmed.roles(), widened),
        RemoteUser.class);
    // the view as it was opened with the stale rights - built without a navigation
    AuditView view = new AuditView();
    UI.getCurrent().add(view);
    assertTrue(rows(view) > 0, "baseline: the view opened with the stale rights shows events");

    button(view, "Refresh").click();

    assertEquals(0, rows(view), "nothing is re-read for a user without " + AuditView.PERMISSION);
    assertInstanceOf(MainView.class, getCurrentView(), "the user is sent back to the home view");
    assertEquals(confirmed, ClientJCustosContext.user().orElseThrow(),
        "the cached user is the backend's current answer");
    assertEquals(VaadinSessionState.OPEN, session.getState(), "narrowed rights do not end the session");
  }

  @Test
  @DisplayName("backend unreachable while /audit is open: Refresh empties the grid instead of using the cache")
  void auditRefreshWithoutTheBackendFailsClosed() throws IOException {
    signIn();
    AuditView view = assertInstanceOf(AuditView.class, navigate(AuditView.class));
    assertTrue(rows(view) > 0, "baseline: the ring buffer holds the events of the sign-in");

    BackendClientProvider.setClient(BackendSessionTestSupport.unreachableClient());
    button(view, "Refresh").click();

    assertEquals(0, rows(view), "without the backend's answer nothing is shown");
    assertEquals(VaadinSessionState.OPEN, session.getState(),
        "an outage refuses the action but does not sign the user out");
    assertTrue(ClientJCustosContext.token().isPresent());
    assertTrue(audit.all(SessionInvalidated.class).isEmpty());
  }

  @Test
  @DisplayName("deleted at the backend while the resource policy demo is open: Try edit ends the session, no evaluation")
  void policyActionInsideTheOpenViewEndsTheSession() {
    signIn();
    ResourcePolicyDemoView view = assertInstanceOf(ResourcePolicyDemoView.class,
        navigate(ResourcePolicyDemoView.class));
    audit.clear();

    backend.deleteUser(adminToken, user);
    LoginLanding before = watchLoginLanding();
    button(view, "Try edit").click();

    assertSessionEnded();
    assertLoginLanding(before);
    assertTrue(audit.all(PolicyEvaluated.class).isEmpty(),
        "the policy is not evaluated with the revoked rights: " + audit.events());
  }

  @Test
  @DisplayName("backend unreachable: a protected navigation is refused, the cached user decides nothing")
  void transportFailureFailsClosed() throws IOException {
    signIn();
    BackendClientProvider.setClient(BackendSessionTestSupport.unreachableClient());

    assertInstanceOf(MyLoginView.class, navigateTo(AdminStatusView.class),
        "without the backend's answer the navigation must not reach /admin");
    assertEquals(VaadinSessionState.OPEN, session.getState(),
        "an outage refuses the navigation but does not sign the user out");
    assertTrue(ClientJCustosContext.token().isPresent());
    assertTrue(audit.all(SessionInvalidated.class).isEmpty());

    // the backend is back: the next navigation asks again and goes through
    BackendClientProvider.setClient(backend);
    assertInstanceOf(AdminStatusView.class, navigate(AdminStatusView.class));
  }

  @Test
  @DisplayName("roles changed at the backend without a token revocation: the cached user is replaced before the decision")
  void changedRolesReplaceTheCachedUser() {
    signIn();
    RemoteUser cached = ClientJCustosContext.user().orElseThrow();
    // a copy of the cached user without its permissions stands for a stale snapshot whose
    // rights the backend has since changed; the token itself is still valid
    SubjectStores.subjectStore().setCurrentSubject(
        new RemoteUser(cached.subjectId(), cached.displayName(), cached.roles(), java.util.Set.of()),
        RemoteUser.class);

    assertInstanceOf(AdminRolesView.class, navigate(AdminRolesView.class),
        "the fresh user from the backend holds admin:roles again");
    assertEquals(cached, ClientJCustosContext.user().orElseThrow(),
        "the cached user is the backend's current answer");
    assertEquals(VaadinSessionState.OPEN, session.getState());
  }

  @Test
  @DisplayName("a session that ends signs its remaining token out at the backend")
  void endingSessionSignsTheTokenOut() {
    // another browser's session of the same service, signed in with a real backend token
    String token = BackendSessionTestSupport.login(backend, user, BackendSessionTestSupport.PASSWORD);
    RemoteUser remote = backend.currentUser(token);
    VaadinSession other = BackendSessionTestSupport.openSecondSession();
    BackendSessionTestSupport.asOtherSession(other,
        () -> ClientJCustosContext.setActiveLogin(token, remote));

    // the container ends that session, e.g. on its idle timeout
    BackendSessionTestSupport.asOtherSession(null,
        () -> other.getService().fireSessionDestroy(other));

    BackendException rejected = assertThrows(BackendException.class, () -> backend.currentUser(token));
    assertEquals(BackendException.Kind.Unauthenticated, rejected.kind(),
        "the token must not outlive the session");
  }

  // ── helpers ────────────────────────────────────────────────────

  private void signIn() {
    signIn(user);
  }

  private void signIn(String username) {
    session = VaadinSession.getCurrent();
    navigate(MyLoginView.class);
    BackendSessionTestSupport.submitLogin((Component) getCurrentView(), username,
        BackendSessionTestSupport.PASSWORD);
    assertEquals(Optional.of(username), ClientJCustosContext.user().map(RemoteUser::subjectId),
        username + " must be signed in");
    assertTrue(ClientJCustosContext.token().isPresent());
    audit.clear();
  }

  /**
   * A navigation whose revalidation ends the session; asserts that it lands on the login
   * view. Only the browserless artefact described in the class comment is caught: the forward
   * cannot finish rendering on a UI the mock has already detached from its session.
   */
  private void navigateEndingTheSession(Class<? extends Component> target) {
    LoginLanding before = watchLoginLanding();
    try {
      before.ui().navigate(target);
    } catch (AssertionError | RuntimeException renderOnTheDetachedMockUi) {
      // asserted below through what the product did: the reload and the new UI
    }
    assertLoginLanding(before);
  }

  /**
   * Watches the current UI for the reload the product queues when it ends the session. The
   * browserless mock discards the UI's queued JavaScript when it detaches the UI from the
   * closed session, so the queue is copied at that moment - the last state the UI would have
   * sent to the browser.
   */
  private static LoginLanding watchLoginLanding() {
    UI ui = UI.getCurrent();
    List<PendingJavaScriptInvocation> lastAnswer = new ArrayList<>();
    ui.addDetachListener(detach -> {
      if (lastAnswer.isEmpty()) {
        lastAnswer.addAll(pendingJavaScript(ui));
      }
    });
    return new LoginLanding(ui, lastAnswer);
  }

  /** The UI of the session about to end, and its queued JavaScript when it was detached. */
  private record LoginLanding(UI ui, List<PendingJavaScriptInvocation> lastAnswer) {
  }

  /**
   * The page of the ended session is reloaded at the login view, and the UI the reload
   * starts - browserless creates it when the session closes - shows the login view.
   */
  private void assertLoginLanding(LoginLanding before) {
    assertTrue(before.lastAnswer().stream()
            .map(PendingJavaScriptInvocation::getInvocation)
            .anyMatch(js -> js.getExpression().contains("window.open")
                && List.of(MyLoginView.NAV, "_self").equals(js.getParameters())),
        "the page of the ended session must be reloaded at /" + MyLoginView.NAV);
    assertNotSame(before.ui(), UI.getCurrent(), "the reload starts a new UI in a new session");
    assertInstanceOf(MyLoginView.class, getCurrentView(),
        "the new UI shows the login view, not an error page");
  }

  /**
   * The JavaScript invocations queued on {@code ui}. Every accessor of {@code UIInternals}
   * checks the session lock, which a UI the mock is detaching from its closed session no
   * longer has; the queue is therefore read from its field.
   */
  @SuppressWarnings("unchecked")
  private static List<PendingJavaScriptInvocation> pendingJavaScript(UI ui) {
    try {
      Field queue = UIInternals.class.getDeclaredField("pendingJsInvocations");
      queue.setAccessible(true);
      return List.copyOf((Collection<PendingJavaScriptInvocation>) queue.get(ui.getInternals()));
    } catch (ReflectiveOperationException unexpected) {
      throw new AssertionError("cannot read the pending JavaScript of " + ui, unexpected);
    }
  }

  /** Navigates and returns the view the navigation ended on, whichever it is. */
  private Component navigateTo(Class<? extends Component> target) {
    UI.getCurrent().navigate(target);
    return (Component) getCurrentView();
  }

  /** The rows the audit grid currently shows. */
  private static int rows(AuditView view) {
    Grid<?> grid = descendant(view, Grid.class, g -> true).orElseThrow();
    return (int) grid.getGenericDataView().getItems().count();
  }

  private void assertSessionEnded() {
    assertNotEquals(VaadinSessionState.OPEN, inSession(session, session::getState),
        "the Vaadin session must be closed");
    assertEquals(Optional.empty(), inSession(session,
        () -> SubjectStores.subjectStore().currentSubject(RemoteUser.class)), "the subject is dropped");
    assertEquals(Optional.empty(), inSession(session, ClientJCustosContext::token),
        "the token is dropped");
    // demo-rest runs in this JVM and audits its own token revocations into the same sink;
    // the Vaadin tier's session end is the event with the reason of the guard
    List<SessionInvalidated> ended = audit.all(SessionInvalidated.class).stream()
        .filter(e -> BackendSessionGuard.REASON_BACKEND_UNAUTHENTICATED.equals(e.reason()))
        .toList();
    assertEquals(1, ended.size(), "exactly one session end of the Vaadin tier: " + audit.events());
    SessionInvalidated invalidated = ended.getFirst();
    // the demo registers no SubjectIdResolver, so the audit names the subject by its identity
    // handle (decision F21) - never by nobody
    assertTrue(!invalidated.subjectId().isBlank(), "the audit names the subject of the session");
  }

  /** The view the cached user would have opened was never granted. */
  private void assertNotGranted(String route) {
    assertTrue(audit.all(AccessGranted.class).stream().noneMatch(e -> route.equals(e.route())),
        "the stale snapshot must not open " + route + ": " + audit.events());
  }

  private List<String> permissions() {
    return ClientJCustosContext.user().orElseThrow().permissions().stream()
        .map(p -> p.value()).toList();
  }

  private static void selectTab(MainView main, String label) {
    Tabs tabs = descendant(main, Tabs.class, t -> true).orElseThrow();
    Tab tab = descendant(tabs, Tab.class, t -> t.getElement().getTextRecursively().contains(label))
        .orElseThrow(() -> new AssertionError("no tab " + label));
    tabs.setSelectedTab(tab);
  }

  @SuppressWarnings("unchecked")
  private static HorizontalLayout roleEditor(AdminRolesView view, String username) {
    Grid<RemoteUserEntry> grid = descendant(view, Grid.class, g -> true).orElseThrow();
    RemoteUserEntry entry = grid.getGenericDataView().getItems()
        .filter(e -> e.username().equals(username)).findFirst()
        .orElseThrow(() -> new AssertionError("no row for " + username));
    var renderer = (ComponentRenderer<HorizontalLayout, RemoteUserEntry>)
        grid.getColumns().get(3).getRenderer();
    return renderer.createComponent(entry);
  }
}
