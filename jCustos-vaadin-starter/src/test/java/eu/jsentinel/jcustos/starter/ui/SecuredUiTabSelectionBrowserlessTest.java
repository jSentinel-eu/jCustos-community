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
package eu.jsentinel.jcustos.starter.ui;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.authorization.api.permissions.PermissionName;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.components.SecuredVisibility;
import eu.jsentinel.jcustos.policy.api.Policy;
import eu.jsentinel.jcustos.policy.impl.InMemoryPolicyRegistry;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.internal.Routes;
import com.vaadin.browserless.mocks.MockVaadinServlet;
import com.vaadin.browserless.mocks.MockedUI;
import com.vaadin.flow.component.UI;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.Div;
import com.vaadin.flow.component.tabs.Tab;
import com.vaadin.flow.component.tabs.TabSheet;
import com.vaadin.flow.component.tabs.Tabs;
import com.vaadin.flow.internal.nodefeature.NodeFeatures;
import com.vaadin.flow.router.Route;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.communication.ServerRpcHandler;
import com.vaadin.flow.shared.ApplicationConstants;
import com.vaadin.flow.shared.JsonConstants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * SB64 (CWE-602, CWE-285): a {@code Tab} bound with {@code SecuredUi.component(tab)} in the
 * default mode (hide) stayed enabled. Selecting a tab is not an RPC to the hidden {@code Tab}
 * but a sync of the {@code selected} property of the visible parent {@code Tabs}, and
 * {@code Tabs} refuses that sync only for a disabled tab. A subject without the role sent
 * {@code selected = 1}, and {@code TabSheet} attached the content of the denied tab, whose
 * controls then accepted the subject's events.
 * <p>
 * The forged messages run through Vaadin's own {@link ServerRpcHandler}, as the browser would
 * send them, against a routed view, the real SPI lookup, a real policy registry; no mocks.
 */
@DisplayName("SB64 - a denied Tab cannot be selected through the parent Tabs")
class SecuredUiTabSelectionBrowserlessTest {

  private static final String SECRET = "SECRET-ADMIN-PANEL-CONTENT";
  private static final String ADMIN_POLICY = "admin.area";
  private static final RoleName ADMIN = new RoleName("ADMIN");
  private static final RoleName USER = new RoleName("USER");
  private static final PermissionName ADMIN_PERMISSION = new PermissionName("admin:area");
  private static final String CLICK_EVENT_DATA = "{\"event.screenX\":0,\"event.screenY\":0,"
      + "\"event.clientX\":0,\"event.clientY\":0,\"event.detail\":1,\"event.button\":0,"
      + "\"event.ctrlKey\":false,\"event.shiftKey\":false,\"event.altKey\":false,"
      + "\"event.metaKey\":false}";

  /** How the view secures its administration tab; set by each test before navigating. */
  private static UnaryOperator<SecuredUi.SecuredComponentBuilder<Tab>> binding = b -> b;

  private static final AtomicInteger ADMIN_ACTIONS = new AtomicInteger();

  /** Makes the administration policy throw, as an unreachable policy backend would. */
  private static final AtomicBoolean POLICY_FAILS = new AtomicBoolean();

  private final InMemorySubjectStore subjects = new InMemorySubjectStore();
  private final FakeAuthorizationService<String> authorization = new FakeAuthorizationService<>();
  private UI ui;

  /** A view every authenticated subject may open; its second tab is for administrators. */
  @Route("sb64-dashboard")
  public static class DashboardView extends Div {
    final TabSheet sheet = new TabSheet();
    final Tab adminTab;
    final Div adminPanel = new Div();
    final Button adminAction = new Button("Delete all users", click -> ADMIN_ACTIONS.incrementAndGet());

    public DashboardView() {
      sheet.add("Overview", new Div("public overview"));
      adminPanel.setText(SECRET);
      adminPanel.add(adminAction);
      adminTab = sheet.add("Administration", adminPanel);
      binding.apply(SecuredUi.component(adminTab)).bind();
      add(sheet);
    }

    Tabs tabs() {
      return (Tabs) sheet.getChildren().filter(Tabs.class::isInstance).findFirst().orElseThrow();
    }
  }

  @BeforeEach
  void wire() {
    ADMIN_ACTIONS.set(0);
    POLICY_FAILS.set(false);
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    SubjectStores.setSubjectStore(subjects);
    JCustosServiceResolver.setAuthenticationService(FakeAuthenticationService.forType(String.class));
    JCustosServiceResolver.setAuthorizationService(authorization);
    InMemoryPolicyRegistry policies = new InMemoryPolicyRegistry();
    policies.register(Policy.named(ADMIN_POLICY)
        .allowIf(context -> {
          if (POLICY_FAILS.get()) {
            throw new IllegalStateException("policy backend unreachable");
          }
          return context.subject().map(s -> s.roles().contains(ADMIN)).orElse(false);
        })
        .build());
    JCustosServiceResolver.setPolicyRegistry(policies);
    authorization.putRoles("mallory", Set.of(USER));
    authorization.putRoles("alice", Set.of(ADMIN));
    authorization.putPermissions("alice", Set.of(ADMIN_PERMISSION));

    Routes routes = new Routes();
    routes.getRoutes().addAll(List.of(DashboardView.class));
    MockVaadin.setup(MockedUI::new, new MockVaadinServlet(routes, MockedUI::new));
    ui = UI.getCurrent();
  }

  @AfterEach
  void reset() {
    MockVaadin.tearDown();
    binding = b -> b;
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
  }

  static Stream<Arguments> bindings() {
    return Stream.of(
        arguments("requiresRole, default mode",
            binding(b -> b.requiresRole("ADMIN"))),
        arguments("requiresRole, hideWhenDenied()",
            binding(b -> b.requiresRole("ADMIN").hideWhenDenied())),
        arguments("requiresRole, disableWhenDenied()",
            binding(b -> b.requiresRole("ADMIN").disableWhenDenied())),
        arguments("requiresPermission, default mode",
            binding(b -> b.requiresPermission("admin:area"))),
        arguments("requiresPermission, hideWhenDenied()",
            binding(b -> b.requiresPermission("admin:area").hideWhenDenied())),
        arguments("requiresPermission, disableWhenDenied()",
            binding(b -> b.requiresPermission("admin:area").disableWhenDenied())),
        arguments("requiresPolicy, default mode",
            binding(b -> b.requiresPolicy(ADMIN_POLICY))),
        arguments("requiresPolicy, hideWhenDenied()",
            binding(b -> b.requiresPolicy(ADMIN_POLICY).hideWhenDenied())),
        arguments("requiresPolicy, disableWhenDenied()",
            binding(b -> b.requiresPolicy(ADMIN_POLICY).disableWhenDenied())));
  }

  private static UnaryOperator<SecuredUi.SecuredComponentBuilder<Tab>> binding(
      UnaryOperator<SecuredUi.SecuredComponentBuilder<Tab>> configure) {
    return configure;
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("bindings")
  @DisplayName("a subject without the requirement: forged selection refused, content never attached, action never runs")
  void deniedSubject_forgedSelectionRefused(String name,
                                            UnaryOperator<SecuredUi.SecuredComponentBuilder<Tab>> configure)
      throws Exception {
    binding = configure;
    subjects.setCurrentSubject("mallory", String.class);
    DashboardView view = openDashboard();
    Tabs tabs = view.tabs();
    assertEquals(0, tabs.getSelectedIndex(), "precondition: the overview is selected");

    forgeSelection(tabs, 1);

    assertEquals(0, tabs.getSelectedIndex(), name + ": the selection of the denied tab must be refused");
    assertSame(tabs.getTabAt(0), tabs.getSelectedTab());
    assertFalse(view.adminPanel.isAttached(), name + ": the content of the denied tab must not be attached");
    assertFalse(view.getElement().getTextRecursively().contains(SECRET),
        name + ": the secret must not reach the element tree");

    clickThroughTheRpcHandler(view.adminAction);

    assertEquals(0, ADMIN_ACTIONS.get(), name + ": the action of the denied tab must not run");
    assertFalse(view.adminTab.isEnabled(), name + ": the denied tab is disabled, which is why Tabs refuses it");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("bindings")
  @DisplayName("control: a subject with the requirement selects the tab and runs the action")
  void admittedSubject_selectsTab(String name,
                                  UnaryOperator<SecuredUi.SecuredComponentBuilder<Tab>> configure)
      throws Exception {
    binding = configure;
    subjects.setCurrentSubject("alice", String.class);
    DashboardView view = openDashboard();
    Tabs tabs = view.tabs();
    assertTrue(view.adminTab.isVisible());
    assertTrue(view.adminTab.isEnabled());

    forgeSelection(tabs, 1);

    assertEquals(1, tabs.getSelectedIndex(), name);
    assertSame(view.adminTab, tabs.getSelectedTab());
    assertTrue(view.adminPanel.isAttached());
    assertTrue(view.adminPanel.getElement().isEnabled());

    clickThroughTheRpcHandler(view.adminAction);

    assertEquals(1, ADMIN_ACTIONS.get(), name + ": the administrator's click runs the action");
  }

  @Test
  @DisplayName("R8: after USER becomes ADMIN, refreshAll shows and enables the tab, and it can be selected")
  void roleChange_refreshAll_showsAndEnables() throws Exception {
    binding = b -> b.requiresRole("ADMIN");
    subjects.setCurrentSubject("mallory", String.class);
    DashboardView view = openDashboard();
    assertFalse(view.adminTab.isVisible());
    assertFalse(view.adminTab.isEnabled());

    authorization.putRoles("mallory", Set.of(USER, ADMIN));
    SecuredVisibility.refreshAll(ui);

    assertTrue(view.adminTab.isVisible(), "the granted tab is shown again");
    assertTrue(view.adminTab.isEnabled(), "the granted tab is enabled again");
    Tabs tabs = view.tabs();
    forgeSelection(tabs, 1);
    assertEquals(1, tabs.getSelectedIndex());
    assertTrue(view.adminPanel.isAttached());
  }

  static Stream<Arguments> policyBindings() {
    return Stream.of(
        arguments("requiresPolicy, default mode",
            binding(b -> b.requiresPolicy(ADMIN_POLICY))),
        arguments("requiresPolicy, hideWhenDenied()",
            binding(b -> b.requiresPolicy(ADMIN_POLICY).hideWhenDenied())),
        arguments("requiresPolicy, disableWhenDenied()",
            binding(b -> b.requiresPolicy(ADMIN_POLICY).disableWhenDenied())));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("policyBindings")
  @DisplayName("a policy that throws on refreshAll fails closed: hidden and disabled, the forged selection is refused")
  void throwingPolicyOnRefresh_singleBinding_failsClosed(String name,
                                                         UnaryOperator<SecuredUi.SecuredComponentBuilder<Tab>> configure)
      throws Exception {
    binding = configure;
    subjects.setCurrentSubject("alice", String.class);
    DashboardView view = openDashboard();
    assertTrue(view.adminTab.isVisible(), "precondition: alice may open the tab");
    assertTrue(view.adminTab.isEnabled(), "precondition: alice may open the tab");

    POLICY_FAILS.set(true);
    SecuredVisibility.refreshAll(ui);

    assertFailedClosed(view, name);
  }

  @Test
  @DisplayName("two bindings, one throws on refreshAll: the tab fails closed although the other allows it")
  void throwingPolicyOnRefresh_twoBindings_failsClosed() throws Exception {
    binding = b -> b.requiresPolicy(ADMIN_POLICY);
    subjects.setCurrentSubject("alice", String.class);
    DashboardView view = openDashboard();
    SecuredUi.component(view.adminTab).requiresRole("ADMIN").bind();
    assertTrue(view.adminTab.isVisible(), "precondition: alice satisfies both bindings");
    assertTrue(view.adminTab.isEnabled(), "precondition: alice satisfies both bindings");

    POLICY_FAILS.set(true);
    SecuredVisibility.refreshAll(ui);

    assertFailedClosed(view, "role binding allows, policy binding throws");
  }

  private void assertFailedClosed(DashboardView view, String name) throws Exception {
    assertFalse(view.adminTab.isVisible(), name + ": a binding that cannot be evaluated hides the tab");
    assertFalse(view.adminTab.isEnabled(), name + ": a binding that cannot be evaluated disables the tab");

    Tabs tabs = view.tabs();
    forgeSelection(tabs, 1);

    assertEquals(0, tabs.getSelectedIndex(), name + ": the selection of the failed-closed tab must be refused");
    assertFalse(view.adminPanel.isAttached(), name + ": the content of the failed-closed tab must not be attached");

    clickThroughTheRpcHandler(view.adminAction);

    assertEquals(0, ADMIN_ACTIONS.get(), name + ": the action of the failed-closed tab must not run");
  }

  // ── helpers ────────────────────────────────────────────────────

  private DashboardView openDashboard() {
    ui.navigate(DashboardView.class);
    DashboardView view = (DashboardView) ui.getInternals().getActiveRouterTargetsChain().getFirst();
    MockVaadin.clientRoundtrip();
    return view;
  }

  /** What the browser sends for {@code document.querySelector('vaadin-tabs').selected = index}. */
  private void forgeSelection(Tabs tabs, int index) throws Exception {
    send("{\"" + JsonConstants.RPC_TYPE + "\":\"" + JsonConstants.RPC_TYPE_MAP_SYNC + "\","
        + "\"" + JsonConstants.RPC_NODE + "\":" + tabs.getElement().getNode().getId() + ","
        + "\"" + JsonConstants.RPC_FEATURE + "\":" + NodeFeatures.ELEMENT_PROPERTIES + ","
        + "\"" + JsonConstants.RPC_PROPERTY + "\":\"selected\","
        + "\"" + JsonConstants.RPC_PROPERTY_VALUE + "\":" + index + "}");
  }

  /** A click on {@code button}, as the browser sends it. */
  private void clickThroughTheRpcHandler(Button button) throws Exception {
    send("{\"" + JsonConstants.RPC_TYPE + "\":\"" + JsonConstants.RPC_TYPE_EVENT + "\","
        + "\"" + JsonConstants.RPC_NODE + "\":" + button.getElement().getNode().getId() + ","
        + "\"" + JsonConstants.RPC_EVENT_TYPE + "\":\"click\","
        + "\"" + JsonConstants.RPC_EVENT_DATA + "\":" + CLICK_EVENT_DATA + "}");
  }

  private void send(String invocation) throws Exception {
    int clientId = ui.getInternals().getLastProcessedClientToServerId() + 1;
    String message = "{\"" + ApplicationConstants.CSRF_TOKEN + "\":\"" + ui.getCsrfToken() + "\","
        + "\"" + ApplicationConstants.SERVER_SYNC_ID + "\":" + ui.getInternals().getServerSyncId() + ","
        + "\"" + ApplicationConstants.CLIENT_TO_SERVER_ID + "\":" + clientId + ","
        + "\"" + ApplicationConstants.RPC_INVOCATIONS + "\":[" + invocation + "]}";
    new ServerRpcHandler().handleRpc(ui, message, VaadinRequest.getCurrent());
    MockVaadin.clientRoundtrip();
  }
}
