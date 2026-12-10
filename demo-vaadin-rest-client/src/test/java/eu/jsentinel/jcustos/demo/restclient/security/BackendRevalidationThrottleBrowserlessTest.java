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

import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendClientProvider;
import eu.jsentinel.jcustos.demo.restclient.backend.DemoBackendClient;
import eu.jsentinel.jcustos.demo.restclient.backend.HttpDemoBackendClient;
import eu.jsentinel.jcustos.demo.restclient.views.MainView;
import eu.jsentinel.jcustos.demo.restclient.views.MyLoginView;
import eu.jsentinel.jcustos.demo.restclient.views.standalone.AdminStatusView;
import eu.jsentinel.jcustos.demo.restclient.views.standalone.AuditView;
import com.vaadin.browserless.BrowserlessTest;
import com.vaadin.flow.component.Component;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * SB76: the revalidation of the cached user is throttled - with the default interval of
 * {@link BackendSnapshotRevalidator#DEFAULT_INTERVAL} two navigations within the interval
 * ask the backend's {@code GET /api/me} once, not twice; a login counts as a confirmation.
 * The in-view step ({@link BackendSnapshotRevalidator#confirmCurrent()}) shares the throttle.
 *
 * <p>A real {@code demo-rest} on loopback answers; the calls are counted by a JDK dynamic
 * proxy around the real {@link HttpDemoBackendClient}. No mocks.
 */
@DisplayName("SB76 — the revalidation asks the backend at most once per interval")
class BackendRevalidationThrottleBrowserlessTest extends BrowserlessTest {

  private static DemoRestServer server;
  private static HttpDemoBackendClient backend;

  private final AtomicInteger meCalls = new AtomicInteger();
  private String user;

  @BeforeAll
  static void startBackend() throws IOException {
    // the shipped default interval
    System.clearProperty(BackendSnapshotRevalidator.INTERVAL_PROPERTY);
    server = BackendSessionTestSupport.startBackend();
    backend = BackendSessionTestSupport.clientFor(server);
  }

  @AfterAll
  static void stopBackend() {
    BackendClientProvider.reset();
    if (server != null) {
      server.stop();
    }
  }

  @BeforeEach
  void setUp() {
    BackendSessionTestSupport.runDemoBootstrap();
    BackendClientProvider.setClient(counting(backend));
    String adminToken = BackendSessionTestSupport.login(backend, "admin", "admin");
    user = BackendSessionTestSupport.createAdministrator(backend, adminToken);
  }

  @AfterEach
  void tearDown() {
    BackendSessionTestSupport.resetSecurity();
  }

  @Test
  @DisplayName("right after the login, navigations within the interval cost no /api/me call")
  void loginCountsAsConfirmation() {
    signIn();

    navigate(AdminStatusView.class);
    navigate(MainView.class);

    assertEquals(0, meCalls.get(), "the login has just confirmed the user");
  }

  @Test
  @DisplayName("once the confirmation is older than the interval, two navigations ask the backend exactly once")
  void twoNavigationsWithinTheIntervalAskOnce() {
    signIn();
    ClientJCustosContext.markValidated(
        Instant.now().minus(BackendSnapshotRevalidator.DEFAULT_INTERVAL).minus(Duration.ofSeconds(1)));

    assertInstanceOf(AdminStatusView.class, navigate(AdminStatusView.class));
    assertInstanceOf(MainView.class, navigate(MainView.class));

    assertEquals(1, meCalls.get(), "the second navigation lies within the interval of the first");
  }

  @Test
  @DisplayName("in-view actions share the throttle: two refreshes of /audit ask the backend once")
  void inViewActionsShareTheThrottle() {
    signIn();
    AuditView view = assertInstanceOf(AuditView.class, navigate(AuditView.class));
    assertEquals(0, meCalls.get(), "the login has just confirmed the user");

    BackendSessionTestSupport.button(view, "Refresh").click();
    assertEquals(0, meCalls.get(), "a refresh within the interval costs no /api/me call");

    ClientJCustosContext.markValidated(
        Instant.now().minus(BackendSnapshotRevalidator.DEFAULT_INTERVAL).minus(Duration.ofSeconds(1)));
    BackendSessionTestSupport.button(view, "Refresh").click();
    BackendSessionTestSupport.button(view, "Refresh").click();

    assertEquals(1, meCalls.get(), "the second refresh lies within the interval of the first");
  }

  // ── helpers ────────────────────────────────────────────────────

  private void signIn() {
    navigate(MyLoginView.class);
    BackendSessionTestSupport.submitLogin((Component) getCurrentView(), user,
        BackendSessionTestSupport.PASSWORD);
    assertInstanceOf(MainView.class, getCurrentView(), user + " must be signed in");
    meCalls.set(0);
  }

  /** The real client, with its {@code currentUser} calls - {@code GET /api/me} - counted. */
  private DemoBackendClient counting(DemoBackendClient delegate) {
    return (DemoBackendClient) Proxy.newProxyInstance(
        DemoBackendClient.class.getClassLoader(), new Class<?>[] {DemoBackendClient.class},
        (proxy, method, args) -> {
          if (method.getName().equals("currentUser")) {
            meCalls.incrementAndGet();
          }
          try {
            return method.invoke(delegate, args);
          } catch (InvocationTargetException failure) {
            throw failure.getCause();
          }
        });
  }
}
