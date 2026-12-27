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

import eu.jsentinel.jcustos.authorization.LoginListeners;
import eu.jsentinel.jcustos.authorization.LoginView;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bootstrap.BootstrapConfiguration;
import eu.jsentinel.jcustos.demo.rest.server.DemoRestServer;
import eu.jsentinel.jcustos.demo.restclient.backend.BackendConfig;
import eu.jsentinel.jcustos.demo.restclient.backend.Credentials;
import eu.jsentinel.jcustos.demo.restclient.backend.HttpDemoBackendClient;
import eu.jsentinel.jcustos.demo.restclient.backend.LoginResult;
import eu.jsentinel.jcustos.dx.vaadin.routes.SessionManagementContext;
import eu.jsentinel.jcustos.dx.vaadin.routes.VaadinRouteContext;
import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.textfield.PasswordField;
import com.vaadin.flow.component.textfield.TextField;
import com.vaadin.browserless.internal.MockVaadin;
import com.vaadin.browserless.mocks.MockHttpSession;
import com.vaadin.flow.internal.CurrentInstance;
import com.vaadin.flow.server.VaadinRequest;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServletService;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.WrappedHttpSession;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * SB76 test support: a real {@code demo-rest} on loopback, real backend clients and the
 * demo's own bootstrap. No mocks.
 */
final class BackendSessionTestSupport {

  /** Password of the synthetic administrators the tests create. */
  static final String PASSWORD = "Tq7-plinth-Quasar-58-vRx";

  private static final AtomicInteger NEXT_USER = new AtomicInteger();

  private BackendSessionTestSupport() {
  }

  /**
   * Starts {@code demo-rest} with its seed accounts (admin/admin among them) on port 0.
   * <p>
   * Since 00.87.00 (SL074) the backend's bootstrap registers its own authentication and
   * authorisation services in the process-global resolver. In production the backend has a
   * JVM of its own; here it shares one with the Vaadin tier, so the resolver is wiped after the
   * start - as every {@link #resetSecurity()} between two tests does - and a view built before
   * {@link #runDemoBootstrap()} falls back to the Vaadin tier's services instead of the
   * backend's.
   */
  static DemoRestServer startBackend() throws IOException {
    DemoRestServer server = DemoRestServer.start(0, BootstrapConfiguration.disabled(), true);
    resetSecurity();
    return server;
  }

  /** A real client against {@code server}. */
  static HttpDemoBackendClient clientFor(DemoRestServer server) {
    return clientFor("http://127.0.0.1:" + server.port());
  }

  /** A real client against a loopback port nothing listens on: every call is a transport error. */
  static HttpDemoBackendClient unreachableClient() throws IOException {
    int port;
    try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      port = probe.getLocalPort();
    }
    return clientFor("http://127.0.0.1:" + port);
  }

  private static HttpDemoBackendClient clientFor(String url) {
    return new HttpDemoBackendClient(new BackendConfig(url, Duration.ofSeconds(2), Duration.ofSeconds(5)));
  }

  /** Signs in at the backend and returns the token. */
  static String login(HttpDemoBackendClient client, String username, String password) {
    LoginResult result = client.login(new Credentials(username, password));
    if (result instanceof LoginResult.Authenticated(String token, var user)) {
      return token;
    }
    throw new AssertionError("backend login of " + username + " failed: " + result);
  }

  /** Creates a further administrator at the backend and returns its user name. */
  static String createAdministrator(HttpDemoBackendClient client, String adminToken) {
    return createUser(client, adminToken, "ROLE_ADMIN");
  }

  /** Creates a user with {@code role} at the backend and returns its user name. */
  static String createUser(HttpDemoBackendClient client, String adminToken, String role) {
    String username = "user" + NEXT_USER.incrementAndGet() + "x" + System.nanoTime() % 100_000;
    client.createUser(adminToken, username, PASSWORD, "Synthetic " + role, role);
    return username;
  }

  /**
   * Wipes the JVM-wide registries and runs the demo's bootstrap - the one
   * {@code DemoPolicyInitListener.serviceInit} runs once per JVM - so every test starts from
   * the shipped configuration.
   */
  static void runDemoBootstrap() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    LoginListeners.reset();
    VaadinRouteContext.reset();
    SessionManagementContext.reset();
    DemoPolicyInitListener.installSecurity();
  }

  /** Wipes what {@link #runDemoBootstrap()} installed. */
  static void resetSecurity() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    LoginListeners.reset();
    VaadinRouteContext.reset();
    SessionManagementContext.reset();
  }

  /** Fills and submits the login form of the given login view. */
  static void submitLogin(Component loginView, String username, String password) {
    find(loginView, TextField.class, LoginView.TF_USERNAME_ID).setValue(username);
    find(loginView, PasswordField.class, LoginView.PF_PASSWORD_ID).setValue(password);
    find(loginView, Button.class, LoginView.BTN_LOGIN_ID).click();
  }

  /** The first button below {@code root} with the given text. */
  static Button button(Component root, String text) {
    return descendant(root, Button.class, b -> text.equals(b.getText()))
        .orElseThrow(() -> new AssertionError("no button '" + text + "' below " + root));
  }

  static <T extends Component> T find(Component root, Class<T> type, String id) {
    return descendant(root, type, c -> c.getId().map(id::equals).orElse(false))
        .orElseThrow(() -> new AssertionError("no " + type.getSimpleName() + " #" + id));
  }

  static <T extends Component> Optional<T> descendant(Component root, Class<T> type,
                                                      java.util.function.Predicate<T> match) {
    if (type.isInstance(root) && match.test(type.cast(root))) {
      return Optional.of(type.cast(root));
    }
    return root.getChildren()
        .map(child -> descendant(child, type, match))
        .flatMap(Optional::stream)
        .findFirst();
  }

  /**
   * Another browser's session of the same service, as the servlet container leaves it
   * between two requests: registered, unlocked, known to the session listeners.
   */
  static VaadinSession openSecondSession() {
    VaadinServletService service = (VaadinServletService) VaadinService.getCurrent();
    MockHttpSession http = MockHttpSession.Companion.create(service.getServlet().getServletContext());
    VaadinSession session = new VaadinSession(service);
    ReentrantLock lock = new ReentrantLock();
    lock.lock();
    try {
      http.setAttribute(service.getServiceName() + ".lock", lock);
      http.setAttribute(VaadinSession.class.getName() + "." + service.getServiceName(), session);
      session.refreshTransients(new WrappedHttpSession(http), service);
      MockVaadin.fireSessionInit(service, session, VaadinRequest.getCurrent());
    } finally {
      lock.unlock();
    }
    return session;
  }

  /**
   * Runs {@code action} outside the browserless session's request: its lock is released
   * for the duration, as the container leaves an idle session, and - when {@code other} is
   * given - {@code other} is bound to the thread under its own lock. The browserless
   * session's lock and thread state are restored afterwards.
   */
  static void asOtherSession(VaadinSession other, Runnable action) {
    Map<Class<?>, CurrentInstance> instances = CurrentInstance.getInstances();
    ReentrantLock ownLock = (ReentrantLock) VaadinSession.getCurrent().getLockInstance();
    int holds = ownLock.getHoldCount();
    for (int i = 0; i < holds; i++) {
      ownLock.unlock();
    }
    CurrentInstance.clearAll();
    try {
      if (other == null) {
        action.run();
      } else {
        VaadinSession.setCurrent(other);
        other.getLockInstance().lock();
        try {
          action.run();
        } finally {
          other.getLockInstance().unlock();
        }
      }
    } finally {
      for (int i = 0; i < holds; i++) {
        ownLock.lock();
      }
      CurrentInstance.clearAll();
      CurrentInstance.restoreInstances(instances);
    }
  }

  /** Reads state of a session under that session's lock. */
  static <T> T inSession(VaadinSession session, Supplier<T> action) {
    session.getLockInstance().lock();
    try {
      return action.get();
    } finally {
      session.getLockInstance().unlock();
    }
  }
}
