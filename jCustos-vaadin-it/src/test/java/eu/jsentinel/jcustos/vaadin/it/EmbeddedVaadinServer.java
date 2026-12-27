/**
 * Copyright © 2026 Sven Ruppert (contact@sven-ruppert.com)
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
package eu.jsentinel.jcustos.vaadin.it;

import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.page.AppShellConfigurator;
import com.vaadin.flow.di.LookupInitializer;
import com.vaadin.flow.router.InternalServerError;
import com.vaadin.flow.router.RouteNotFoundError;
import com.vaadin.flow.server.InitParameters;
import com.vaadin.flow.server.VaadinService;
import com.vaadin.flow.server.VaadinServlet;
import com.vaadin.flow.server.VaadinSession;
import com.vaadin.flow.server.communication.JSR356WebsocketInitializer;
import com.vaadin.flow.server.startup.ErrorNavigationTargetInitializer;
import com.vaadin.flow.server.startup.LookupServletContainerInitializer;
import com.vaadin.flow.server.startup.RouteRegistryInitializer;
import com.vaadin.flow.server.startup.VaadinAppShellInitializer;
import jakarta.servlet.ServletContainerInitializer;
import jakarta.servlet.ServletException;
import org.eclipse.jetty.ee11.servlet.ServletContextHandler;
import org.eclipse.jetty.ee11.servlet.ServletHolder;
import org.eclipse.jetty.ee11.websocket.jakarta.server.config.JakartaWebSocketServletContainerInitializer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;

import java.net.URI;
import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * A Vaadin application on embedded Jetty 12 (ee11) with JSR-356 WebSocket, listening on the
 * loopback interface on a free port.
 *
 * <p>The servlet container initialisers Vaadin registers through
 * {@code META-INF/services} are added by hand with the classes they would have found by
 * annotation scanning, so the start-up is deterministic and needs no class-path scan. Jetty's
 * Jakarta WebSocket initialiser publishes the {@code ServerContainer} before Vaadin's
 * {@link JSR356WebsocketInitializer} runs, so Atmosphere registers its {@code JSR356Endpoint}
 * exactly as in a deployed application. The Vaadin servlet runs in production mode; no
 * frontend bundle is needed because the tests never load the client engine.
 *
 * <p>Every {@link VaadinSession} the service creates is recorded, so a test can inspect the
 * server side of what its clients did.
 */
final class EmbeddedVaadinServer implements AutoCloseable {

  static final String LOOPBACK = "127.0.0.1";

  /** The package prefix of the initialisers of jCustos (SL080). */
  private static final String JCUSTOS_PACKAGE = "eu.jsentinel.jcustos.";

  /** The sessions the running service created, in creation order. */
  static final List<VaadinSession> SESSIONS = new CopyOnWriteArrayList<>();

  /** What the application does once its service is initialised; set by {@link #start}. */
  private static volatile Consumer<VaadinService> onServiceInit = service -> { };

  private final Server server;
  private final URI base;

  private EmbeddedVaadinServer(Server server, URI base) {
    this.server = server;
    this.base = base;
  }

  /**
   * Starts the application.
   *
   * @param initialisation what the application does once its service is initialised - the
   *                       place of its security bootstrap
   * @param shell          the application shell; carries {@code @Push}
   * @param routes         the route classes
   */
  @SafeVarargs
  static EmbeddedVaadinServer start(Consumer<VaadinService> initialisation,
                                    Class<? extends AppShellConfigurator> shell,
                                    Class<? extends Component>... routes) throws Exception {
    SESSIONS.clear();
    onServiceInit = initialisation;
    Server server = new Server();
    ServerConnector connector = new ServerConnector(server);
    connector.setHost(LOOPBACK);
    connector.setPort(0);
    server.addConnector(connector);

    ServletContextHandler context = new ServletContextHandler(ServletContextHandler.SESSIONS);
    context.setContextPath("/");
    // Vaadin's initialisers load classes through the context's class loader
    context.setClassLoader(EmbeddedVaadinServer.class.getClassLoader());
    context.setInitParameter(InitParameters.SERVLET_PARAMETER_PRODUCTION_MODE, "true");
    context.addServletContainerInitializer(new LookupServletContainerInitializer(),
        LookupInitializer.class);
    context.addServletContainerInitializer(new RouteRegistryInitializer(), routes);
    context.addServletContainerInitializer(new ErrorNavigationTargetInitializer(),
        RouteNotFoundError.class, InternalServerError.class);
    context.addServletContainerInitializer(new VaadinAppShellInitializer(), shell);
    // SL080: the initialisers of jCustos as a deployed application gets them, through
    // META-INF/services/jakarta.servlet.ServletContainerInitializer of their jars - this
    // ServletContextHandler scans no jars itself, so the services file is read here
    ServiceLoader.load(ServletContainerInitializer.class,
            EmbeddedVaadinServer.class.getClassLoader()).stream()
        .filter(provider -> provider.type().getName().startsWith(JCUSTOS_PACKAGE))
        .map(ServiceLoader.Provider::get)
        .forEach(context::addServletContainerInitializer);
    JakartaWebSocketServletContainerInitializer.configure(context, null);
    context.addEventListener(new JSR356WebsocketInitializer());

    ServletHolder vaadin = new ServletHolder("vaadin", RecordingVaadinServlet.class);
    vaadin.setInitOrder(1);
    vaadin.setAsyncSupported(true);
    context.addServlet(vaadin, "/*");

    server.setHandler(context);
    server.start();
    URI base = URI.create("http://" + LOOPBACK + ":" + connector.getLocalPort() + "/");
    return new EmbeddedVaadinServer(server, base);
  }

  /** The base address, ending in a slash. */
  URI base() {
    return base;
  }

  @Override
  public void close() throws Exception {
    server.stop();
    SESSIONS.clear();
  }

  /** Vaadin's servlet, recording the sessions its service creates. */
  public static final class RecordingVaadinServlet extends VaadinServlet {

    private static final long serialVersionUID = 1L;

    @Override
    protected void servletInitialized() throws ServletException {
      super.servletInitialized();
      getService().addSessionInitListener(event -> SESSIONS.add(event.getSession()));
      onServiceInit.accept(getService());
    }
  }
}
