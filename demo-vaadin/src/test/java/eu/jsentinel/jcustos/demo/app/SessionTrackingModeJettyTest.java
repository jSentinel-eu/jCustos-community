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
package eu.jsentinel.jcustos.demo.app;

import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import jakarta.servlet.SessionTrackingMode;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.eclipse.jetty.ee11.webapp.WebAppContext;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL111 (CWE-598, CWE-384): the container that deploys the demo's real {@code web.xml}
 * tracks the session by the cookie alone. A request that carries a known session id in the
 * URL ({@code ;jsessionid=...}) and no cookie gets a session of its own, never the one whose id
 * it carried.
 * <p>
 * No mocks: an embedded Jetty 12.1 ee11 on the loopback interface with an ephemeral port, a
 * {@link WebAppContext} that reads the demo's descriptor, a small servlet that reports the id of
 * its session, and the JDK {@link HttpClient} without a cookie handler. The Vaadin servlet is
 * not started: the context runs without annotation scanning, so only the descriptor is applied.
 */
@DisplayName("SL111 — the deployed descriptor accepts no session id from the URL")
class SessionTrackingModeJettyTest {

  private static final String PROBE_PATH = "/session-probe";
  private static final String URL_ID_PARAMETER = ";jsessionid=";

  private Server server;
  private WebAppContext context;

  @AfterEach
  void stop() throws Exception {
    if (server != null) {
      server.stop();
    }
  }

  @Test
  @DisplayName("the effective tracking modes of the deployed context are [COOKIE]")
  void effectiveTrackingModesAreCookieOnly() throws Exception {
    start();
    assertEquals(Set.of(SessionTrackingMode.COOKIE),
        context.getServletContext().getEffectiveSessionTrackingModes());
  }

  @Test
  @DisplayName("an id in the URL without a cookie opens a new session, it does not join the known one")
  void idFromTheUrlIsNotAccepted() throws Exception {
    URI base = start();
    HttpClient client = HttpClient.newHttpClient();

    HttpResponse<String> first = client.send(
        HttpRequest.newBuilder(base.resolve(PROBE_PATH)).GET().build(),
        HttpResponse.BodyHandlers.ofString());
    assertEquals(HttpStatus.OK.code(), first.statusCode());
    String known = first.body().split(" ")[0];
    assertTrue(cookieValue(first).filter(v -> carries(v, known)).isPresent(),
        "precondition: the first response sets the application's cookie with the new id");

    HttpResponse<String> planted = client.send(
        HttpRequest.newBuilder(URI.create(base + PROBE_PATH + URL_ID_PARAMETER + known))
            .GET().build(),
        HttpResponse.BodyHandlers.ofString());
    assertEquals(HttpStatus.OK.code(), planted.statusCode());
    String[] fields = planted.body().split(" ");
    assertNotEquals(known, fields[0], "the request must not run in the session named in its URL");
    assertEquals("false", fields[1], "isRequestedSessionIdFromURL()");
    assertTrue(cookieValue(planted).filter(v -> carries(v, fields[0])).isPresent(),
        "the new session is handed out as a cookie: " + planted.headers().map());
  }

  private URI start() throws Exception {
    server = new Server();
    ServerConnector connector = new ServerConnector(server);
    connector.setHost("127.0.0.1");
    connector.setPort(0);
    server.addConnector(connector);

    context = new WebAppContext();
    context.setContextPath("/");
    context.setBaseResourceAsPath(Path.of("src", "main", "webapp").toAbsolutePath());
    context.setDescriptor(Path.of("src", "main", "webapp", "WEB-INF", "web.xml")
        .toAbsolutePath().toString());
    context.setParentLoaderPriority(true);
    context.addServlet(SessionProbe.class, PROBE_PATH);
    server.setHandler(context);
    server.start();
    return URI.create("http://127.0.0.1:" + connector.getLocalPort());
  }

  /** The value of the application's session cookie in {@code response}, if it sets one. */
  private static Optional<String> cookieValue(HttpResponse<?> response) {
    String prefix = SessionCookieConfigTest.COOKIE_NAME + "=";
    return response.headers().allValues("Set-Cookie").stream()
        .filter(header -> header.startsWith(prefix))
        .map(header -> header.substring(prefix.length()).split(";", 2)[0])
        .findFirst();
  }

  /** Jetty extends the id in the cookie by its worker name ({@code <id>.node0}). */
  private static boolean carries(String cookieValue, String sessionId) {
    return cookieValue.equals(sessionId) || cookieValue.startsWith(sessionId + ".");
  }

  /** Reports the id of the request's session and whether the requested id came from the URL. */
  public static final class SessionProbe extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
        throws IOException {
      String id = request.getSession(true).getId();
      response.setContentType(MediaType.TEXT_PLAIN.mime());
      response.getWriter().print(id + " " + request.isRequestedSessionIdFromURL());
    }
  }
}
