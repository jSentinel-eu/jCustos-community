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
package eu.jsentinel.jcustos.rest;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.annotations.RequiresRole;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * SB15 (CWE-862): the restriction sits on a method of a generic interface, and the handler
 * class inherits the implementing method from a base class that does not know the interface.
 * javac puts the bridge method into the handler class, which the scanner used to ignore, so
 * the filter served the endpoint to every caller under allow-by-omission. A real JDK
 * {@link HttpServer} on loopback routes the requests through the real filter; a resolver with
 * synthetic users stands in for authentication.
 */
@DisplayName("RestAuthorizationFilter over HTTP - generic contract implemented by an inherited method (SB15)")
class RestGenericInheritedHandlerHttpTest {

  private static final String USER_HEADER = "X-Test-User";

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(new RecordingAuditSink());
    JCustosServiceResolver.setDenyByDefault(false);
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api/users", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api/users";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("anonymous -> 401, USER -> 403, ADMIN -> 200; the handler runs only for ADMIN")
  void inheritedGenericImplementation_demandsTheRoleOfTheContract() throws Exception {
    assertEquals(HttpStatus.UNAUTHORIZED.code(), delete(null).statusCode(),
        "an anonymous caller used to be served with 200");
    assertEquals(0, handled.get());

    assertEquals(HttpStatus.FORBIDDEN.code(), delete("bob").statusCode());
    assertEquals(0, handled.get());

    assertEquals(HttpStatus.OK.code(), delete("alice").statusCode());
    assertEquals(1, handled.get(), "only the ADMIN request reaches the handler");
  }

  @Test
  @DisplayName("the start-up check does not report the method as open by omission")
  void startUpCheck_seesTheContract() throws NoSuchMethodException {
    Method delete = UserHandlers.class.getMethod("delete", RestRequest.class, RestResponse.class);
    assertEquals(GenericHandlers.class, delete.getDeclaringClass(), "the premise of the finding");

    assertFalse(RestAuthorizationFilter.isOpenByOmission(delete, UserHandlers.class));
  }

  private HttpResponse<String> delete(String user) throws IOException, InterruptedException {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + "/42")).DELETE();
    if (user != null) {
      request.header(USER_HEADER, user);
    }
    return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  // ── the application side: the route wired with Method and handler class ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String user = exchange.getRequestHeaders().getFirst(USER_HEADER);
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
          user == null ? Map.of() : Map.of(USER_HEADER, user), Map.of());
      UserHandlers handlers = new UserHandlers(handled);
      try {
        Method delete = UserHandlers.class.getMethod("delete", RestRequest.class, RestResponse.class);
        new RestAuthorizationFilter(RestGenericInheritedHandlerHttpTest::resolve)
            .authorizeAndHandle(request, response, handlers::delete, delete, UserHandlers.class);
      } catch (RuntimeException | NoSuchMethodException failure) {
        // the application's generic error mapping
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  /** Synthetic users: alice is an administrator, bob a plain user. */
  private static Optional<JCustosSubject> resolve(RestRequest request) {
    String user = request.headers().get(USER_HEADER);
    if ("alice".equals(user)) {
      return Optional.of(new JCustosSubject("alice", "Alice", Set.of(new RoleName("ADMIN")), Set.of()));
    }
    if ("bob".equals(user)) {
      return Optional.of(new JCustosSubject("bob", "Bob", Set.of(new RoleName("USER")), Set.of()));
    }
    return Optional.empty();
  }

  private static final class Captured implements RestResponse {
    private final Map<String, String> headers = new LinkedHashMap<>();
    private int status = HttpStatus.OK.code();

    @Override
    public void status(int statusCode) {
      this.status = statusCode;
    }

    @Override
    public void body(String value) {
      // the status is what this test looks at
    }

    @Override
    public void header(String name, String value) {
      headers.put(name, value);
    }
  }

  // ── fixtures: the shape of the finding ──

  /** The generic contract carries the restriction. */
  public interface CrudApi<T> {
    @RequiresRole("ADMIN")
    void delete(T request, RestResponse response);
  }

  /** Reusable plumbing that knows nothing of {@link CrudApi}. */
  public static class GenericHandlers {
    private final AtomicInteger handled;

    GenericHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    public void delete(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }

  /** Joins both: javac puts the bridge delete(Object, RestResponse) here. */
  public static final class UserHandlers extends GenericHandlers implements CrudApi<RestRequest> {
    UserHandlers(AtomicInteger handled) {
      super(handled);
    }
  }
}
