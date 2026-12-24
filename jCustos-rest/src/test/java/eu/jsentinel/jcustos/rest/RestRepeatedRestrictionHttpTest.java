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
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.AccessDeniedException;
import eu.jsentinel.jcustos.authorization.api.AccessEvaluator;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.navigation.AccessContext;
import eu.jsentinel.jcustos.authorization.navigation.AccessDecision;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.annotation.ElementType;
import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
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
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB14 (CWE-862): a handler method that carries a consumer-defined, {@code @Repeatable}
 * restriction twice. The compiler stores the two annotations as one container annotation,
 * which the scanner did not recognise, so the filter served the endpoint to anonymous
 * callers and the start-up check reported it as open by omission. A real JDK
 * {@link HttpServer} on loopback routes the request through the real filter; its error
 * mapping answers what the filter throws with 500.
 */
@DisplayName("RestAuthorizationFilter over HTTP - handler with a repeated restriction annotation (SB14)")
class RestRepeatedRestrictionHttpTest {

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(new RecordingAuditSink());
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api/vault", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api/vault";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("the start-up check fails for the doubly scoped handler instead of reporting it as open")
  void startUpCheck_fails() throws NoSuchMethodException {
    Method export = VaultHandlers.class.getMethod("export", RestRequest.class, RestResponse.class);
    Method open = VaultHandlers.class.getMethod("open", RestRequest.class, RestResponse.class);

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> RestAuthorizationFilter.isOpenByOmission(export, VaultHandlers.class));
    assertTrue(failure.getMessage().contains(RequiresScope.class.getName()), failure.getMessage());
    assertFalse(RestAuthorizationFilter.isOpenByOmission(open, VaultHandlers.class),
        "a single @RequiresScope is a restriction");
  }

  @Test
  @DisplayName("an anonymous request never reaches either handler, with or without deny-by-default")
  void anonymousRequest_neverReachesTheHandler() throws Exception {
    for (boolean denyByDefault : new boolean[]{false, true}) {
      JCustosServiceResolver.setDenyByDefault(denyByDefault);
      HttpResponse<String> export = client.send(
          HttpRequest.newBuilder(URI.create(base + "/export")).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      HttpResponse<String> open = client.send(
          HttpRequest.newBuilder(URI.create(base + "/open")).GET().build(),
          HttpResponse.BodyHandlers.ofString());

      assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), export.statusCode(),
          "two scopes used to be served with 200 to anybody");
      assertFalse(HttpStatus.fromCode(open.statusCode()).isSuccessful(),
          "one scope: " + open.statusCode());
    }
    assertEquals(0, handled.get(), "no request may reach a handler");
  }

  // ── the application side: a router that wires each endpoint with its handler class ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String path = exchange.getRequestURI().getPath();
      String name = path.substring(path.lastIndexOf('/') + 1);
      VaultHandlers handlers = new VaultHandlers(handled);
      RestAuthorizationFilter filter = new RestAuthorizationFilter(request -> Optional.empty());
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), path, Map.of(), Map.of());
      try {
        Method method = VaultHandlers.class.getMethod(name, RestRequest.class, RestResponse.class);
        RestHandler handler = (req, res) -> {
          if ("export".equals(name)) {
            handlers.export(req, res);
          } else {
            handlers.open(req, res);
          }
        };
        filter.authorizeAndHandle(request, response, handler, method, VaultHandlers.class);
      } catch (RuntimeException | NoSuchMethodException failure) {
        // the application's generic error mapping
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
        response.body("");
      }
      response.writeTo(exchange);
    }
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

    void writeTo(HttpExchange exchange) throws IOException {
      headers.forEach((name, value) -> exchange.getResponseHeaders().set(name, value));
      exchange.sendResponseHeaders(status, -1);
    }
  }

  // ── fixtures ──

  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @Repeatable(RequiresScopes.class)
  @JCustosAnnotation(DenyAllScopes.class)
  public @interface RequiresScope {
    String value();
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  public @interface RequiresScopes {
    RequiresScope[] value();
  }

  /** Nobody holds a scope in this test. */
  public static final class DenyAllScopes implements AccessEvaluator<RequiresScope> {

    /** Instantiated by the filter. */
    public DenyAllScopes() {
    }

    @Override
    public AccessDecision evaluate(AccessContext context, RequiresScope annotation) {
      return AccessDecision.deniedWithError(AccessDeniedException.class,
          "scope " + annotation.value() + " not granted");
    }
  }

  /** The class carries no restriction, so nothing stands in for the method's own. */
  public static final class VaultHandlers {
    private final AtomicInteger handled;

    VaultHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @RequiresScope("vault:open")
    public void open(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }

    @RequiresScope("vault:open")
    @RequiresScope("vault:audit")
    public void export(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }
}
