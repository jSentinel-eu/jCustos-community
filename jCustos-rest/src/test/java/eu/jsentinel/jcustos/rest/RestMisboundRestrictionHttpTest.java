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
import eu.jsentinel.jcustos.annotations.PropagateToken;
import eu.jsentinel.jcustos.authorization.annotations.JCustosAnnotation;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.annotation.ElementType;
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
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL021 (CWE-1188, CWE-862): a handler method that carries a consumer-defined restriction whose
 * {@code @JCustosAnnotation} names a class that is no evaluator. The scanner used to take such a
 * binding for "no restriction", so the filter served the endpoint to anonymous callers, and with
 * deny-by-default the start-up check reported it as open by omission instead of as broken. A
 * real JDK {@link HttpServer} on loopback routes the request through the real filter; its error
 * mapping answers what the filter throws with 500. {@code @PropagateToken}, declared advice,
 * stays no restriction.
 */
@DisplayName("RestAuthorizationFilter over HTTP - handler with a restriction bound to a non-evaluator (SL021)")
class RestMisboundRestrictionHttpTest {

  private final AtomicInteger handled = new AtomicInteger();
  private final HttpClient client = HttpClient.newHttpClient();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(new RecordingAuditSink());
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api/ledger", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api/ledger";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("the start-up check fails for the misbound handler instead of reporting it as open")
  void startUpCheck_fails() throws NoSuchMethodException {
    Method purge = LedgerHandlers.class.getMethod("purge", RestRequest.class, RestResponse.class);
    Method relay = LedgerHandlers.class.getMethod("relay", RestRequest.class, RestResponse.class);

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> RestAuthorizationFilter.isOpenByOmission(purge, LedgerHandlers.class));
    assertTrue(failure.getMessage().contains(AuditorsOnly.class.getName())
        && failure.getMessage().contains(AuditorCheck.class.getName()), failure.getMessage());
    assertTrue(RestAuthorizationFilter.isOpenByOmission(relay, LedgerHandlers.class),
        "@PropagateToken is advice, no restriction: the handler is open by omission");
  }

  @Test
  @DisplayName("an anonymous request never reaches the misbound handler, with or without deny-by-default")
  void anonymousRequest_neverReachesTheHandler() throws Exception {
    for (boolean denyByDefault : new boolean[]{false, true}) {
      JCustosServiceResolver.setDenyByDefault(denyByDefault);
      HttpResponse<String> purge = client.send(
          HttpRequest.newBuilder(URI.create(base + "/purge")).GET().build(),
          HttpResponse.BodyHandlers.ofString());

      assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), purge.statusCode(),
          "a misbound restriction used to be served with 200 to anybody");
    }
    assertEquals(0, handled.get(), "no request may reach the handler");
  }

  @Test
  @DisplayName("the advice-only handler is decided as an unannotated one: served, refused under deny-by-default")
  void adviceOnlyHandler_followsDenyByDefault() throws Exception {
    JCustosServiceResolver.setDenyByDefault(false);
    HttpResponse<String> served = client.send(
        HttpRequest.newBuilder(URI.create(base + "/relay")).GET().build(),
        HttpResponse.BodyHandlers.ofString());
    assertEquals(HttpStatus.OK.code(), served.statusCode());

    JCustosServiceResolver.setDenyByDefault(true);
    HttpResponse<String> refused = client.send(
        HttpRequest.newBuilder(URI.create(base + "/relay")).GET().build(),
        HttpResponse.BodyHandlers.ofString());
    assertFalse(HttpStatus.fromCode(refused.statusCode()).isSuccessful(),
        "deny-by-default: " + refused.statusCode());
    assertEquals(1, handled.get(), "only the request without deny-by-default is handled");
  }

  // ── the application side: a router that wires each endpoint with its handler class ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      int[] status = {HttpStatus.OK.code()};
      RestResponse response = new RestResponse() {
        @Override
        public void status(int statusCode) {
          status[0] = statusCode;
        }

        @Override
        public void body(String value) {
          // the status is what this test looks at
        }

        @Override
        public void header(String name, String value) {
          exchange.getResponseHeaders().set(name, value);
        }
      };
      String path = exchange.getRequestURI().getPath();
      String name = path.substring(path.lastIndexOf('/') + 1);
      LedgerHandlers handlers = new LedgerHandlers(handled);
      RestAuthorizationFilter filter = new RestAuthorizationFilter(request -> Optional.empty());
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), path, Map.of(), Map.of());
      try {
        Method method = LedgerHandlers.class.getMethod(name, RestRequest.class, RestResponse.class);
        RestHandler handler = (req, res) -> {
          if ("purge".equals(name)) {
            handlers.purge(req, res);
          } else {
            handlers.relay(req, res);
          }
        };
        filter.authorizeAndHandle(request, response, handler, method, LedgerHandlers.class);
      } catch (RuntimeException | NoSuchMethodException failure) {
        // the application's generic error mapping
        status[0] = HttpStatus.INTERNAL_SERVER_ERROR.code();
      }
      exchange.sendResponseHeaders(status[0], -1);
    }
  }

  // ── fixtures ──

  /** Meant as a check; implements neither AccessEvaluator nor AuthorizationEvaluator. */
  public static final class AuditorCheck {
    /** Instantiable, as an evaluator would be. */
    public AuditorCheck() {
    }

    /** Looks like a check, but nothing calls it. */
    public boolean allows(Object subject) {
      return false;
    }
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target({ElementType.METHOD, ElementType.TYPE})
  @JCustosAnnotation(AuditorCheck.class)
  public @interface AuditorsOnly {
  }

  /** The class carries no restriction, so nothing stands in for the method's own. */
  public static final class LedgerHandlers {
    private final AtomicInteger handled;

    LedgerHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @AuditorsOnly
    public void purge(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }

    @PropagateToken
    public void relay(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }
}
