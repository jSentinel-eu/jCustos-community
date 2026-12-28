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
import eu.jsentinel.jcustos.audit.AccessDenied;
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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB12 (CWE-863): a handler class that inherits {@code @RequiresRole("USER")} from one
 * interface and {@code @RequiresRole("ADMIN")} from another. The filter used to take the
 * restriction of the first interface and served the admin endpoint to a {@code USER}. A
 * real JDK {@link HttpServer} on loopback routes the request through the real filter;
 * its error mapping answers what the filter throws with 500.
 */
@DisplayName("RestAuthorizationFilter over HTTP - handler class with ambiguous inherited restrictions (SB12)")
class RestAmbiguousRestrictionHttpTest {

  private final AtomicInteger handled = new AtomicInteger();
  private final RecordingAuditSink audit = new RecordingAuditSink();
  private final HttpClient client = HttpClient.newHttpClient();
  private HttpServer server;
  private String base;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.setJCustosAuditService(audit);
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api/documents", this::route);
    server.start();
    base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort() + "/api/documents";
  }

  @AfterEach
  void stop() {
    server.stop(0);
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
  }

  @Test
  @DisplayName("the start-up check refuses to classify the handler instead of reporting it as protected by USER")
  void startUpCheck_fails() throws NoSuchMethodException {
    Method purge = DocumentHandlers.class.getMethod("purge", RestRequest.class, RestResponse.class);
    Method read = DocumentHandlers.class.getMethod("read", RestRequest.class, RestResponse.class);

    IllegalStateException failure = assertThrows(IllegalStateException.class,
        () -> RestAuthorizationFilter.isOpenByOmission(purge, DocumentHandlers.class));
    assertTrue(failure.getMessage().contains(DocumentReaderApi.class.getName()), failure.getMessage());
    assertTrue(failure.getMessage().contains(DocumentAdminApi.class.getName()), failure.getMessage());
    assertThrows(IllegalStateException.class,
        () -> RestAuthorizationFilter.isOpenByOmission(read, DocumentHandlers.class));
  }

  @Test
  @DisplayName("a USER request to the admin endpoint never reaches the handler, with or without deny-by-default")
  void userRequest_neverReachesTheHandler() throws Exception {
    for (boolean denyByDefault : new boolean[]{false, true}) {
      JCustosServiceResolver.setDenyByDefault(denyByDefault);
      HttpResponse<String> purge = client.send(
          HttpRequest.newBuilder(URI.create(base + "/purge")).DELETE().build(),
          HttpResponse.BodyHandlers.ofString());
      HttpResponse<String> read = client.send(
          HttpRequest.newBuilder(URI.create(base + "/read")).GET().build(),
          HttpResponse.BodyHandlers.ofString());

      assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), purge.statusCode());
      assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.code(), read.statusCode());
    }
    assertEquals(0, handled.get(), "no request may reach the handler");
    // SC082 (CWE-778): every refused request is audited as Misconfigured. The scan fails before
    // the subject is resolved, so the refusals are anonymous and bundled per reason and client
    // address (SL206): sum refusalCount() instead of counting events.
    RestRefusalAudit.flushAll();
    List<AccessDenied> denied = audit.all(AccessDenied.class);
    assertTrue(denied.stream().allMatch(
        event -> "Misconfigured:java.lang.IllegalStateException".equals(event.reason())), denied::toString);
    assertEquals(4, denied.stream().mapToInt(AccessDenied::refusalCount).sum(),
        "events: " + audit.events());
  }

  // ── the application side: a router that wires each endpoint with its handler class ──

  private void route(HttpExchange exchange) throws IOException {
    try (exchange) {
      Captured response = new Captured();
      String path = exchange.getRequestURI().getPath();
      String name = path.substring(path.lastIndexOf('/') + 1);
      DocumentHandlers handlers = new DocumentHandlers(handled);
      RestAuthorizationFilter filter = new RestAuthorizationFilter(request ->
          Optional.of(new JCustosSubject("alice", "Alice", Set.of(new RoleName("USER")), Set.of())));
      RestRequest request = new RestAuthorizationFilterTest.SimpleRestRequest(
          exchange.getRequestMethod(), path, Map.of(), Map.of());
      try {
        Method method = DocumentHandlers.class.getMethod(name, RestRequest.class, RestResponse.class);
        RestHandler handler = (req, res) -> {
          if ("purge".equals(name)) {
            handlers.purge(req, res);
          } else {
            handlers.read(req, res);
          }
        };
        filter.authorizeAndHandle(request, response, handler, method, DocumentHandlers.class);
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

  @RequiresRole("USER")
  public interface DocumentReaderApi {
    void read(RestRequest request, RestResponse response);
  }

  @RequiresRole("ADMIN")
  public interface DocumentAdminApi {
    void purge(RestRequest request, RestResponse response);
  }

  /** Inherits USER and ADMIN; until 00.84.30 the first interface decided for both endpoints. */
  public static final class DocumentHandlers implements DocumentReaderApi, DocumentAdminApi {
    private final AtomicInteger handled;

    DocumentHandlers(AtomicInteger handled) {
      this.handled = handled;
    }

    @Override
    public void read(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }

    @Override
    public void purge(RestRequest request, RestResponse response) {
      handled.incrementAndGet();
      response.status(HttpStatus.OK.code());
    }
  }
}
