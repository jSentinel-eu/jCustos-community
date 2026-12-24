/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.rest.propagation;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.annotations.PropagateToken;
import eu.jsentinel.jcustos.authorization.annotations.PublicRoute;
import eu.jsentinel.jcustos.authorization.annotations.RequiresPermission;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PassThroughStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.rest.RestTokenCredentialFilter;
import eu.jsentinel.jcustos.credential.propagation.rest.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.propagation.proxy.PropagatingProxy;
import eu.jsentinel.jcustos.rest.BearerTokenExtractor;
import eu.jsentinel.jcustos.rest.RestAuthorizationFilter;
import eu.jsentinel.jcustos.rest.RestHandler;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestResponse;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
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
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB61 (CWE-488, CWE-441, CWE-226), end to end: a REST service on a fixed one-thread pool,
 * {@link RestAuthorizationFilter} outside, {@link RestTokenCredentialFilter} inside around the
 * handler, a subject resolver that binds the token it accepted (the REST setup guide's
 * pattern), and a real {@link PropagatingProxy} client that calls a backend. User A is refused
 * with {@code 403}; an anonymous caller then reaches a {@link PublicRoute} on the same worker
 * thread. Before the fix the backend received user A's token with the anonymous call.
 *
 * <p>Both HTTP servers are JDK {@link HttpServer}s on loopback; the filters, the store, the
 * pass-through strategy and the proxy are the real ones.
 */
@DisplayName("Token propagation behind the REST filters - no token of an earlier user (SB61)")
class StaleRestCredentialHttpTest {

  private static final String TOKEN_OF_USER_A = "synthetic-token-of-user-A";

  private final HttpClient client = HttpClient.newHttpClient();
  private final List<Optional<String>> backendAuthorization = new CopyOnWriteArrayList<>();
  private final TokenCredentialStore store = new ThreadLocalTokenCredentialStore();
  private final ExecutorService worker = Executors.newSingleThreadExecutor();

  private HttpServer backend;
  private HttpServer service;
  private String serviceBase;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setJCustosAuditService(new RecordingAuditSink());
    JCustosServiceResolver.setTokenCredentialStore(store);
    JCustosServiceResolver.registerOutboundTokenStrategy(
        PassThroughStrategy.NAME, PassThroughStrategy.INSTANCE);

    backend = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    backend.createContext("/catalogue", exchange -> {
      try (exchange) {
        backendAuthorization.add(Optional.ofNullable(
            exchange.getRequestHeaders().getFirst("Authorization")));
        exchange.sendResponseHeaders(HttpStatus.NO_CONTENT.code(), -1);
      }
    });
    backend.start();
    CatalogueClient catalogue = PropagatingProxy.wrap(
        CatalogueClient.class, new HttpCatalogueClient(baseOf(backend) + "/catalogue"));

    RestAuthorizationFilter authorization = new RestAuthorizationFilter(bindingResolver());
    RestTokenCredentialFilter credentialFilter = new RestTokenCredentialFilter(store);
    service = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    service.setExecutor(worker);
    service.createContext("/", exchange -> route(exchange, authorization, credentialFilter,
        catalogue));
    service.start();
    serviceBase = baseOf(service);
  }

  @AfterEach
  void stop() throws InterruptedException {
    service.stop(0);
    backend.stop(0);
    worker.shutdown();
    assertTrue(worker.awaitTermination(5, TimeUnit.SECONDS));
    OutboundHeaderContext.clear();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a refused request of user A leaves no token for the next anonymous call on the worker")
  void refusedRequest_thenAnonymousPublicCall_forwardsNoToken() throws Exception {
    HttpResponse<Void> refused = client.send(
        HttpRequest.newBuilder(URI.create(serviceBase + "/api/admin/report"))
            .header("Authorization", "Bearer " + TOKEN_OF_USER_A).GET().build(),
        HttpResponse.BodyHandlers.discarding());
    assertEquals(HttpStatus.FORBIDDEN.code(), refused.statusCode());

    Optional<TokenCredential> onWorker = worker.submit(store::current).get(5, TimeUnit.SECONDS);

    HttpResponse<Void> anonymous = client.send(
        HttpRequest.newBuilder(URI.create(serviceBase + "/public/catalogue")).GET().build(),
        HttpResponse.BodyHandlers.discarding());
    assertEquals(HttpStatus.OK.code(), anonymous.statusCode());

    assertEquals(List.of(Optional.<String>empty()), backendAuthorization,
        "the backend received an Authorization header with the anonymous call");
    assertTrue(onWorker.isEmpty(), "user A's token stayed on the worker after the 403");
  }

  @Test
  @DisplayName("control: a caller with its own bearer on the public route forwards its own token")
  void ownBearerOnPublicRoute_isForwarded() throws Exception {
    HttpResponse<Void> response = client.send(
        HttpRequest.newBuilder(URI.create(serviceBase + "/public/catalogue"))
            .header("Authorization", "Bearer " + TOKEN_OF_USER_A).GET().build(),
        HttpResponse.BodyHandlers.discarding());

    assertEquals(HttpStatus.OK.code(), response.statusCode());
    assertEquals(List.of(Optional.of("Bearer " + TOKEN_OF_USER_A)), backendAuthorization);
  }

  // ── the application side ──

  /** The router: authorisation outside, the credential filter inside around the handler. */
  private void route(HttpExchange exchange,
                     RestAuthorizationFilter authorization,
                     RestTokenCredentialFilter credentialFilter,
                     CatalogueClient catalogue) throws IOException {
    try (exchange) {
      StatusOnly response = new StatusOnly();
      RestRequest request = new ExchangeRequest(exchange);
      String name = "/public/catalogue".equals(exchange.getRequestURI().getPath())
          ? "catalogue" : "report";
      try {
        Method method = Handlers.class.getMethod(name, RestRequest.class, RestResponse.class);
        Handlers handlers = new Handlers(catalogue);
        RestHandler handler = (req, res) -> credentialFilter.runWithCredential(req, () -> {
          if ("catalogue".equals(name)) {
            handlers.catalogue(req, res);
          } else {
            handlers.report(req, res);
          }
        });
        authorization.authorizeAndHandle(request, response, handler, method, Handlers.class);
      } catch (NoSuchMethodException | RuntimeException failure) {
        response.status(HttpStatus.INTERNAL_SERVER_ERROR.code());
      }
      exchange.sendResponseHeaders(response.status, -1);
    }
  }

  /** The resolver of the REST setup guide: accept the bearer, bind it, return the subject. */
  private static RestSubjectResolver bindingResolver() {
    return request -> new BearerTokenExtractor().extract(request).map(raw -> {
      JCustosServiceResolver.tokenCredentialStore().bind(new BearerToken(raw));
      return new JCustosSubject("user-a", "User A", Set.of(), Set.of());
    });
  }

  private static String baseOf(HttpServer server) {
    return "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  /** Handlers of the service. */
  public static final class Handlers {
    private final CatalogueClient catalogue;

    Handlers(CatalogueClient catalogue) {
      this.catalogue = catalogue;
    }

    @RequiresPermission("report:read")
    public void report(RestRequest request, RestResponse response) {
      response.status(HttpStatus.OK.code());
    }

    @PublicRoute
    public void catalogue(RestRequest request, RestResponse response) {
      catalogue.load();
      response.status(HttpStatus.OK.code());
    }
  }

  /** Backend client; the propagating proxy decides which token it carries. */
  @PropagateToken
  public interface CatalogueClient {
    void load();
  }

  /** Sends what {@link OutboundHeaderContext} holds, as a generated HTTP client would. */
  private record HttpCatalogueClient(String uri) implements CatalogueClient {
    @Override
    public void load() {
      HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(uri)).GET();
      OutboundHeaderContext.current().ifPresent(h -> builder.header(h.name(), h.value()));
      try {
        HttpClient.newHttpClient().send(builder.build(), HttpResponse.BodyHandlers.discarding());
      } catch (IOException failure) {
        throw new UncheckedIOException(failure);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException(interrupted);
      }
    }
  }

  /** {@link RestRequest} over a JDK {@link HttpExchange}, every header line included. */
  private record ExchangeRequest(HttpExchange exchange) implements RestRequest {
    @Override public String method() { return exchange.getRequestMethod(); }
    @Override public String path() { return exchange.getRequestURI().getPath(); }
    @Override public Map<String, String> headers() {
      return exchange.getRequestHeaders().entrySet().stream()
          .collect(java.util.stream.Collectors.toMap(Map.Entry::getKey, e -> e.getValue().getFirst()));
    }
    @Override public List<String> headerValues(String name) {
      List<String> values = exchange.getRequestHeaders().get(name);
      return values == null ? List.of() : List.copyOf(values);
    }
    @Override public Map<String, String> queryParameters() { return Map.of(); }
  }

  private static final class StatusOnly implements RestResponse {
    private final Map<String, String> headers = new LinkedHashMap<>();
    private int status = HttpStatus.OK.code();

    @Override public void status(int statusCode) { this.status = statusCode; }
    @Override public void body(String body) { /* the status is what this test looks at */ }
    @Override public void header(String name, String value) { headers.put(name, value); }
  }
}
