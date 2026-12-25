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
package eu.jsentinel.jcustos.propagation.proxy.foreign;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.annotations.PropagateToken;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PassThroughStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.propagation.proxy.PropagatingProxy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.UndeclaredThrowableException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC012, the inaccessible interface: the default method of a package-private interface in a
 * package other than {@code eu.jsentinel.jcustos.propagation.proxy} cannot run on the proxy,
 * since {@code InvocationHandler.invokeDefault} refuses the access. The proxy must not fall back
 * to running the body on the delegate with the header open - that restores the leak. It fails
 * the call before any body runs, as it does - through the same access check of
 * {@code Method.invoke} - for every other method of such an interface.
 *
 * <p>No mocks: JDK {@link HttpServer}s on loopback, the real store, strategy and proxy.
 */
@DisplayName("PropagatingProxy - a default method of an inaccessible interface fails closed (SC012)")
class PropagatingProxyInaccessibleDefaultMethodTest {

  private static final String TOKEN = "synthetic-user-token";

  private final HttpClient client = HttpClient.newHttpClient();
  private final TokenCredentialStore store = new InMemoryTokenCredentialStore();
  private final List<Optional<String>> ordersSaw = new CopyOnWriteArrayList<>();
  private final List<Optional<String>> crmSaw = new CopyOnWriteArrayList<>();

  private HttpServer orders;
  private HttpServer crm;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setTokenCredentialStore(store);
    JCustosServiceResolver.registerOutboundTokenStrategy(
        PassThroughStrategy.NAME, PassThroughStrategy.INSTANCE);
    orders = recordingServer(ordersSaw);
    crm = recordingServer(crmSaw);
  }

  @AfterEach
  void stop() {
    orders.stop(0);
    crm.stop(0);
    OutboundHeaderContext.clear();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("the default method is refused before its body runs; no service receives a request")
  void inaccessibleDefaultMethod_failsBeforeTheBody() {
    store.bind(new BearerToken(TOKEN, Optional.empty(), Optional.of("orders"), Optional.empty()));
    HiddenGateway gateway = PropagatingProxy.wrap(HiddenGateway.class, new HiddenDelegate());

    UndeclaredThrowableException refused = assertThrows(UndeclaredThrowableException.class,
        () -> gateway.loadEnriched("1"));
    assertInstanceOf(IllegalAccessException.class, refused.getCause());
    assertThrows(UndeclaredThrowableException.class, () -> gateway.load("1"),
        "a plain method of the interface fails the same way");

    assertEquals(List.of(), ordersSaw, "no body ran, so orders received nothing");
    assertEquals(List.of(), crmSaw, "no body ran, so crm received nothing - least of all the token");
    assertTrue(OutboundHeaderContext.current().isEmpty(), "the scope is closed again");
  }

  private void send(String url) {
    HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).GET();
    OutboundHeaderContext.current().ifPresent(h -> builder.header(h.name(), h.value()));
    try {
      HttpResponse<Void> response = client.send(builder.build(),
          HttpResponse.BodyHandlers.discarding());
      assertEquals(HttpStatus.NO_CONTENT.code(), response.statusCode());
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private static HttpServer recordingServer(List<Optional<String>> seen) throws IOException {
    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/", exchange -> {
      try (exchange) {
        seen.add(Optional.ofNullable(exchange.getRequestHeaders().getFirst("Authorization")));
        exchange.sendResponseHeaders(HttpStatus.NO_CONTENT.code(), -1);
      }
    });
    server.start();
    return server;
  }

  private static String baseOf(HttpServer server) {
    return "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
        + server.getAddress().getPort();
  }

  /** Package-private in a package other than the proxy's: invokeDefault cannot reach it. */
  @PropagateToken(audience = "orders")
  interface HiddenGateway {
    String load(String id);

    @PropagateToken(audience = "crm")
    String enrich(String id);

    default String loadEnriched(String id) {
      return load(id) + "/" + enrich(id);
    }
  }

  final class HiddenDelegate implements HiddenGateway {
    @Override
    public String load(String id) {
      send(baseOf(orders) + "/orders");
      return "order-" + id;
    }

    @Override
    public String enrich(String id) {
      send(baseOf(crm) + "/crm");
      return "customer-" + id;
    }
  }
}
