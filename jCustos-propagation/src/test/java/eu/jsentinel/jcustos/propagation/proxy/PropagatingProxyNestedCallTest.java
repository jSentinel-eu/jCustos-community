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
package eu.jsentinel.jcustos.propagation.proxy;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.annotations.PropagateToken;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PassThroughStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB56 (CWE-441, CWE-522), end to end: an orders gateway whose delegate calls a billing gateway
 * on the same thread. Before the fix the proxy left the slot untouched when the billing
 * strategy resolved no header, so the billing service received the orders token although
 * {@link PassThroughStrategy} had logged that no token is forwarded.
 *
 * <p>No mocks: both services are JDK {@link HttpServer}s on loopback that record the
 * {@code Authorization} header they receive; the clients apply
 * {@link OutboundHeaderContext#current()} with the documented interceptor pattern; the store,
 * the strategy and the proxy are the real ones.
 */
@DisplayName("PropagatingProxy - nested annotated calls see only their own header (SB56)")
class PropagatingProxyNestedCallTest {

  private static final String TOKEN = "synthetic-user-token";
  private static final String BEARER = "Bearer " + TOKEN;
  private static final Optional<String> NO_HEADER = Optional.empty();

  private final HttpClient client = HttpClient.newHttpClient();
  private final TokenCredentialStore store = new InMemoryTokenCredentialStore();
  private final List<Optional<String>> ordersSaw = new CopyOnWriteArrayList<>();
  private final List<Optional<String>> billingSaw = new CopyOnWriteArrayList<>();
  private final List<Optional<String>> crmSaw = new CopyOnWriteArrayList<>();
  private final List<Optional<String>> headerAfterInnerFailure = new CopyOnWriteArrayList<>();

  private HttpServer orders;
  private HttpServer billing;
  private HttpServer crm;

  @BeforeEach
  void start() throws IOException {
    JCustosServiceResolver.resetAll();
    JCustosServiceResolver.setTokenCredentialStore(store);
    JCustosServiceResolver.registerOutboundTokenStrategy(
        PassThroughStrategy.NAME, PassThroughStrategy.INSTANCE);
    orders = recordingServer(ordersSaw);
    billing = recordingServer(billingSaw);
    crm = recordingServer(crmSaw);
  }

  @AfterEach
  void stop() {
    orders.stop(0);
    billing.stop(0);
    crm.stop(0);
    OutboundHeaderContext.clear();
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("a nested call whose strategy refuses the token sends no Authorization header")
  void nestedCallWithoutHeader_sendsNoHeader() {
    store.bind(tokenFor("orders"));
    OrdersGateway gateway = ordersGateway(billingGateway(false));

    assertEquals("order-42", gateway.load("42"));

    assertEquals(List.of(Optional.of(BEARER), Optional.of(BEARER)), ordersSaw,
        "both orders calls carry the orders token, the second one after the nested call");
    assertEquals(List.of(NO_HEADER), billingSaw,
        "the token is not issued for billing, so billing must not receive it");
    assertTrue(OutboundHeaderContext.current().isEmpty(), "slot empty after the outer call");
  }

  @Test
  @DisplayName("a nested call with a header of its own does not raise and the outer header is restored")
  void nestedCallWithOwnHeader_restoresOuterHeader() {
    store.bind(tokenFor("orders,billing"));
    OrdersGateway gateway = ordersGateway(billingGateway(false));

    assertEquals("order-42", gateway.load("42"));

    assertEquals(List.of(Optional.of(BEARER), Optional.of(BEARER)), ordersSaw);
    assertEquals(List.of(Optional.of(BEARER)), billingSaw);
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("a nested call that throws restores the outer header; the slot is empty afterwards")
  void nestedCallThrows_restoresOuterHeader() {
    store.bind(tokenFor("orders"));
    OrdersGateway gateway = ordersGateway(billingGateway(true));

    assertEquals("order-42", gateway.load("42"));

    assertEquals(List.of(NO_HEADER), billingSaw);
    assertEquals(List.of(Optional.of(BEARER)), headerAfterInnerFailure,
        "the outer header is bound again once the nested call has thrown");
    assertEquals(List.of(Optional.of(BEARER), Optional.of(BEARER)), ordersSaw);
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("a direct call to the billing gateway sends no header either")
  void directCallWithoutHeader_sendsNoHeader() {
    store.bind(tokenFor("orders"));
    billingGateway(false).charge("42");
    assertEquals(List.of(NO_HEADER), billingSaw);
  }

  @Test
  @DisplayName("SC078: an unannotated method of a nested gateway sends no header, like an annotated one whose audience is refused")
  void nestedUnannotatedCall_sendsNoHeader() {
    store.bind(tokenFor("orders"));
    CrmGateway crmGateway = crmGateway();
    String ordersUrl = baseOf(orders) + "/orders";
    OrdersGateway gateway = PropagatingProxy.wrap(OrdersGateway.class, id -> {
      send(ordersUrl);
      crmGateway.find(id);
      crmGateway.regions();
      try {
        crmGateway.regionsFailing();
      } catch (IllegalStateException innerFailure) {
        headerAfterInnerFailure.add(OutboundHeaderContext.current().map(h -> h.value()));
      }
      send(ordersUrl);
      return "order-" + id;
    });

    assertEquals("order-42", gateway.load("42"));

    assertEquals(List.of(NO_HEADER, NO_HEADER, NO_HEADER), crmSaw,
        "find() (audience refused), regions() and regionsFailing() (unannotated) send nothing");
    assertEquals(List.of(Optional.of(BEARER), Optional.of(BEARER)), ordersSaw,
        "the orders header is back in place after the nested calls");
    assertEquals(List.of(Optional.of(BEARER)), headerAfterInnerFailure,
        "a throwing unannotated call restores the outer header");
    assertTrue(OutboundHeaderContext.current().isEmpty(), "slot empty after the outer call");

    crmGateway.regions();
    assertEquals(NO_HEADER, crmSaw.getLast(), "a direct call sends no header either");
  }

  private CrmGateway crmGateway() {
    String crmUrl = baseOf(crm) + "/crm";
    return PropagatingProxy.wrap(CrmGateway.class, new CrmGateway() {
      @Override
      public void find(String id) {
        send(crmUrl);
      }

      @Override
      public void regions() {
        send(crmUrl);
      }

      @Override
      public void regionsFailing() {
        send(crmUrl);
        throw new IllegalStateException("lookup failed");
      }
    });
  }

  private static BearerToken tokenFor(String audiences) {
    return new BearerToken(TOKEN, Optional.empty(), Optional.of(audiences), Optional.empty());
  }

  private OrdersGateway ordersGateway(BillingGateway billingGateway) {
    String ordersUrl = baseOf(orders) + "/orders";
    OrdersGateway delegate = id -> {
      send(ordersUrl);
      try {
        billingGateway.charge(id);
      } catch (IllegalStateException innerFailure) {
        headerAfterInnerFailure.add(OutboundHeaderContext.current().map(h -> h.value()));
      }
      send(ordersUrl);
      return "order-" + id;
    };
    return PropagatingProxy.wrap(OrdersGateway.class, delegate);
  }

  private BillingGateway billingGateway(boolean failAfterSending) {
    String billingUrl = baseOf(billing) + "/billing";
    BillingGateway delegate = id -> {
      send(billingUrl);
      if (failAfterSending) {
        throw new IllegalStateException("billing failed");
      }
    };
    return PropagatingProxy.wrap(BillingGateway.class, delegate);
  }

  /** The documented interceptor pattern: apply whatever the wrapper bound, nothing else. */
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

  @PropagateToken(audience = "orders")
  interface OrdersGateway {
    String load(String id);
  }

  @PropagateToken(audience = "billing")
  interface BillingGateway {
    void charge(String id);
  }

  /** SC078: only {@code find} is annotated; {@code regions} is a public lookup without a token. */
  interface CrmGateway {
    @PropagateToken(audience = "crm")
    void find(String id);

    void regions();

    void regionsFailing();
  }
}
