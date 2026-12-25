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
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PassThroughStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC012 (CWE-441, CWE-522), end to end: a default method of a gateway interface wrapped with
 * {@link PropagatingProxy} calls other methods of the interface through {@code this}. Before the
 * fix its body ran on the delegate, so those calls bypassed the proxy and the CRM service
 * received the orders token although {@link PassThroughStrategy} refuses it there.
 *
 * <p>No mocks: both services are JDK {@link HttpServer}s on loopback that record the
 * {@code Authorization} header they receive; the clients apply
 * {@link OutboundHeaderContext#current()} with the documented interceptor pattern; the store,
 * the strategy and the proxy are the real ones. The interface names are unique, because the
 * strategy reports a call site once per JVM.
 */
@DisplayName("PropagatingProxy - default methods run through the proxy (SC012)")
class PropagatingProxyDefaultMethodTest {

  private static final String TOKEN = "synthetic-user-token";
  private static final String BEARER = "Bearer " + TOKEN;
  private static final Optional<String> NO_HEADER = Optional.empty();
  private static final String AUDIENCE_MISMATCH = "propagation/audience-mismatch";
  private static final String FAILURE = "enrichment failed";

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
  @DisplayName("(a) a default method's call through this to a refused audience sends no header")
  void defaultMethod_innerCallToRefusedAudience_sendsNoHeader() {
    store.bind(tokenFor("orders"));
    Sc012LeakGateway gateway = PropagatingProxy.wrap(Sc012LeakGateway.class, new LeakDelegate());

    String log = capturingLog(() -> assertEquals("order-42/customer-42", gateway.loadEnriched("42")));

    assertEquals(List.of(Optional.of(BEARER)), ordersSaw, "load() still carries the orders token");
    assertEquals(List.of(NO_HEADER), crmSaw,
        "the token is not issued for crm, so crm must not receive it");
    assertTrue(log.contains(AUDIENCE_MISMATCH + ": service=Sc012LeakGateway method=enrich"),
        "the strategy of enrich() runs and reports the refusal: " + log);
    assertTrue(OutboundHeaderContext.current().isEmpty(), "slot empty after the call");
  }

  @Test
  @DisplayName("(b) an unannotated default method without interface annotation hands each call its own header")
  void unannotatedDefaultMethod_innerCallsGetTheirOwnHeaders() {
    store.bind(tokenFor("orders,crm"));
    Sc012PlainGateway gateway = PropagatingProxy.wrap(Sc012PlainGateway.class, new PlainDelegate());

    assertEquals("order-7/customer-7", gateway.loadEnriched("7"));

    assertEquals(List.of(Optional.of(BEARER)), ordersSaw);
    assertEquals(List.of(Optional.of(BEARER)), crmSaw);
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("(c) a default method the delegate overrides runs on the delegate in the interface-level scope")
  void overriddenDefaultMethod_runsOnTheDelegate() {
    store.bind(tokenFor("orders"));
    OverridingDelegate delegate = new OverridingDelegate();
    Sc012LeakGateway gateway = PropagatingProxy.wrap(Sc012LeakGateway.class, delegate);

    assertEquals("overridden-9", gateway.loadEnriched("9"));

    assertEquals(1, delegate.overrideCalls.get(), "the override runs exactly once");
    assertEquals(List.of(Optional.of(BEARER)), ordersSaw,
        "the override sees the header of the interface-level annotation");
    assertEquals(List.of(), crmSaw);
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("(d) an exception of the body reaches the caller unchanged and the scopes are restored")
  void defaultMethodThrows_exceptionUnchanged_scopesRestored() {
    store.bind(tokenFor("orders"));
    Sc012FailingGateway failing = PropagatingProxy.wrap(Sc012FailingGateway.class,
        new FailingDelegate());

    IllegalStateException direct = assertThrows(IllegalStateException.class,
        () -> failing.enrichThenFail("1"));
    assertEquals(FAILURE, direct.getMessage());
    assertTrue(OutboundHeaderContext.current().isEmpty(), "slot empty after the failed call");

    List<Optional<String>> headerAfterFailure = new CopyOnWriteArrayList<>();
    Sc012OuterGateway outer = PropagatingProxy.wrap(Sc012OuterGateway.class, () -> {
      try {
        failing.enrichThenFail("2");
      } catch (IllegalStateException expected) {
        headerAfterFailure.add(OutboundHeaderContext.current().map(h -> h.value()));
      }
    });
    outer.run();

    assertEquals(List.of(NO_HEADER, NO_HEADER), crmSaw, "crm never receives the orders token");
    assertEquals(List.of(Optional.of(BEARER)), headerAfterFailure,
        "the enclosing header is bound again once the default method has thrown");
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("(e) a default method the proxy cannot run executes without any header and is reported once")
  void defaultOverriddenInSubInterface_runsWithoutHeader_reportedOnce() {
    store.bind(tokenFor("orders"));
    Sc012NarrowGateway gateway = PropagatingProxy.wrap(Sc012NarrowGateway.class,
        new WideDelegate());
    HeaderValue enclosing = new HeaderValue("Authorization", "Bearer synthetic-enclosing-token");

    String log = capturingLog(() -> {
      assertEquals("wide:order-1/customer-1", gateway.loadEnriched("1"));
      try (OutboundHeaderContext.Scope ignored = OutboundHeaderContext.open(Optional.of(enclosing))) {
        assertEquals("wide:order-2/customer-2", gateway.loadEnriched("2"));
        assertEquals(Optional.of(enclosing), OutboundHeaderContext.current(),
            "the enclosing header is back once the default method returns");
      }
    });

    assertEquals(List.of(NO_HEADER, NO_HEADER), crmSaw,
        "crm receives neither the orders token nor the enclosing header");
    assertEquals(List.of(NO_HEADER, NO_HEADER), ordersSaw,
        "the body runs in an empty scope, so its calls through this carry no header either");
    String report = PropagatingProxy.DEFAULT_METHOD_NOT_INTERCEPTED + ": service="
        + Sc012NarrowGateway.class.getName() + " method=loadEnriched";
    assertEquals(1, log.split(Pattern.quote(report), -1).length - 1,
        "reported exactly once for two calls: " + log);
    assertTrue(OutboundHeaderContext.current().isEmpty());

    assertEquals("order-3", gateway.load("3"));
    assertEquals(Optional.of(BEARER), ordersSaw.getLast(),
        "a direct call of the same gateway still carries its header");
  }

  @Test
  @DisplayName("(f) an inherited default method of a super-interface runs through the proxy as well")
  void inheritedDefaultMethod_innerCallToRefusedAudience_sendsNoHeader() {
    store.bind(tokenFor("orders"));
    Sc012InheritingGateway gateway = PropagatingProxy.wrap(Sc012InheritingGateway.class,
        new InheritingDelegate());

    String log = capturingLog(() -> assertEquals("order-5/customer-5", gateway.loadEnriched("5")));

    assertEquals(List.of(Optional.of(BEARER)), ordersSaw);
    assertEquals(List.of(NO_HEADER), crmSaw);
    assertTrue(log.contains(AUDIENCE_MISMATCH + ": service=Sc012InheritingGateway method=enrich"),
        "the strategy of enrich() runs and reports the refusal: " + log);
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("(g) SC012-D3: over a forwarding JDK proxy a default method runs without any header and is reported once")
  void delegateIsJdkProxy_defaultMethodRunsWithoutHeader_reportedOnce() {
    store.bind(tokenFor("orders"));
    Sc012ForwardedGateway gateway = PropagatingProxy.wrap(Sc012ForwardedGateway.class,
        forwarding(new ForwardedDelegate()));

    String log = capturingLog(() -> {
      assertEquals("order-1/customer-1", gateway.loadEnriched("1"));
      assertEquals("order-2/customer-2", gateway.loadEnriched("2"));
    });

    assertEquals(List.of(NO_HEADER, NO_HEADER), crmSaw,
        "the forwarding proxy runs the body outside this proxy, so crm must not get the token");
    assertEquals(List.of(NO_HEADER, NO_HEADER), ordersSaw,
        "the empty scope covers every call the body makes");
    String report = PropagatingProxy.DEFAULT_METHOD_NOT_INTERCEPTED + ": service="
        + Sc012ForwardedGateway.class.getName() + " method=loadEnriched is a default method and "
        + "the delegate is itself a JDK dynamic proxy";
    assertEquals(1, log.split(Pattern.quote(report), -1).length - 1,
        "reported exactly once for two calls: " + log);
    assertTrue(OutboundHeaderContext.current().isEmpty());

    assertEquals("order-3", gateway.load("3"));
    assertEquals(Optional.of(BEARER), ordersSaw.getLast(),
        "a method that is not a default still carries its header through the forwarding proxy");
  }

  // ── helpers ────────────────────────────────────────────────────

  /** A plain forwarding JDK proxy, as a metrics or logging layer would be. */
  @SuppressWarnings("unchecked")
  private static <T> T forwarding(T target) {
    InvocationHandler handler = (proxy, method, args) -> {
      try {
        return method.invoke(target, args);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    };
    return (T) Proxy.newProxyInstance(Sc012ForwardedGateway.class.getClassLoader(),
        target.getClass().getInterfaces(), handler);
  }

  private static BearerToken tokenFor(String audiences) {
    return new BearerToken(TOKEN, Optional.empty(), Optional.of(audiences), Optional.empty());
  }

  /** Runs the action and returns what was written to the log (slf4j-simple, stderr) meanwhile. */
  private static String capturingLog(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  /** The documented interceptor pattern: apply whatever the proxy bound, nothing else. */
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

  // ── gateways ───────────────────────────────────────────────────

  /** The plain operations every gateway of this test shares. */
  interface Operations {
    String load(String id);

    String enrich(String id);

    void ping(String id);
  }

  /** Interface-level orders audience, crm for enrich, and a default method calling both. */
  @PropagateToken(audience = "orders")
  interface Sc012LeakGateway extends Operations {
    @Override
    String load(String id);

    @Override
    @PropagateToken(audience = "crm")
    String enrich(String id);

    default String loadEnriched(String id) {
      return load(id) + "/" + enrich(id);
    }
  }

  /** No interface-level annotation; the default method is unannotated. */
  interface Sc012PlainGateway extends Operations {
    @Override
    @PropagateToken(audience = "orders")
    String load(String id);

    @Override
    @PropagateToken(audience = "crm")
    String enrich(String id);

    default String loadEnriched(String id) {
      return load(id) + "/" + enrich(id);
    }
  }

  @PropagateToken(audience = "orders")
  interface Sc012FailingGateway extends Operations {
    @Override
    @PropagateToken(audience = "crm")
    void ping(String id);

    default void enrichThenFail(String id) {
      ping(id);
      throw new IllegalStateException(FAILURE);
    }
  }

  @PropagateToken(audience = "orders")
  interface Sc012OuterGateway {
    void run();
  }

  /** The default method lives in the super-interface; no annotation there. */
  interface Sc012BaseGateway extends Operations {
    @Override
    @PropagateToken(audience = "crm")
    String enrich(String id);

    default String loadEnriched(String id) {
      return load(id) + "/" + enrich(id);
    }
  }

  @PropagateToken(audience = "orders")
  interface Sc012InheritingGateway extends Sc012BaseGateway {
  }

  /** The contract the proxy implements: interface-level orders, crm for enrich. */
  @PropagateToken(audience = "orders")
  interface Sc012NarrowGateway extends Operations {
    @Override
    @PropagateToken(audience = "crm")
    String enrich(String id);

    default String loadEnriched(String id) {
      return load(id) + "/" + enrich(id);
    }
  }

  /** Overrides the default with one of its own; a proxy of the narrow contract cannot run it. */
  interface Sc012WideGateway extends Sc012NarrowGateway {
    @Override
    default String loadEnriched(String id) {
      return "wide:" + load(id) + "/" + enrich(id);
    }
  }

  /** Same shape as the leak gateway; its delegate is reached through a forwarding JDK proxy. */
  @PropagateToken(audience = "orders")
  interface Sc012ForwardedGateway extends Operations {
    @Override
    @PropagateToken(audience = "crm")
    String enrich(String id);

    default String loadEnriched(String id) {
      return load(id) + "/" + enrich(id);
    }
  }

  /** Real HTTP calls carrying whatever the proxy bound; overrides no default method. */
  abstract class HttpOperations implements Operations {

    private final String ordersUrl = baseOf(orders) + "/orders";
    private final String crmUrl = baseOf(crm) + "/crm";

    @Override
    public String load(String id) {
      send(ordersUrl);
      return "order-" + id;
    }

    @Override
    public String enrich(String id) {
      send(crmUrl);
      return "customer-" + id;
    }

    @Override
    public void ping(String id) {
      send(crmUrl);
    }

    void sendToOrders() {
      send(ordersUrl);
    }
  }

  final class LeakDelegate extends HttpOperations implements Sc012LeakGateway {
  }

  final class PlainDelegate extends HttpOperations implements Sc012PlainGateway {
  }

  final class FailingDelegate extends HttpOperations implements Sc012FailingGateway {
  }

  final class InheritingDelegate extends HttpOperations implements Sc012InheritingGateway {
  }

  final class WideDelegate extends HttpOperations implements Sc012WideGateway {
  }

  final class ForwardedDelegate extends HttpOperations implements Sc012ForwardedGateway {
  }

  /** Overrides the default method; the override reaches the delegate as every other method. */
  final class OverridingDelegate extends HttpOperations implements Sc012LeakGateway {

    final AtomicInteger overrideCalls = new AtomicInteger();

    @Override
    public String loadEnriched(String id) {
      overrideCalls.incrementAndGet();
      sendToOrders();
      return "overridden-" + id;
    }
  }
}
