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
package eu.jsentinel.jcustos.propagation.processor;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.InMemoryTokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
import eu.jsentinel.jcustos.credential.propagation.PassThroughStrategy;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB56 (CWE-441, CWE-522) for the compile-time wrapper: a class-level
 * {@code @PropagateToken(audience = "orders")} whose {@code load()} calls the orders service
 * and then {@code this.enrich()}, which declares {@code audience = "crm"}. The virtual call
 * reaches the generated override of {@code enrich()}. Before the fix that override fell through
 * to {@code super.enrich()} without touching the slot when the strategy resolved no header, so
 * the CRM service received the orders token; with a header of its own it raised.
 *
 * <p>No mocks: the real processor generates {@code OrderClientPropagating} in-process, the class
 * is loaded and called; both services are JDK {@link HttpServer}s on loopback that record the
 * {@code Authorization} header, and the compiled client applies
 * {@link OutboundHeaderContext#current()} with the documented interceptor pattern.
 */
@DisplayName("PropagateTokenProcessor - nested annotated calls see only their own header (SB56)")
class PropagateTokenProcessorNestedCallTest {

  private static final String TOKEN = "synthetic-user-token";
  private static final Optional<String> BEARER = Optional.of("Bearer " + TOKEN);
  private static final Optional<String> NO_HEADER = Optional.empty();

  private static final String SOURCE = """
      package demo;

      import eu.jsentinel.jcustos.annotations.PropagateToken;
      import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
      import java.net.URI;
      import java.net.http.HttpClient;
      import java.net.http.HttpRequest;
      import java.net.http.HttpResponse;

      @PropagateToken(audience = "orders")
      public class OrderClient {
        private final HttpClient client = HttpClient.newHttpClient();
        private String ordersUrl;
        private String crmUrl;

        public final void configure(String ordersUrl, String crmUrl) {
          this.ordersUrl = ordersUrl;
          this.crmUrl = crmUrl;
        }

        public String load() throws Exception {
          send(ordersUrl);
          enrich();
          send(ordersUrl);
          return "loaded";
        }

        @PropagateToken(audience = "crm")
        public void enrich() throws Exception {
          send(crmUrl);
        }

        protected void send(String url) throws Exception {
          HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).GET();
          OutboundHeaderContext.current().ifPresent(h -> builder.header(h.name(), h.value()));
          client.send(builder.build(), HttpResponse.BodyHandlers.discarding());
        }
      }
      """;

  private static URLClassLoader generatedClasses;

  private final TokenCredentialStore store = new InMemoryTokenCredentialStore();
  private final List<Optional<String>> ordersSaw = new CopyOnWriteArrayList<>();
  private final List<Optional<String>> crmSaw = new CopyOnWriteArrayList<>();
  private HttpServer orders;
  private HttpServer crm;

  @BeforeAll
  static void compileWithProcessor() throws IOException {
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertNotNull(compiler, "a JDK (not just a JRE) is required to run the annotation processor");
    Path out = Files.createTempDirectory("prop-nested-out");
    Path genSrc = Files.createTempDirectory("prop-nested-gen");
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, null, null)) {
      fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(out));
      fm.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(genSrc));
      JavaFileObject source = new SimpleJavaFileObject(
          URI.create("string:///demo/OrderClient.java"), JavaFileObject.Kind.SOURCE) {
        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
          return SOURCE;
        }
      };
      JavaCompiler.CompilationTask task = compiler.getTask(null, fm, diagnostics,
          List.of("-classpath", System.getProperty("java.class.path")), null, List.of(source));
      task.setProcessors(List.of(new PropagateTokenProcessor()));
      boolean ok = task.call();
      String errors = diagnostics.getDiagnostics().stream()
          .filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
          .map(Object::toString)
          .reduce("", (a, b) -> a + "\n" + b);
      assertTrue(ok, "the source and the generated wrapper must compile; errors:" + errors);
    }
    // parent = this test's loader, so the wrapper shares JCustosServiceResolver and
    // OutboundHeaderContext with the test
    generatedClasses = new URLClassLoader(new URL[]{out.toUri().toURL()},
        PropagateTokenProcessorNestedCallTest.class.getClassLoader());
  }

  @AfterAll
  static void closeLoader() throws IOException {
    generatedClasses.close();
  }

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
  @DisplayName("this.enrich() inside load(): the CRM service receives no header when the strategy refuses")
  void nestedCallWithoutHeader_sendsNoHeader() throws Throwable {
    store.bind(tokenFor("orders"));
    Object client = newWrapper();

    assertEquals("loaded", call(client, "load"));

    assertEquals(List.of(BEARER, BEARER), ordersSaw,
        "both orders calls carry the orders token, the second one after enrich()");
    assertEquals(List.of(NO_HEADER), crmSaw,
        "the token is not issued for crm, so crm must not receive it");
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("this.enrich() with a header of its own does not raise and the outer header is restored")
  void nestedCallWithOwnHeader_restoresOuterHeader() throws Throwable {
    store.bind(tokenFor("orders,crm"));
    Object client = newWrapper();

    assertEquals("loaded", call(client, "load"));

    assertEquals(List.of(BEARER, BEARER), ordersSaw);
    assertEquals(List.of(BEARER), crmSaw);
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("a direct enrich() sends no header either")
  void directCallWithoutHeader_sendsNoHeader() throws Throwable {
    store.bind(tokenFor("orders"));
    call(newWrapper(), "enrich");
    assertEquals(List.of(NO_HEADER), crmSaw);
  }

  private Object newWrapper() throws ReflectiveOperationException {
    Class<?> wrapper = generatedClasses.loadClass("demo.OrderClientPropagating");
    Object client = wrapper.getConstructor().newInstance();
    wrapper.getMethod("configure", String.class, String.class)
        .invoke(client, baseOf(orders) + "/orders", baseOf(crm) + "/crm");
    return client;
  }

  private static Object call(Object client, String method) throws Throwable {
    try {
      return client.getClass().getMethod(method).invoke(client);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }

  private static BearerToken tokenFor(String audiences) {
    return new BearerToken(TOKEN, Optional.empty(), Optional.of(audiences), Optional.empty());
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
}
