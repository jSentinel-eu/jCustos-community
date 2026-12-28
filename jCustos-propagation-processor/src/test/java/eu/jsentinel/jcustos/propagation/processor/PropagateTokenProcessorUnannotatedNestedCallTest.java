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
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC078 (CWE-441, CWE-522, decision SC078-D1): the generated override of a method without
 * {@code @PropagateToken}. Called through {@code this} from an annotated method of the same
 * wrapper instance it belongs to that call and sees its header; called from inside the annotated
 * call of another gateway - another wrapper instance or a {@code PropagatingProxy}, whose scope
 * the test opens with {@link OutboundHeaderContext#open(Optional)} - it sends no header. Up to
 * 00.86.00 the override called {@code super} unchanged and sent the enclosing call's token.
 *
 * <p>No mocks: the real processor generates {@code CrmClientPropagating} in-process; both services
 * are JDK {@link HttpServer}s on loopback that record the {@code Authorization} header.
 */
@DisplayName("PropagateTokenProcessor - unannotated methods never send another gateway's header (SC078)")
class PropagateTokenProcessorUnannotatedNestedCallTest {

  private static final String TOKEN = "synthetic-user-token";
  private static final Optional<String> BEARER = Optional.of("Bearer " + TOKEN);
  private static final Optional<String> NO_HEADER = Optional.empty();
  private static final HeaderValue ORDERS_HEADER = new HeaderValue("Authorization", "Bearer " + TOKEN);

  private static final String SOURCE = """
      package demo;

      import eu.jsentinel.jcustos.annotations.PropagateToken;
      import eu.jsentinel.jcustos.credential.propagation.OutboundHeaderContext;
      import java.net.URI;
      import java.net.http.HttpClient;
      import java.net.http.HttpRequest;
      import java.net.http.HttpResponse;

      public class CrmClient {
        private final HttpClient client = HttpClient.newHttpClient();
        private String ordersUrl;
        private String crmUrl;
        private CrmClient peer;

        public final void configure(String ordersUrl, String crmUrl, CrmClient peer) {
          this.ordersUrl = ordersUrl;
          this.crmUrl = crmUrl;
          this.peer = peer;
        }

        @PropagateToken(audience = "orders")
        public String load() throws Exception {
          send(ordersUrl);
          regions();
          send(ordersUrl);
          return "loaded";
        }

        @PropagateToken(audience = "orders")
        public String loadWithPeer() throws Exception {
          send(ordersUrl);
          peer.regions();
          send(ordersUrl);
          return "loaded";
        }

        @PropagateToken(audience = "crm")
        public void find() throws Exception {
          send(crmUrl);
        }

        public void regions() throws Exception {
          send(crmUrl);
        }

        public void regionsFailing() throws Exception {
          send(crmUrl);
          throw new IllegalStateException("lookup failed");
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
    Path out = Files.createTempDirectory("prop-sc078-out");
    Path genSrc = Files.createTempDirectory("prop-sc078-gen");
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    try (StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, null, null)) {
      fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(out));
      fm.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(genSrc));
      JavaFileObject source = new SimpleJavaFileObject(
          URI.create("string:///demo/CrmClient.java"), JavaFileObject.Kind.SOURCE) {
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
    generatedClasses = new URLClassLoader(new URL[]{out.toUri().toURL()},
        PropagateTokenProcessorUnannotatedNestedCallTest.class.getClassLoader());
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
    store.bind(new BearerToken(TOKEN, Optional.empty(), Optional.of("orders"), Optional.empty()));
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
  @DisplayName("this.regions() inside load() belongs to load() and sees its header")
  void thisCall_keepsTheHeaderOfTheAnnotatedMethod() throws Throwable {
    Object client = newWrapper(null);

    assertEquals("loaded", call(client, "load"));

    assertEquals(List.of(BEARER, BEARER), ordersSaw);
    assertEquals(List.of(BEARER), crmSaw, "the delegation through this keeps the header");
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("peer.regions() of another wrapper instance inside load() sends no header")
  void otherInstance_sendsNoHeader() throws Throwable {
    Object peer = newWrapper(null);
    Object client = newWrapper(peer);

    assertEquals("loaded", call(client, "loadWithPeer"));

    assertEquals(List.of(BEARER, BEARER), ordersSaw, "the orders header is restored after the peer");
    assertEquals(List.of(NO_HEADER), crmSaw, "the orders token must not reach crm");
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("regions() called inside another gateway's scope sends no header; the outer header is restored, also after a throw")
  void foreignScope_sendsNoHeader() throws Throwable {
    Object client = newWrapper(null);

    OutboundHeaderContext.Scope outer = OutboundHeaderContext.open(Optional.of(ORDERS_HEADER));
    try {
      call(client, "regions");
      call(client, "find");
      assertEquals(Optional.of(ORDERS_HEADER), OutboundHeaderContext.current());
      assertThrows(IllegalStateException.class, () -> call(client, "regionsFailing"));
      assertEquals(Optional.of(ORDERS_HEADER), OutboundHeaderContext.current(),
          "a throwing unannotated call restores the enclosing header");
    } finally {
      outer.close();
    }

    assertEquals(List.of(NO_HEADER, NO_HEADER, NO_HEADER), crmSaw,
        "neither the unannotated nor the refused annotated method sends the orders token");
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  @Test
  @DisplayName("a direct regions() sends no header")
  void directCall_sendsNoHeader() throws Throwable {
    call(newWrapper(null), "regions");
    assertEquals(List.of(NO_HEADER), crmSaw);
    assertTrue(OutboundHeaderContext.current().isEmpty());
  }

  private Object newWrapper(Object peer) throws ReflectiveOperationException {
    Class<?> source = generatedClasses.loadClass("demo.CrmClient");
    Class<?> wrapper = generatedClasses.loadClass("demo.CrmClientPropagating");
    Object client = wrapper.getConstructor().newInstance();
    wrapper.getMethod("configure", String.class, String.class, source)
        .invoke(client, baseOf(orders) + "/orders", baseOf(crm) + "/crm", peer);
    return client;
  }

  private static Object call(Object client, String method) throws Throwable {
    try {
      return client.getClass().getMethod(method).invoke(client);
    } catch (InvocationTargetException e) {
      throw e.getCause();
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
}
