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
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.net.ClientAddressResolver;
import eu.jsentinel.jcustos.net.ClientRequestView;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Topology A of {@code docs/security/deployment/reverse-proxy.md} end to end over loopback (SB27,
 * CWE-348): a real JDK {@link HttpServer} plays the application and answers with the address the
 * trusted-proxy resolver returns for the request; a second one plays the reverse proxy and
 * forwards with the JDK HTTP client. The proxy runs in two configurations:
 * <ul>
 *   <li><b>pass-through</b> copies the client's request headers and adds nothing, which is what
 *       nginx does with a bare {@code proxy_pass} and no {@code proxy_set_header X-Forwarded-For};</li>
 *   <li><b>replacing</b> sets {@code X-Forwarded-For} to the peer it saw, which is
 *       {@code proxy_set_header X-Forwarded-For $remote_addr}.</li>
 * </ul>
 * The pass-through case documents, executably, that the resolver's guarantee depends on the
 * proxy: the forged value comes back, and the resolver has no way to notice.
 */
@DisplayName("Trusted-proxy topology over HTTP (SB27, CWE-348)")
class TrustedProxyTopologyHttpTest {

  private static final String FORGED = "198.51.100.9";
  private static final String LOOPBACK = "127.0.0.1";

  /** Headers the JDK HTTP client sets itself and refuses to take from the caller. */
  private static final Set<String> RESTRICTED = Set.of(
      "connection", "content-length", "expect", "host", "upgrade");

  private final ClientAddressResolver resolver = ClientAddressResolver.trustedProxies(LOOPBACK, "::1");
  private final HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
  private HttpServer application;
  private HttpServer proxy;

  @BeforeEach
  void startApplication() throws IOException {
    application = HttpServer.create(new InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 0);
    application.createContext("/whoami", exchange -> {
      String peer = exchange.getRemoteAddress().getAddress().getHostAddress();
      ClientRequestView view = ClientRequestView.of(peer,
          name -> exchange.getRequestHeaders().getOrDefault(name, List.of()));
      respond(exchange, resolver.resolve(view).orElse("-"));
    });
    application.start();
  }

  @AfterEach
  void stop() {
    if (proxy != null) {
      proxy.stop(0);
    }
    application.stop(0);
  }

  @Test
  @DisplayName("pass-through proxy (nginx without proxy_set_header X-Forwarded-For): the client chooses its address")
  void passThroughProxy_clientChoosesAddress() throws Exception {
    startProxy((incoming, outgoing) -> { });

    assertEquals(FORGED, whoamiThroughProxy(),
        "a trusted proxy that forwards the client's header unchanged lets the client pick its address");
  }

  @Test
  @DisplayName("replacing proxy (proxy_set_header X-Forwarded-For $remote_addr): the address the proxy saw")
  void replacingProxy_addressTheProxySaw() throws Exception {
    startProxy((incoming, outgoing) -> outgoing.setHeader(
        TrustedProxyClientAddressResolver.X_FORWARDED_FOR,
        incoming.getRemoteAddress().getAddress().getHostAddress()));

    String resolved = whoamiThroughProxy();
    assertNotEquals(FORGED, resolved);
    assertEquals(LOOPBACK, resolved, "the proxy's peer is the test client on loopback");
  }

  private String whoamiThroughProxy() throws IOException, InterruptedException {
    HttpRequest request = HttpRequest.newBuilder(uri(proxy, "/whoami"))
        .header(TrustedProxyClientAddressResolver.X_FORWARDED_FOR, FORGED)
        .GET()
        .build();
    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
    assertEquals(HttpStatus.OK.code(), response.statusCode());
    return response.body();
  }

  /**
   * Starts the proxy. It copies every request header the JDK client accepts, lets
   * {@code configure} adjust the forwarded request as a proxy configuration would, and relays the
   * application's answer.
   */
  private void startProxy(BiConsumer<HttpExchange, HttpRequest.Builder> configure) throws IOException {
    proxy = HttpServer.create(new InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 0);
    proxy.createContext("/", exchange -> {
      HttpRequest.Builder forwarded = HttpRequest.newBuilder(
          uri(application, exchange.getRequestURI().getRawPath())).GET();
      for (Map.Entry<String, List<String>> header : exchange.getRequestHeaders().entrySet()) {
        if (RESTRICTED.contains(header.getKey().toLowerCase(Locale.ROOT))) {
          continue;
        }
        header.getValue().forEach(value -> forwarded.header(header.getKey(), value));
      }
      configure.accept(exchange, forwarded);
      try {
        respond(exchange, client.send(forwarded.build(), HttpResponse.BodyHandlers.ofString()).body());
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        exchange.sendResponseHeaders(HttpStatus.BAD_GATEWAY.code(), -1);
        exchange.close();
      }
    });
    proxy.start();
  }

  private static URI uri(HttpServer server, String path) {
    return URI.create("http://" + LOOPBACK + ":" + server.getAddress().getPort() + path);
  }

  private static void respond(HttpExchange exchange, String body) throws IOException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", MediaType.TEXT_PLAIN.withCharsetUtf8());
    exchange.sendResponseHeaders(HttpStatus.OK.code(), bytes.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }
}
