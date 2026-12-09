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
package eu.jsentinel.jcustos.demo.restclient.backend;

import com.sun.net.httpserver.HttpServer;
import eu.jsentinel.jcustos.demo.rest.shared.DemoEndpoints;
import eu.jsentinel.jcustos.net.TrustedProxyClientAddressResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.svenruppert.dependencies.core.net.HttpStatus.UNAUTHORIZED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * SB34 (CWE-645, CWE-307): the Vaadin tier sends the browser's address to the backend as the
 * single value of {@code X-Forwarded-For} - and only an IP literal. A JDK {@link HttpServer} on
 * loopback records the header lines every request arrived with.
 */
@DisplayName("SB34 — HttpDemoBackendClient forwards exactly the resolved browser address")
class HttpDemoBackendClientForwardingTest {

  /** The {@code X-Forwarded-For} lines of each request, in arrival order. */
  private final List<List<String>> forwardedPerRequest = new CopyOnWriteArrayList<>();
  private HttpServer server;
  private HttpDemoBackendClient client;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(DemoEndpoints.API_PREFIX, exchange -> {
      List<String> lines = exchange.getRequestHeaders()
          .get(TrustedProxyClientAddressResolver.X_FORWARDED_FOR);
      forwardedPerRequest.add(lines == null ? List.of() : List.copyOf(lines));
      exchange.getRequestBody().readAllBytes();
      exchange.sendResponseHeaders(UNAUTHORIZED.code(), -1);
      exchange.close();
    });
    server.start();
    client = new HttpDemoBackendClient(new BackendConfig(
        "http://127.0.0.1:" + server.getAddress().getPort(),
        Duration.ofSeconds(2), Duration.ofSeconds(5)));
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  @Test
  @DisplayName("an IPv4 literal travels as the only X-Forwarded-For value")
  void ipv4LiteralIsForwarded() {
    assertInstanceOf(LoginResult.InvalidCredentials.class,
        client.login(new Credentials("alice", "wrong"), "203.0.113.7"));
    assertEquals(List.of(List.of("203.0.113.7")), forwardedPerRequest);
  }

  @Test
  @DisplayName("an IPv6 literal travels in canonical form")
  void ipv6LiteralIsForwarded() {
    client.login(new Credentials("alice", "wrong"), " 2001:DB8::7 ");
    assertEquals(List.of(List.of("2001:db8:0:0:0:0:0:7")), forwardedPerRequest);
  }

  @Test
  @DisplayName("a list, a host name, a scoped address, blank text or null send no header")
  void nonLiteralsAreNotForwarded() {
    for (String address : new String[] {
        "evil, 1.2.3.4", "1.2.3.4 5.6.7.8", "example.org", "fe80::1%eth0", "  ", "", null}) {
      client.login(new Credentials("alice", "wrong"), address);
    }
    assertEquals(7, forwardedPerRequest.size());
    forwardedPerRequest.forEach(lines -> assertEquals(List.of(), lines,
        "no X-Forwarded-For for anything but an IP literal"));
  }

  @Test
  @DisplayName("the one-argument login and the other calls send no X-Forwarded-For")
  void callsWithoutAddressSendNoHeader() {
    client.login(new Credentials("alice", "wrong"));
    try {
      client.listDocuments("token");
    } catch (BackendException expected) {
      // 401 from the recording server
    }
    assertEquals(List.of(List.of(), List.of()), forwardedPerRequest);
  }

  @Test
  @DisplayName("the bootstrap call forwards the browser address as well")
  void bootstrapForwardsTheAddress() {
    client.createInitialAdmin(new BootstrapAdminRequest(
        "token", "root", "verystrong-1".toCharArray(), null, null), "198.51.100.9");
    assertEquals(List.of(List.of("198.51.100.9")), forwardedPerRequest);
  }

  @Test
  @DisplayName("forwardableAddress parses literals without a name lookup")
  void forwardableAddress() {
    assertEquals(Optional.of("203.0.113.7"), HttpDemoBackendClient.forwardableAddress("203.0.113.7"));
    assertEquals(Optional.of("1.2.3.4"), HttpDemoBackendClient.forwardableAddress("::ffff:1.2.3.4"));
    assertEquals(Optional.empty(), HttpDemoBackendClient.forwardableAddress("localhost"));
    assertEquals(Optional.empty(), HttpDemoBackendClient.forwardableAddress("dead"));
    assertEquals(Optional.empty(), HttpDemoBackendClient.forwardableAddress("999.1.1.1"));
  }
}
