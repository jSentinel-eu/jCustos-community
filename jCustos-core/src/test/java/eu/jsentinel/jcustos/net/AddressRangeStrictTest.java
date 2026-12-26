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
package eu.jsentinel.jcustos.net;

import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptLimits;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL060 (CWE-348, CWE-1286): trusted proxy ranges are accepted in canonical notation only, and
 * IPv4 literals are four decimal parts. Until 00.87.00 {@code 172.16/12} was read as the public
 * range {@code 172.0.0.0/12}, host bits were dropped and {@code /0} trusted every peer. The real
 * classes of the package; the end-to-end case runs a JDK {@link HttpServer} on loopback.
 */
@DisplayName("SL060: trusted proxy ranges in canonical notation only")
class AddressRangeStrictTest {

  private static final String FORWARDED = "198.51.100.77";

  @Test
  @DisplayName("short notation, leading zeros, host bits, /0, a port and a signed prefix are refused")
  void nonCanonicalRangesAreRefused() {
    for (String text : List.of("172.16/12", "192.168/16", "10/8", "010.0.0.0/8", "10.0.0.7/8",
        "0.0.0.0/0", "10.0.0.7/0", "::/0", "fd00::1/8", "10.0.0.1:80", "10.0.0.0/+8",
        "127.1", "10.0.0.0/08x")) {
      assertThrows(IllegalArgumentException.class, () -> AddressRange.parse(text), text);
    }
  }

  @Test
  @DisplayName("the messages name the canonical form")
  void messagesNameTheCanonicalForm() {
    assertTrue(message("172.16/12").contains("172.16.0.0/12"), message("172.16/12"));
    assertTrue(message("192.168/16").contains("192.168.0.0/16"), message("192.168/16"));
    assertTrue(message("10/8").contains("10.0.0.0/8"), message("10/8"));
    assertTrue(message("010.0.0.0/8").contains("10.0.0.0/8"), message("010.0.0.0/8"));
    String hostBits = message("10.0.0.7/8");
    assertTrue(hostBits.contains("10.0.0.0/8") && hostBits.contains("10.0.0.7/32"), hostBits);
    assertTrue(message("fd00::1/8").contains("fd00::/8"), message("fd00::1/8"));
    assertTrue(message("0.0.0.0/0").contains("prefix length 0"), message("0.0.0.0/0"));
  }

  @Test
  @DisplayName("canonical ranges stay valid and print the range in force")
  void canonicalRangesStayValid() {
    assertEquals("172.16.0.0/12", AddressRange.parse("172.16.0.0/12").toString());
    assertEquals("10.0.0.0/8", AddressRange.parse("10.0.0.0/8").toString());
    assertEquals("127.0.0.1/32", AddressRange.parse("127.0.0.1").toString());
    assertEquals("fd00::/8", AddressRange.parse("fd00::/8").toString());
    assertEquals("::1/128", AddressRange.parse("::1").toString());
    assertEquals("::1/128", AddressRange.parse("[::1]").toString());
    assertEquals("0.0.0.0/1", AddressRange.parse("0.0.0.0/1").toString());
  }

  @Test
  @DisplayName("IpLiterals refuses the inet_aton short forms and keeps ports and brackets")
  void literalsAreStrict() {
    for (String text : List.of("1", "10.1", "127.1", "010.0.0.1", "10.0.0.01", "1.2.3",
        "203.0.113.5:http", "203.0.113.5:", "[2001:db8::1]x", "[2001:db8::1]:", "::ffff:10.1")) {
      assertTrue(IpLiterals.parse(text).isEmpty(), text);
    }
    assertEquals("203.0.113.5", IpLiterals.parse("203.0.113.5:4711").orElseThrow().getHostAddress());
    assertEquals("2001:db8:0:0:0:0:0:1",
        IpLiterals.parse("[2001:db8::1]:4711").orElseThrow().getHostAddress());
    assertEquals("0.0.0.0", IpLiterals.parse("0.0.0.0").orElseThrow().getHostAddress());
    assertEquals("10.0.0.1", IpLiterals.parse("::ffff:10.0.0.1").orElseThrow().getHostAddress());
  }

  @Test
  @DisplayName("trustedProxies refuses 172.16/12; 172.16.0.0/12 trusts 172.16.0.5 and not 172.1.2.3")
  void resolverTrustsTheMeantRange() {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> ClientAddressResolver.trustedProxies("172.16/12"));
    assertTrue(refused.getMessage().contains("172.16.0.0/12"), refused.getMessage());

    ClientAddressResolver resolver = ClientAddressResolver.trustedProxies("172.16.0.0/12");
    ClientRequestView viaProxy = view("172.16.0.5", FORWARDED);
    assertEquals(Optional.of(FORWARDED), resolver.resolve(viaProxy));
    assertTrue(resolver.trustsPeer(viaProxy));

    ClientRequestView publicPeer = view("172.1.2.3", FORWARDED);
    assertEquals(Optional.of("172.1.2.3"), resolver.resolve(publicPeer));
    assertFalse(resolver.trustsPeer(publicPeer));
    assertEquals("TrustedProxyClientAddressResolver[172.16.0.0/12]", resolver.toString());
  }

  @Test
  @DisplayName("a short-form X-Forwarded-For entry is malformed: the peer address is the client")
  void shortFormForwardedEntryFallsBackToThePeer() {
    ClientAddressResolver resolver = ClientAddressResolver.trustedProxies("10.0.0.0/8");
    assertEquals(Optional.of("10.0.0.2"), resolver.resolve(view("10.0.0.2", "10.1")));
    assertEquals(Optional.of("10.0.0.2"), resolver.resolve(view("10.0.0.2", "127.1")));
  }

  @Test
  @DisplayName("end to end on loopback: the forwarded address keys the bucket; 127/8 refuses the start")
  void endToEndOnLoopback() throws IOException, InterruptedException {
    assertThrows(IllegalArgumentException.class,
        () -> ClientAddressResolver.trustedProxies(List.of("127/8")));

    ClientAddressResolver resolver = ClientAddressResolver.trustedProxies("127.0.0.1");
    Map<String, AtomicInteger> buckets = new ConcurrentHashMap<>();
    HttpServer server = HttpServer.create(
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/login", exchange -> {
      try (exchange) {
        ClientRequestView request = ClientRequestView.of(
            exchange.getRemoteAddress().getAddress().getHostAddress(),
            name -> exchange.getRequestHeaders().getOrDefault(name, List.of()));
        String bucket = AddressBucket.of(resolver.resolve(request).orElseThrow(),
            LoginAttemptLimits.DEFAULT_IPV6_PREFIX_LENGTH);
        buckets.computeIfAbsent(bucket, key -> new AtomicInteger()).incrementAndGet();
        exchange.sendResponseHeaders(HttpStatus.NO_CONTENT.code(), -1);
      }
    });
    server.start();
    try (HttpClient client = HttpClient.newHttpClient()) {
      URI uri = URI.create("http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":"
          + server.getAddress().getPort() + "/login");
      HttpResponse<Void> response = client.send(HttpRequest.newBuilder(uri)
          .header(TrustedProxyClientAddressResolver.X_FORWARDED_FOR, FORWARDED)
          .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.discarding());
      assertEquals(HttpStatus.NO_CONTENT.code(), response.statusCode());
    } finally {
      server.stop(0);
    }
    assertEquals(List.of(FORWARDED), List.copyOf(buckets.keySet()),
        "the request is counted under the address the trusted proxy forwarded");
    assertEquals(1, buckets.get(FORWARDED).get());
  }

  private static String message(String text) {
    return assertThrows(IllegalArgumentException.class, () -> AddressRange.parse(text))
        .getMessage();
  }

  private static ClientRequestView view(String peer, String forwardedFor) {
    return ClientRequestView.of(peer,
        name -> TrustedProxyClientAddressResolver.X_FORWARDED_FOR.equalsIgnoreCase(name)
            ? List.of(forwardedFor) : List.of());
  }
}
