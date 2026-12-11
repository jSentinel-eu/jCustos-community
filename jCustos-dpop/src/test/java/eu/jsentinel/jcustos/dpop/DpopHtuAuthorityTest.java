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
package eu.jsentinel.jcustos.dpop;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.dpop.DpopValidationError.HtuMismatch;
import eu.jsentinel.jcustos.replay.impl.InMemoryJtiStore;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * SB83 (CWE-294, CWE-345): the DPoP {@code htu} keeps host and port for host names that
 * {@link URI} parses only as a registry-based authority (an underscore, typical of Docker Compose
 * service names). Up to 00.84.x such a host collapsed to {@code https:///path} on both sides of
 * the comparison, so a proof captured at one server was accepted at any other such server.
 *
 * <p>No mocks: the real {@link DpopProofGenerator}, the real {@link NimbusDpopProofValidator},
 * one real {@link InMemoryJtiStore} per server, freshly generated P-256 keys and, for the
 * end-to-end case, two JDK {@link HttpServer}s on loopback reached over a raw socket (the JDK
 * {@code HttpClient} refuses underscore hosts).
 */
@DisplayName("DPoP htu keeps host and port of registry-based authorities (SB83)")
class DpopHtuAuthorityTest {

  private static final String TOKEN = "access-token-sb83";
  private static final String PATH = "/api/orders";

  private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-10T12:00:00Z"));
  private final AtomicInteger jtiCounter = new AtomicInteger();
  private final DpopProofGenerator generator =
      new DpopProofGenerator(now::get, () -> "sb83-jti-" + jtiCounter.incrementAndGet());

  /** A resource server of its own: own validator, own replay store. */
  private NimbusDpopProofValidator server() {
    return new NimbusDpopProofValidator(Set.of("ES256"), new InMemoryJtiStore(1000, now::get), now::get);
  }

  private static ECKey ecKey() throws Exception {
    return new ECKeyGenerator(Curve.P_256).generate();
  }

  private static JwkThumbprint thumbprintOf(ECKey key) throws Exception {
    return new JwkThumbprint(key.computeThumbprint().toString());
  }

  private static Result<ValidatedDpopProof, DpopValidationError> validate(
      NimbusDpopProofValidator validator, String proof, URI uri, ECKey key) throws Exception {
    return validator.validate(DpopValidationRequest.boundTo(proof, "POST", uri, TOKEN, thumbprintOf(key)));
  }

  private static String htuOf(String proof) throws ParseException {
    return (String) SignedJWT.parse(proof).getJWTClaimsSet().getClaim("htu");
  }

  /** Hand-signs a proof with an arbitrary {@code htu}, the way a foreign (non-jCustos) client would. */
  private String handSigned(ECKey key, String htu) throws Exception {
    JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
        .type(new JOSEObjectType("dpop+jwt"))
        .jwk(key.toPublicJWK())
        .build();
    JWTClaimsSet claims = new JWTClaimsSet.Builder()
        .jwtID("sb83-hand-" + jtiCounter.incrementAndGet())
        .claim("htm", "POST")
        .claim("htu", htu)
        .claim("ath", DpopProofGenerator.accessTokenHash(TOKEN))
        .issueTime(Date.from(now.get()))
        .build();
    SignedJWT jws = new SignedJWT(header, claims);
    jws.sign(new ECDSASigner(key));
    return jws.serialize();
  }

  private void assertNoCrossServerReplay(String billing, String orders) throws Exception {
    ECKey key = ecKey();
    URI billingUri = URI.create(billing + PATH);
    URI ordersUri = URI.create(orders + PATH);
    String proof = generator.generate(key, "POST", billingUri, Optional.of(TOKEN));

    NimbusDpopProofValidator ordersServer = server();
    NimbusDpopProofValidator billingServer = server();

    DpopValidationError atOrders = validate(ordersServer, proof, ordersUri, key).fold(ok -> null, e -> e);
    assertInstanceOf(HtuMismatch.class, atOrders,
        "a proof for " + billing + " must not be accepted at " + orders);

    // The same mismatch at the billing server itself must not burn the jti ...
    assertInstanceOf(HtuMismatch.class, validate(billingServer, proof, ordersUri, key).fold(ok -> null, e -> e));
    // ... so the legitimate request still succeeds.
    assertTrue(validate(billingServer, proof, billingUri, key).isSuccess(),
        "the proof must still validate at the server it was made for");
  }

  @Test
  @DisplayName("a proof for billing_service.internal:9443 is an HtuMismatch at orders_service.internal:8443")
  void noReplayBetweenUnderscoreHostsHttps() throws Exception {
    assertNoCrossServerReplay("https://billing_service.internal:9443", "https://orders_service.internal:8443");
  }

  @Test
  @DisplayName("a proof for http://billing_service:8080 is an HtuMismatch at http://orders_service:8081")
  void noReplayBetweenUnderscoreHostsHttp() throws Exception {
    assertNoCrossServerReplay("http://billing_service:8080", "http://orders_service:8081");
  }

  @Test
  @DisplayName("a proof for billing_service:9443 is an HtuMismatch at billing_service:9444 (same host, other port)")
  void noReplayBetweenPortsOfTheSameUnderscoreHost() throws Exception {
    assertNoCrossServerReplay("https://billing_service:9443", "https://billing_service:9444");
  }

  @Test
  @DisplayName("the htu claim keeps the underscore host and its port; the default port is dropped")
  void htuClaimKeepsHostAndPort() throws Exception {
    ECKey key = ecKey();
    String proof = generator.generate(key, "POST",
        URI.create("https://billing_service.internal:9443/api/orders"), Optional.of(TOKEN));
    assertEquals("https://billing_service.internal:9443/api/orders", htuOf(proof));

    String defaultPort = generator.generate(key, "POST",
        URI.create("https://Billing_Service.internal:443/api/orders?x=1#f"), Optional.of(TOKEN));
    assertEquals("https://billing_service.internal/api/orders", htuOf(defaultPort));
  }

  @Test
  @DisplayName("a conformant foreign proof with other host case and an explicit default port is accepted")
  void conformantForeignProofMatches() throws Exception {
    ECKey key = ecKey();
    String underscore = handSigned(key, "https://ORDERS_service.internal:443/api/orders");
    assertTrue(validate(server(), underscore, URI.create("https://orders_service.internal/api/orders"), key)
        .isSuccess());

    String serverBased = handSigned(key, "https://API.Example.com:443/api/orders");
    assertTrue(validate(server(), serverBased, URI.create("https://api.example.com/api/orders"), key)
        .isSuccess());
  }

  @Test
  @DisplayName("the generator rejects relative, host-less, user-info, non-http and opaque URIs without echoing them")
  void generatorRejectsUncomparableUris() throws Exception {
    ECKey key = ecKey();
    for (String raw : List.of("/api/orders", "https:///api/orders", "https://user@host/api",
        "ftp://host/x", "mailto:a@b", "https://bad%20host/x", "https://billing_service:99999/x")) {
      URI uri = URI.create(raw);
      IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
          () -> generator.generate(key, "POST", uri, Optional.of(TOKEN)), raw);
      assertFalse(e.getMessage().contains(raw), "the message must not contain the URI: " + raw);
    }
  }

  @Test
  @DisplayName("the validator answers a relative request URI with HtuMismatch and does not burn the jti")
  void validatorRejectsRelativeRequestUriWithoutConsumingJti() throws Exception {
    ECKey key = ecKey();
    URI absolute = URI.create("https://orders.example/api/orders");
    String proof = generator.generate(key, "POST", absolute, Optional.of(TOKEN));
    NimbusDpopProofValidator validator = server();

    DpopValidationError error = validate(validator, proof, URI.create(PATH), key).fold(ok -> null, e -> e);
    assertInstanceOf(HtuMismatch.class, error);
    assertEquals(NimbusDpopProofValidator.REQUEST_URI_NOT_COMPARABLE_DETAIL,
        ((HtuMismatch) error).detail());

    assertTrue(validate(validator, proof, absolute, key).isSuccess(), "no jti may have been consumed");
  }

  @Test
  @DisplayName("an htu claim that is no URI or has no host is an HtuMismatch")
  void validatorRejectsUncomparableHtuClaims() throws Exception {
    ECKey key = ecKey();
    URI request = URI.create("https://orders.example/api/orders");
    for (String htu : List.of("not a uri", "https:///api/orders", "/api/orders")) {
      DpopValidationError error = validate(server(), handSigned(key, htu), request, key).fold(ok -> null, e -> e);
      assertInstanceOf(HtuMismatch.class, error, htu);
    }
  }

  @Test
  @DisplayName("an over-long htu is refused by the length cap even when it equals the request URI")
  void validatorRejectsOverLongHtuThatWouldOtherwiseMatch() throws Exception {
    ECKey key = ecKey();
    String origin = "https://orders.example/";

    // Control: just under the cap, the identical htu matches, so only the length decides below.
    String underCap = origin + "a".repeat(8_192 - origin.length());
    assertEquals(8_192, underCap.length());
    assertTrue(validate(server(), handSigned(key, underCap), URI.create(underCap), key).isSuccess(),
        "an htu of exactly 8,192 characters that equals the request URI must match");

    // One character more: htu and request URI are still identical, yet the cap refuses it.
    String overCap = origin + "a".repeat(8_193 - origin.length());
    DpopValidationError error = validate(server(), handSigned(key, overCap), URI.create(overCap), key)
        .fold(ok -> null, e -> e);
    assertInstanceOf(HtuMismatch.class, error, "over-long htu");
    assertEquals(NimbusDpopProofValidator.HTU_MISMATCH_DETAIL, ((HtuMismatch) error).detail());
  }

  @Test
  @DisplayName("end to end on loopback: the proof sent to billing_service is accepted there and refused at orders_service")
  void endToEndReplayBetweenTwoServersIsRefused() throws Exception {
    ECKey key = ecKey();
    JwkThumbprint jkt = thumbprintOf(key);
    HttpServer billing = resourceServer("billing_service", jkt);
    HttpServer orders = resourceServer("orders_service", jkt);
    try {
      int billingPort = billing.getAddress().getPort();
      int ordersPort = orders.getAddress().getPort();
      URI billingUri = URI.create("http://billing_service:" + billingPort + PATH);
      String proof = generator.generate(key, "POST", billingUri, Optional.of(TOKEN));

      assertEquals(HttpStatus.OK.code(), post(billingPort, "billing_service", proof));
      assertEquals(HttpStatus.UNAUTHORIZED.code(), post(ordersPort, "orders_service", proof),
          "the captured proof must not be accepted by a second server");
    } finally {
      billing.stop(0);
      orders.stop(0);
    }
  }

  /**
   * A resource server that knows its outer name (as a reverse proxy or the Compose network would
   * address it) and rebuilds the absolute request URI from that name and the request path.
   */
  private HttpServer resourceServer(String outerName, JwkThumbprint jkt) throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    NimbusDpopProofValidator validator = server();
    server.createContext(PATH, exchange -> {
      try (exchange) {
        int port = server.getAddress().getPort();
        URI outer = URI.create("http://" + outerName + ":" + port + exchange.getRequestURI().getRawPath());
        String proof = exchange.getRequestHeaders().getFirst("DPoP");
        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        boolean ok = proof != null && authorization != null && authorization.startsWith("DPoP ")
            && validator.validate(DpopValidationRequest.boundTo(
                proof, exchange.getRequestMethod(), outer, authorization.substring(5), jkt)).isSuccess();
        respond(exchange, ok ? HttpStatus.OK : HttpStatus.UNAUTHORIZED);
      }
    });
    server.start();
    return server;
  }

  private static void respond(HttpExchange exchange, HttpStatus status) throws IOException {
    exchange.sendResponseHeaders(status.code(), -1);
  }

  /** Sends the request over a raw socket — the JDK HttpClient refuses underscore host names. */
  private static int post(int port, String hostName, String proof) throws IOException {
    try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
      socket.setSoTimeout(10_000);
      String request = "POST " + PATH + " HTTP/1.1\r\n"
          + "Host: " + hostName + ":" + port + "\r\n"
          + "Authorization: DPoP " + TOKEN + "\r\n"
          + "DPoP: " + proof + "\r\n"
          + "Content-Length: 0\r\n"
          + "Connection: close\r\n"
          + "\r\n";
      OutputStream out = socket.getOutputStream();
      out.write(request.getBytes(StandardCharsets.US_ASCII));
      out.flush();
      BufferedReader in = new BufferedReader(
          new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
      String statusLine = in.readLine();
      return Integer.parseInt(statusLine.split(" ")[1]);
    }
  }
}
