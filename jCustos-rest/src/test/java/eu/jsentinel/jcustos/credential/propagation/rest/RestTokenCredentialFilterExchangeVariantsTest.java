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
package eu.jsentinel.jcustos.credential.propagation.rest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OidcAccessToken;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JwksClient;
import eu.jsentinel.jcustos.jwt.api.JwksRefreshResult;
import eu.jsentinel.jcustos.jwt.api.JwsAlgorithm;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.propagation.oidc.cache.InMemoryTokenExchangeCache;
import eu.jsentinel.jcustos.propagation.oidc.strategy.TokenExchangeStrategy;
import eu.jsentinel.jcustos.rest.RestHeaderLines;
import eu.jsentinel.jcustos.rest.RestRequest;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * SL189 (CWE-347, CWE-20), integration test 4 of the finding, no mocks: the real
 * {@link RestTokenCredentialFilter}, the real {@link NimbusJwtValidator} with a generated RSA key,
 * the real {@link TokenExchangeStrategy} with a real {@link InMemoryTokenExchangeCache}, and a
 * token endpoint on a loopback JDK {@link HttpServer} that counts its requests.
 *
 * <p>The holder of one valid token sends it once in its issued spelling and then in variants the
 * JOSE library would have decoded to the same claims ({@code token + "!"}, {@code token + "!!"},
 * padding, a character outside base64url inside the signature). Up to 00.86.00 every variant was
 * bound as a {@link BearerToken}, reached the exchange strategy under a raw value of its own and
 * cost one exchange request. Now no variant is bound, and the token endpoint is asked exactly once.
 */
@DisplayName("RestTokenCredentialFilter + NimbusJwtValidator + TokenExchangeStrategy - one exchange per token (SL189)")
class RestTokenCredentialFilterExchangeVariantsTest {

  private static final String ISSUER = "https://op.example.com";
  private static final String AUDIENCE = "api-a";
  private static final String KID = "sig-189";
  private static final String CONTENT_TYPE = "Content-Type";
  private static final String BEARER_PREFIX = "Bearer ";
  private static final RSAKey SIGN_KEY = generate();

  /** {@code @PropagateToken(strategy = "exchange", audience = "billing")}. */
  private static final OutboundCall BILLING_CALL =
      new OutboundCall("BillingClient", "charge", "billing", Map.of());

  private final TokenCredentialStore store = new ThreadLocalTokenCredentialStore();
  private final AtomicInteger exchanges = new AtomicInteger();
  private HttpServer server;
  private TokenExchangeStrategy strategy;

  @BeforeEach
  void start() throws IOException {
    System.setProperty("jcustos.dev", "true");
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/token", this::answer);
    server.start();
    URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/token");
    strategy = new TokenExchangeStrategy(endpoint,
        new ClientAuthentication.ClientSecretPost("backend", SecretValue.ofString("s3cret")),
        HttpClient.newHttpClient(), new InMemoryTokenExchangeCache());
    store.clear();
  }

  @AfterEach
  void stop() {
    server.stop(0);
    System.clearProperty("jcustos.dev");
    store.clear();
  }

  private void answer(HttpExchange exchange) throws IOException {
    exchange.getRequestBody().readAllBytes();
    byte[] body = ("{\"access_token\":\"EXCHANGED-" + exchanges.incrementAndGet()
        + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}").getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set(CONTENT_TYPE, MediaType.APPLICATION_JSON.mime());
    exchange.sendResponseHeaders(HttpStatus.OK.code(), body.length);
    try (OutputStream os = exchange.getResponseBody()) {
      os.write(body);
    }
  }

  @ParameterizedTest(name = "variant {0}")
  @ValueSource(strings = {"!", "!!", "=", "~~~"})
  @DisplayName("a variant of a valid token is neither bound nor exchanged; the token endpoint is asked once")
  void variantsAreNotExchanged(String suffix) {
    String token = signedToken();
    RestTokenCredentialFilter filter = new RestTokenCredentialFilter(store, validator());

    Observed issued = run(filter, token);
    OidcAccessToken bound = assertInstanceOf(OidcAccessToken.class, issued.credential.orElseThrow());
    assertEquals(token, bound.value());
    assertEquals(Optional.of(BEARER_PREFIX + "EXCHANGED-1"), issued.header.map(HeaderValue::value));
    assertEquals(1, exchanges.get());

    for (String variant : new String[] {token + suffix, token + suffix + suffix}) {
      assertTrue(validator().validate(variant).fold(ok -> null, e -> e)
          instanceof JwtValidationError.MalformedJwt, "precondition: the validator refuses " + variant);
      Observed observed = run(filter, variant);
      assertTrue(observed.handlerRan, "the filter does not authenticate; the handler runs");
      assertTrue(observed.credential.isEmpty(), "a variant of the token is not bound at all");
      assertTrue(observed.header.isEmpty(), "nothing is exchanged for an empty slot");
    }
    assertEquals(1, exchanges.get(), "the variants cost no further exchange request");

    Observed again = run(filter, token);
    assertEquals(Optional.of(BEARER_PREFIX + "EXCHANGED-1"), again.header.map(HeaderValue::value),
        "the issued spelling is still served from the cache");
    assertEquals(1, exchanges.get());
  }

  private static final String ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  @Test
  @DisplayName("RF02: a signature whose last character has set unused bits is neither bound nor exchanged")
  void unusedBitVariantsAreNotExchanged() {
    String token = signedToken();
    String signature = token.substring(token.lastIndexOf('.') + 1);
    assertEquals(2, signature.length() % 4, "RS256 with RSA-2048: 342 characters, four unused bits");
    int last = ALPHABET.indexOf(token.charAt(token.length() - 1));
    assertEquals(0, last & 0x0F, "the issued spelling has the unused bits clear");
    RestTokenCredentialFilter filter = new RestTokenCredentialFilter(store, validator());

    Observed issued = run(filter, token);
    assertInstanceOf(OidcAccessToken.class, issued.credential.orElseThrow());
    assertEquals(Optional.of(BEARER_PREFIX + "EXCHANGED-1"), issued.header.map(HeaderValue::value));

    for (int bits = 1; bits <= 0x0F; bits++) {
      String variant = token.substring(0, token.length() - 1) + ALPHABET.charAt(last | bits);
      assertTrue(validator().validate(variant).fold(ok -> null, e -> e)
          instanceof JwtValidationError.MalformedJwt, "precondition: the validator refuses bits " + bits);
      Observed observed = run(filter, variant);
      assertTrue(observed.handlerRan, "the filter does not authenticate; the handler runs");
      assertTrue(observed.credential.isEmpty(), "a bit variant of the token is not bound, bits " + bits);
      assertTrue(observed.header.isEmpty(), "nothing is exchanged for an empty slot");
    }
    assertEquals(1, exchanges.get(), "the 15 bit variants cost no further exchange request");

    Observed again = run(filter, token);
    assertEquals(Optional.of(BEARER_PREFIX + "EXCHANGED-1"), again.header.map(HeaderValue::value),
        "the issued spelling is still served from the cache");
    assertEquals(1, exchanges.get());
  }

  @Test
  @DisplayName("RF02-D1: an opaque three-part token without a JOSE header (PASETO v4.local) is still bound and exchanged")
  void opaqueThreePartTokenWithoutJoseHeaderIsBound() {
    // "v4" and "local" are no canonical base64url segments (set unused bits, length 5), but the
    // first segment is no JOSE header: an opaque token, bound as before RF02
    String paseto = "v4.local.c29tZS1vcGFxdWUtcGF5bG9hZC1vZi1hLXBhc2V0by10b2tlbg";
    Observed observed = run(new RestTokenCredentialFilter(store, validator()), paseto);
    BearerToken bound = assertInstanceOf(BearerToken.class, observed.credential.orElseThrow());
    assertEquals(paseto, bound.value());
    assertEquals(Optional.of(BEARER_PREFIX + "EXCHANGED-1"), observed.header.map(HeaderValue::value));
  }

  @Test
  @DisplayName("a character outside base64url inside the signature is not bound either")
  void starInsideTheSignatureIsNotBound() {
    String token = signedToken();
    int cut = token.length() - 4;
    String variant = token.substring(0, cut) + "*" + token.substring(cut);
    Observed observed = run(new RestTokenCredentialFilter(store, validator()), variant);
    assertTrue(observed.credential.isEmpty());
    assertTrue(observed.header.isEmpty());
    assertEquals(0, exchanges.get());
  }

  @Test
  @DisplayName("without a validator a variant is not bound either; a canonical value still is, as a BearerToken")
  void withoutValidator() {
    String token = signedToken();
    RestTokenCredentialFilter filter = new RestTokenCredentialFilter(store);

    Observed variant = run(filter, token + "!");
    assertTrue(variant.credential.isEmpty());
    assertTrue(variant.header.isEmpty());
    assertEquals(0, exchanges.get());

    Observed canonical = run(filter, token);
    assertInstanceOf(BearerToken.class, canonical.credential.orElseThrow());
    assertEquals(1, exchanges.get());
  }

  @Test
  @DisplayName("control: an opaque token without dots is still bound as a BearerToken and exchanged")
  void opaqueTokenIsUnchanged() {
    Observed observed = run(new RestTokenCredentialFilter(store, validator()),
        "opaque~token+with/b64token=");
    BearerToken bound = assertInstanceOf(BearerToken.class, observed.credential.orElseThrow());
    assertEquals("opaque~token+with/b64token=", bound.value());
    assertEquals(Optional.of(BEARER_PREFIX + "EXCHANGED-1"), observed.header.map(HeaderValue::value));
  }

  // ---- helpers ---------------------------------------------------------------------------------

  /** Runs the filter and, inside the handler, what a propagating client does. */
  private Observed run(RestTokenCredentialFilter filter, String token) {
    Observed observed = new Observed();
    AtomicReference<Optional<TokenCredential>> credential = new AtomicReference<>(Optional.empty());
    AtomicReference<Optional<HeaderValue>> header = new AtomicReference<>(Optional.empty());
    filter.runWithCredential(request(token), () -> {
      observed.handlerRan = true;
      credential.set(store.current());
      header.set(strategy.resolve(BILLING_CALL, store.current()));
    });
    observed.credential = credential.get();
    observed.header = header.get();
    return observed;
  }

  private static RestRequest request(String token) {
    Map<String, String> headers = Map.of(RestHeaderLines.AUTHORIZATION, BEARER_PREFIX + token);
    return new RestRequest() {
      @Override public String method() { return "GET"; }
      @Override public String path() { return "/api/invoices"; }
      @Override public Map<String, String> headers() { return headers; }
      @Override public Map<String, String> queryParameters() { return Map.of(); }
    };
  }

  private static final class Observed {
    boolean handlerRan;
    Optional<TokenCredential> credential = Optional.empty();
    Optional<HeaderValue> header = Optional.empty();
  }

  private static NimbusJwtValidator validator() {
    JwksClient keys = new JwksClient() {
      @Override
      public Optional<PublicKey> findKey(String kid, JwsAlgorithm alg) {
        try {
          return KID.equals(kid) ? Optional.of(SIGN_KEY.toRSAPublicKey()) : Optional.empty();
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      }

      @Override
      public JwksRefreshResult refreshOnce() {
        return new JwksRefreshResult(1, Instant.now(), Duration.ofMinutes(5), Optional.empty());
      }
    };
    ClaimExpectations expectations = new ClaimExpectations(
        Optional.of(ISSUER), Set.of(AUDIENCE), true, false, false, false,
        ClockSkewPolicy.DEFAULT, Optional.empty());
    return new NimbusJwtValidator(AlgorithmProfile.STRICT_MODERN.toAllowList(), keys, expectations,
        Instant::now);
  }

  /** A JWS valid for another hour, so that the exchange strategy does not refuse it as expired. */
  private static String signedToken() {
    try {
      Instant now = Instant.now();
      JWTClaimsSet claims = new JWTClaimsSet.Builder()
          .issuer(ISSUER).audience(AUDIENCE).subject("alice")
          .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(3600))).build();
      SignedJWT jws = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KID).build(), claims);
      jws.sign(new RSASSASigner(SIGN_KEY));
      return jws.serialize();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static RSAKey generate() {
    try {
      return new RSAKeyGenerator(2048).keyID(KID).generate();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }
}
