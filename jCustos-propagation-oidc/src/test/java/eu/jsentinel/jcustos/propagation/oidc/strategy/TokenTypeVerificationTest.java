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
package eu.jsentinel.jcustos.propagation.oidc.strategy;

import com.svenruppert.dependencies.core.net.HttpStatus;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.HeaderValue;
import eu.jsentinel.jcustos.credential.propagation.OutboundCall;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import eu.jsentinel.jcustos.oauth2.api.ClientAuthentication;
import eu.jsentinel.jcustos.propagation.oidc.StubTokenEndpoint;
import eu.jsentinel.jcustos.propagation.oidc.cache.InMemoryTokenExchangeCache;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC077 (CWE-20, CWE-522): the propagation strategies use only a Bearer access token. Until
 * 00.87.00 a refresh token, an ID token, an {@code N_A} or a {@code DPoP} token in the field
 * {@code access_token} was cached for {@code expires_in} seconds and sent as
 * {@code Authorization: Bearer}. JDK {@code HttpServer} on loopback ({@link StubTokenEndpoint}),
 * real caches and HTTP client, synthetic tokens; the logger is a JDK dynamic proxy. No mocks.
 */
@DisplayName("SC077 - the strategies check the type of the minted token")
class TokenTypeVerificationTest {

  private static final String REFRESH = "urn:ietf:params:oauth:token-type:refresh_token";
  private static final String ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token";
  private static final String ACCESS = "urn:ietf:params:oauth:token-type:access_token";
  private static final OutboundCall BILLING = new OutboundCall("billing", "load", "billing-api", Map.of());

  @BeforeAll
  static void enableDev() {
    System.setProperty("jcustos.dev", "true");
  }

  private StubTokenEndpoint stub;

  @BeforeEach
  void start() throws IOException {
    stub = new StubTokenEndpoint();
  }

  @AfterEach
  void stop() {
    stub.stop();
  }

  @Test
  @DisplayName("(a) the exchange asks for an access token")
  void exchangeRequestsAnAccessToken() {
    respond("SYNTH-ACCESS", "Bearer", ACCESS);
    exchange(confidential()).resolve(BILLING, subject("s-a"));

    assertTrue(stub.lastForm().contains(
            "requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"),
        stub.lastForm());
  }

  @Test
  @DisplayName("(b, c, j) an issued refresh or ID token is refused, not cached, and named in no message")
  void exchangeRefusesRefreshAndIdTokens() {
    for (String type : List.of(REFRESH, ID_TOKEN)) {
      for (ClientAuthentication auth : List.of(confidential(), publicClient())) {
        StubTokenEndpoint.Response response = respond("SYNTH-REFRESH", "N_A", type);
        TokenExchangeStrategy strategy = exchange(auth);
        int before = stub.calls();

        JCustosPropagationException first = assertThrows(JCustosPropagationException.class,
            () -> strategy.resolve(BILLING, subject("s-b")));
        assertThrows(JCustosPropagationException.class,
            () -> strategy.resolve(BILLING, subject("s-b")));

        assertEquals(before + 2, stub.calls(), "nothing was cached for " + type);
        assertClean(first, response);
      }
    }
  }

  @Test
  @DisplayName("(b) an access-token type with token_type N_A is refused as well")
  void exchangeRefusesNotApplicable() {
    StubTokenEndpoint.Response response = respond("SYNTH-NA", "N_A", ACCESS);
    JCustosPropagationException refused = assertThrows(JCustosPropagationException.class,
        () -> exchange(confidential()).resolve(BILLING, subject("s-na")));
    assertEquals(BoundedTokenHttp.NOT_BEARER, refused.getMessage());
    assertClean(refused, response);
  }

  @Test
  @DisplayName("(d, h, j) client credentials refuse a DPoP token, confidential and public")
  void clientCredentialsRefuseDpop() {
    for (ClientAuthentication auth : List.of(confidential(), publicClient())) {
      StubTokenEndpoint.Response response = respond("SYNTH-DPOP", "DPoP", null);
      ClientCredentialsStrategy strategy = service(auth);
      int before = stub.calls();

      JCustosPropagationException first = assertThrows(JCustosPropagationException.class,
          () -> strategy.resolve(BILLING, Optional.empty()));
      assertThrows(JCustosPropagationException.class,
          () -> strategy.resolve(BILLING, Optional.empty()));

      assertEquals(before + 2, stub.calls(), "nothing was cached");
      assertClean(first, response);
    }
  }

  @Test
  @DisplayName("(e) a lower-case bearer access token is sent and cached")
  void lowerCaseBearerIsAccepted() {
    respond("SYNTH-OK", "bearer", ACCESS);
    TokenExchangeStrategy strategy = exchange(confidential());

    assertEquals(new HeaderValue("Authorization", "Bearer SYNTH-OK"),
        strategy.resolve(BILLING, subject("s-e")).orElseThrow());
    assertEquals(new HeaderValue("Authorization", "Bearer SYNTH-OK"),
        strategy.resolve(BILLING, subject("s-e")).orElseThrow());
    assertEquals(1, stub.calls(), "the second call came from the cache");
    assertFalse(strategy.typeUnconfirmedLogged());
  }

  @Test
  @DisplayName("an issued_token_type outside access token and JWT is refused even with token_type Bearer")
  void exchangeRefusesForeignIssuedTypeWithBearer() {
    StubTokenEndpoint.Response response = respond("SYNTH-SAML", "Bearer",
        "urn:ietf:params:oauth:token-type:saml2");
    JCustosPropagationException refused = assertThrows(JCustosPropagationException.class,
        () -> exchange(confidential()).resolve(BILLING, subject("s-saml")));
    assertEquals(BoundedTokenHttp.NOT_ACCESS_TOKEN, refused.getMessage());
    assertClean(refused, response);
  }

  @Test
  @DisplayName("an issued JWT with token_type Bearer is accepted")
  void jwtTypeIsAccepted() {
    respond("SYNTH.JWT.OK", "Bearer", "urn:ietf:params:oauth:token-type:jwt");
    assertEquals(new HeaderValue("Authorization", "Bearer SYNTH.JWT.OK"),
        exchange(confidential()).resolve(BILLING, subject("s-jwt")).orElseThrow());
  }

  @Test
  @DisplayName("a token_type that is present but no string (null, number, array, object) is refused and not cached")
  void nonStringTokenTypeIsRefused() {
    for (String tokenType : List.of("null", "1", "[\"Bearer\"]", "{\"v\":\"Bearer\"}")) {
      StubTokenEndpoint.Response response = respondRaw("{\"access_token\":\"SYNTH-ODD\","
          + "\"token_type\":" + tokenType + ",\"issued_token_type\":\"" + ACCESS + "\","
          + "\"expires_in\":3600}");
      TokenExchangeStrategy exchange = exchange(confidential());
      ClientCredentialsStrategy service = service(confidential());
      int before = stub.calls();

      JCustosPropagationException byExchange = assertThrows(JCustosPropagationException.class,
          () -> exchange.resolve(BILLING, subject("s-odd")));
      assertThrows(JCustosPropagationException.class,
          () -> exchange.resolve(BILLING, subject("s-odd")));
      JCustosPropagationException byService = assertThrows(JCustosPropagationException.class,
          () -> service.resolve(BILLING, Optional.empty()));

      assertEquals(before + 3, stub.calls(), "nothing was cached for token_type " + tokenType);
      assertEquals(BoundedTokenHttp.NOT_BEARER, byExchange.getMessage(), tokenType);
      assertEquals(BoundedTokenHttp.NOT_BEARER, byService.getMessage(), tokenType);
      assertFalse(exchange.typeUnconfirmedLogged(), "refused, not taken as missing");
      assertClean(byExchange, response);
      assertClean(byService, response);
    }
  }

  @Test
  @DisplayName("an issued_token_type that is present but no string is refused, also with token_type null")
  void nonStringIssuedTokenTypeIsRefused() {
    List<String> bodies = List.of(
        // the reviewer's example: a refresh token behind a null token_type and an array type
        "{\"access_token\":\"SYNTH-REFRESH\",\"token_type\":null,"
            + "\"issued_token_type\":[\"" + REFRESH + "\"],\"expires_in\":3600}",
        "{\"access_token\":\"SYNTH-ARRAY\",\"token_type\":\"Bearer\","
            + "\"issued_token_type\":[\"" + ACCESS + "\"],\"expires_in\":3600}",
        "{\"access_token\":\"SYNTH-NULL\",\"token_type\":\"Bearer\","
            + "\"issued_token_type\":null,\"expires_in\":3600}");
    for (String body : bodies) {
      StubTokenEndpoint.Response response = respondRaw(body);
      TokenExchangeStrategy strategy = exchange(publicClient());
      int before = stub.calls();

      JCustosPropagationException refused = assertThrows(JCustosPropagationException.class,
          () -> strategy.resolve(BILLING, subject("s-arr")));
      assertThrows(JCustosPropagationException.class,
          () -> strategy.resolve(BILLING, subject("s-arr")));

      assertEquals(before + 2, stub.calls(), "nothing was cached for " + body);
      assertTrue(BoundedTokenHttp.NOT_BEARER.equals(refused.getMessage())
          || BoundedTokenHttp.NOT_ACCESS_TOKEN.equals(refused.getMessage()), refused.getMessage());
      assertFalse(strategy.typeUnconfirmedLogged(), "refused, not taken as missing");
      assertClean(refused, response);
    }
    // with token_type Bearer the issued_token_type decides
    respondRaw("{\"access_token\":\"SYNTH-ARRAY\",\"token_type\":\"Bearer\","
        + "\"issued_token_type\":[\"" + ACCESS + "\"],\"expires_in\":3600}");
    assertEquals(BoundedTokenHttp.NOT_ACCESS_TOKEN, assertThrows(JCustosPropagationException.class,
        () -> exchange(confidential()).resolve(BILLING, subject("s-arr2"))).getMessage());
  }

  @Test
  @DisplayName("an issued JWT without token_type is refused: a JWT is an access token only with Bearer")
  void jwtWithoutTokenTypeIsRefused() {
    StubTokenEndpoint.Response response =
        respond("SYNTH.JWT.UNTYPED", null, "urn:ietf:params:oauth:token-type:jwt");
    TokenExchangeStrategy strategy = exchange(confidential());

    JCustosPropagationException refused = assertThrows(JCustosPropagationException.class,
        () -> strategy.resolve(BILLING, subject("s-jwt-untyped")));
    assertThrows(JCustosPropagationException.class,
        () -> strategy.resolve(BILLING, subject("s-jwt-untyped")));

    assertEquals(2, stub.calls(), "nothing was cached");
    assertEquals(BoundedTokenHttp.NOT_BEARER, refused.getMessage());
    assertClean(refused, response);
  }

  @Test
  @DisplayName("(f) a response without the type fields is accepted, and the strategy warns once")
  void missingTypeFieldsAreAcceptedWithOneWarning() {
    stub.respondWith(new StubTokenEndpoint.Response(HttpStatus.OK.code(),
        "{\"access_token\":\"SYNTH-UNTYPED\",\"expires_in\":3600}"));
    TokenExchangeStrategy exchange = exchange(confidential());
    ClientCredentialsStrategy service = service(confidential());

    assertEquals("Bearer SYNTH-UNTYPED",
        exchange.resolve(BILLING, subject("s-f1")).orElseThrow().value());
    exchange.resolve(BILLING, subject("s-f2"));
    assertEquals("Bearer SYNTH-UNTYPED",
        service.resolve(BILLING, Optional.empty()).orElseThrow().value());
    assertTrue(exchange.typeUnconfirmedLogged());
    assertTrue(service.typeUnconfirmedLogged());

    // the token_type alone is not enough for a token exchange: issued_token_type is required
    BoundedTokenHttp.MintedToken bearerOnly = BoundedTokenHttp.mintedToken(
        new eu.jsentinel.jcustos.oauth2.http.OAuth2FormPost.Outcome(200,
            "{\"access_token\":\"x\",\"token_type\":\"Bearer\"}"),
        BoundedTokenHttp.IssuedTypeRule.ACCESS_TOKEN);
    assertEquals(Optional.of(BoundedTokenHttp.ISSUED_TOKEN_TYPE_FIELD),
        bearerOnly.unconfirmedTypeField());

    List<String> lines = new ArrayList<>();
    Logger log = recordingWarnLogger(lines);
    AtomicBoolean flag = new AtomicBoolean();
    BoundedTokenHttp.MintedToken untyped = new BoundedTokenHttp.MintedToken("SYNTH-UNTYPED", 60,
        Optional.of(BoundedTokenHttp.TOKEN_TYPE_FIELD));
    URI endpoint = URI.create("https://sts.example/token");
    BoundedTokenHttp.warnOnceIfTypeUnconfirmed(untyped, flag, log, endpoint);
    BoundedTokenHttp.warnOnceIfTypeUnconfirmed(untyped, flag, log, endpoint);
    assertEquals(1, lines.size(), "one WARN line over two calls: " + lines);
    assertTrue(lines.getFirst().contains(BoundedTokenHttp.TYPE_UNCONFIRMED_CODE), lines.getFirst());
    assertTrue(lines.getFirst().contains("sts.example") && lines.getFirst().contains("token_type"),
        lines.getFirst());
    assertFalse(lines.getFirst().contains("SYNTH-UNTYPED"), "the token is never logged");
  }

  @Test
  @DisplayName("(i) a bearer token cached before keeps being served without a call")
  void cachedBearerIsServed() {
    respond("SYNTH-CACHED", "Bearer", ACCESS);
    TokenExchangeStrategy strategy = exchange(confidential());
    strategy.resolve(BILLING, subject("s-i"));

    respond("SYNTH-REFRESH", "N_A", REFRESH);
    assertEquals("Bearer SYNTH-CACHED", strategy.resolve(BILLING, subject("s-i")).orElseThrow().value());
    assertEquals(1, stub.calls());
  }

  // ── helpers ────────────────────────────────────────────────────

  private StubTokenEndpoint.Response respond(String token, String tokenType, String issuedType) {
    StringBuilder body = new StringBuilder("{\"access_token\":\"").append(token).append('"');
    if (tokenType != null) {
      body.append(",\"token_type\":\"").append(tokenType).append('"');
    }
    if (issuedType != null) {
      body.append(",\"issued_token_type\":\"").append(issuedType).append('"');
    }
    StubTokenEndpoint.Response response =
        new StubTokenEndpoint.Response(HttpStatus.OK.code(),
            body.append(",\"expires_in\":3600}").toString());
    stub.respondWith(response);
    return response;
  }

  private StubTokenEndpoint.Response respondRaw(String body) {
    StubTokenEndpoint.Response response = new StubTokenEndpoint.Response(HttpStatus.OK.code(), body);
    stub.respondWith(response);
    return response;
  }

  private static void assertClean(JCustosPropagationException refused,
                                  StubTokenEndpoint.Response response) {
    String message = refused.getMessage();
    assertFalse(message.contains("SYNTH"), "the token stays out of the message: " + message);
    assertFalse(message.contains(response.body()), message);
    assertFalse(message.contains("N_A") || message.contains("DPoP") || message.contains("urn:"),
        "the received type stays out of the message: " + message);
  }

  private TokenExchangeStrategy exchange(ClientAuthentication auth) {
    return new TokenExchangeStrategy(stub.tokenEndpoint(), auth, HttpClient.newHttpClient(),
        new InMemoryTokenExchangeCache());
  }

  private ClientCredentialsStrategy service(ClientAuthentication auth) {
    return new ClientCredentialsStrategy(stub.tokenEndpoint(), auth, HttpClient.newHttpClient(),
        new InMemoryTokenExchangeCache(), ClientCredentialsStrategy.NAME);
  }

  private static ClientAuthentication confidential() {
    return new ClientAuthentication.ClientSecretPost("svc", SecretValue.ofString("csecret"));
  }

  private static ClientAuthentication publicClient() {
    return new ClientAuthentication.NoneAuthentication("svc");
  }

  private static Optional<eu.jsentinel.jcustos.credential.propagation.TokenCredential> subject(String value) {
    return Optional.of(new BearerToken(value));
  }

  /** A logger whose warn calls record their arguments; every other call is a no-op. */
  private static Logger recordingWarnLogger(List<String> lines) {
    return (Logger) Proxy.newProxyInstance(Logger.class.getClassLoader(),
        new Class<?>[]{Logger.class}, (proxy, method, args) -> {
          if (method.getName().equals("warn") && args != null) {
            StringBuilder line = new StringBuilder();
            for (Object arg : args) {
              if (arg instanceof Object[] array) {
                for (Object element : array) {
                  line.append(' ').append(element);
                }
              } else {
                line.append(' ').append(arg);
              }
            }
            lines.add(line.toString());
            return null;
          }
          return switch (method.getName()) {
            case "isWarnEnabled", "isErrorEnabled", "isInfoEnabled", "isDebugEnabled",
                 "isTraceEnabled" -> true;
            case "getName" -> "recording";
            case "hashCode" -> System.identityHashCode(proxy);
            case "equals" -> proxy == args[0];
            case "toString" -> "recording logger";
            default -> null;
          };
        });
  }
}
