/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.rest.bootstrap;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import com.svenruppert.dependencies.core.net.HttpStatus;
import com.svenruppert.dependencies.core.net.MediaType;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.OidcAccessToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.rest.RestTokenCredentialFilter;
import eu.jsentinel.jcustos.credential.propagation.rest.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.dx.bootstrap.JwtBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC101 (CWE-287, CWE-345): an OIDC provider issues ID tokens ({@code aud} = client id) and
 * access tokens under the same issuer and keys. The bootstrap used to recommend the client id
 * as the audience of {@code .jwt(...)} and said nothing about {@code .tokenType(...)}; followed,
 * that admitted an ID token as a bearer token. These cases hold the behaviour the new hints
 * point to - the validator itself was correct - and the hints themselves.
 *
 * <p>No mocks: JWKS on a JDK {@link HttpServer} bound to {@code 127.0.0.1}, a freshly generated
 * RSA key, the validator from the real {@code JwtValidatorFactory}, the shipped
 * {@link RestTokenCredentialFilter} with a {@link ThreadLocalTokenCredentialStore}; DEVELOPMENT
 * with {@code -Djcustos.dev=true} for the loopback JWKS.
 */
@DisplayName("RestSecurity.bootstrap().jwt(...) - ID tokens stay out of the API (SC101)")
class RestJwtTokenTypeBootstrapTest {

  private static final String ISSUER = "https://idp.example/";
  private static final String CLIENT_ID = "my-rp-client";
  private static final String API = "api.example";
  private static final String KID = "sc101-kid";

  private static RSAKey signingKey;
  private static HttpServer jwksServer;
  private static URI jwksUri;

  private final TokenCredentialStore store = new ThreadLocalTokenCredentialStore();

  @BeforeAll
  static void startJwksEndpoint() throws Exception {
    signingKey = new RSAKeyGenerator(2048).keyID(KID).generate();
    byte[] body = new JWKSet(signingKey.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
    jwksServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    jwksServer.createContext("/jwks", exchange -> {
      exchange.getResponseHeaders().add("Content-Type", MediaType.APPLICATION_JSON.mime());
      exchange.sendResponseHeaders(HttpStatus.OK.code(), body.length);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    jwksServer.start();
    jwksUri = URI.create("http://127.0.0.1:" + jwksServer.getAddress().getPort() + "/jwks");
  }

  @AfterAll
  static void stopJwksEndpoint() {
    jwksServer.stop(0);
  }

  @BeforeEach
  void allowLoopbackJwks() {
    System.setProperty("jcustos.dev", "true");
  }

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    store.clear();
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  @AfterEach
  void clearLoopbackFlag() {
    System.clearProperty("jcustos.dev");
  }

  @Test
  @DisplayName("client id as audience + .tokenType(\"at+jwt\"): the ID token is refused, an at+jwt token accepted")
  void clientIdAudienceWithTokenType_refusesIdToken() throws Exception {
    install(j -> j.audience(CLIENT_ID).tokenType("at+jwt"));
    RestTokenCredentialFilter filter = new RestTokenCredentialFilter(store);

    String idToken = idToken();
    assertInstanceOf(BearerToken.class, bound(filter, idToken),
        "an ID token must not be bound as a validated access token");
    JwtValidationError error = validate(idToken);
    assertInstanceOf(JwtValidationError.ClaimInvalid.class, error);
    assertEquals("claims/typ-mismatch", ((JwtValidationError.ClaimInvalid) error).code());

    TokenCredential accepted = bound(filter, accessToken(CLIENT_ID));
    assertTrue(assertInstanceOf(OidcAccessToken.class, accepted).validated().isPresent());
  }

  @Test
  @DisplayName("API audience without tokenType: the ID token is refused by aud, and jwt/token-type-unset is reported")
  void apiAudienceWithoutTokenType_refusesIdTokenAndHints() throws Exception {
    JCustosRuntime runtime = install(j -> j.audience(API));
    RestTokenCredentialFilter filter = new RestTokenCredentialFilter(store);

    String idToken = idToken();
    assertInstanceOf(BearerToken.class, bound(filter, idToken));
    JwtValidationError error = validate(idToken);
    assertInstanceOf(JwtValidationError.ClaimInvalid.class, error);
    assertEquals("claims/audience-mismatch", ((JwtValidationError.ClaimInvalid) error).code());

    TokenCredential accepted = bound(filter, accessToken(API));
    assertTrue(assertInstanceOf(OidcAccessToken.class, accepted).validated().isPresent());
    assertTrue(runtime.warnings().stream().anyMatch(w -> "jwt/token-type-unset".equals(w.code())
        && w.severity() == Severity.INFO), runtime.warnings().toString());
  }

  @Test
  @DisplayName("the client id of a recorded .oidc(...) as audience without tokenType is jwt/audience-is-client-id")
  void recordedClientIdAsAudience_isReported() {
    JCustosRuntime runtime = baseline()
        .oidc(o -> o.issuer(ISSUER).clientId(CLIENT_ID))
        .jwt(j -> j.jwksUri(jwksUri).algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer(ISSUER).audience(CLIENT_ID))
        .install();

    assertTrue(runtime.warnings().stream().anyMatch(w ->
            "jwt/audience-is-client-id".equals(w.code()) && w.severity() == Severity.WARNING
                && w.message().contains(CLIENT_ID)),
        runtime.warnings().toString());
  }

  // ── fixtures ──

  private JCustosRuntime install(UnaryOperator<JwtBootstrap> expectations) {
    return baseline()
        .jwt(j -> expectations.apply(j.jwksUri(jwksUri)
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer(ISSUER)))
        .install();
  }

  private static RestJCustosBootstrap baseline() {
    return RestSecurity.bootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new RestJwtValidatorExpectationsBootstrapTest.NoSubjectResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class));
  }

  private static JwtValidationError validate(String token) {
    return JCustosServiceResolver.findJwtValidator().orElseThrow().validate(token)
        .fold(ok -> null, e -> e);
  }

  /** An ID token as an IdP issues it to the relying party {@value #CLIENT_ID}. */
  private static String idToken() throws Exception {
    Instant now = Instant.now();
    JWTClaimsSet claims = new JWTClaimsSet.Builder()
        .issuer(ISSUER).subject("alice").audience(CLIENT_ID)
        .claim("nonce", "n-0S6_WzA2Mj").claim("azp", CLIENT_ID)
        .claim("auth_time", now.getEpochSecond())
        .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(3600)))
        .build();
    return sign(claims, "JWT");
  }

  /** An RFC 9068 access token for {@code audience}. */
  private static String accessToken(String audience) throws Exception {
    Instant now = Instant.now();
    JWTClaimsSet claims = new JWTClaimsSet.Builder()
        .issuer(ISSUER).subject("alice").audience(audience)
        .claim("client_id", CLIENT_ID).claim("scope", "orders:read")
        .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300)))
        .build();
    return sign(claims, "at+jwt");
  }

  private static String sign(JWTClaimsSet claims, String type) throws Exception {
    SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KID)
        .type(new JOSEObjectType(type)).build(), claims);
    jwt.sign(new RSASSASigner(signingKey));
    return jwt.serialize();
  }

  private TokenCredential bound(RestTokenCredentialFilter filter, String token) {
    AtomicReference<TokenCredential> seen = new AtomicReference<>();
    filter.runWithCredential(request(token), () -> seen.set(store.current().orElseThrow()));
    return seen.get();
  }

  private static RestRequest request(String token) {
    Map<String, String> headers = Map.of("Authorization", "Bearer " + token);
    return new RestRequest() {
      @Override public String method() { return "GET"; }
      @Override public String path() { return "/api/orders"; }
      @Override public Map<String, String> headers() { return headers; }
      @Override public Map<String, String> queryParameters() { return Map.of(); }
    };
  }
}
