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
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.credential.propagation.BearerToken;
import eu.jsentinel.jcustos.credential.propagation.OidcAccessToken;
import eu.jsentinel.jcustos.credential.propagation.TokenCredential;
import eu.jsentinel.jcustos.credential.propagation.TokenCredentialStore;
import eu.jsentinel.jcustos.credential.propagation.rest.RestTokenCredentialFilter;
import eu.jsentinel.jcustos.credential.propagation.rest.ThreadLocalTokenCredentialStore;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.bootstrap.JwtBootstrap;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.internal.BootstrapState;
import eu.jsentinel.jcustos.dx.internal.JwtState;
import eu.jsentinel.jcustos.dx.internal.RecordingJwtBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.ClaimExpectations;
import eu.jsentinel.jcustos.jwt.api.ClockSkewPolicy;
import eu.jsentinel.jcustos.jwt.api.JoseLimits;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB42 (CWE-684, CWE-345): {@code .jwt(j -> j.validator(...))} used to accept issuer, audience,
 * token type, clock skew and the algorithm selection beside a pre-built validator and then drop
 * them, so STRICT started green while {@code aud} and {@code typ} went unchecked. The builder now
 * refuses that mix in either order ({@code jwt/conflicting-validator-config}), and a state that
 * reaches {@code install()} past the builder is the ERROR
 * {@code jwt/expectations-ignored-with-validator}, with the validator left uninstalled.
 *
 * <p>No mocks: the validator comes from the real {@link JwtValidatorFactory} found through
 * {@link ServiceLoader}, the keys from a JWKS endpoint on a JDK {@link HttpServer} bound to
 * {@code 127.0.0.1}, the tokens are signed with a freshly generated RSA key, and the REST
 * credential filter is the shipped one.
 *
 * <p>SL184 (CWE-613, CWE-1284) uses the same fixtures: {@code .clockSkew(...)} beyond
 * {@link JoseLimits#MAX_CLOCK_SKEW} is refused at configuration time, and even the largest
 * permitted leeway refuses a token that expired ten minutes ago.
 */
@DisplayName("RestSecurity.bootstrap().jwt(...) - a pre-built validator excludes the jwksUri expectations (SB42)")
class RestJwtValidatorExpectationsBootstrapTest {

  private static final String CONFLICT = "jwt/conflicting-validator-config";
  private static final String IGNORED = "jwt/expectations-ignored-with-validator";
  private static final String ISSUER = "https://idp.example/";
  private static final String AUDIENCE = "api.example";
  private static final String KID = "sb42-kid";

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
  @AfterEach
  void resetGlobals() {
    store.clear();
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  @BeforeEach
  void allowLoopbackJwks() {
    // the JWKS client admits plain http to a loopback host only with this flag
    System.setProperty("jcustos.dev", "true");
  }

  @AfterEach
  void clearLoopbackFlag() {
    System.clearProperty("jcustos.dev");
  }

  /**
   * A validator built the way an application builds its own: through the factory, with its own
   * expectations. It is a complete, working validator - the point of SB42 is that the bootstrap
   * must not pretend to add expectations to it.
   */
  private static JwtValidator realValidator() {
    JwtValidatorFactory factory = ServiceLoader.load(JwtValidatorFactory.class).findFirst()
        .orElseThrow(() -> new AssertionError("jCustos-jwt must register a JwtValidatorFactory"));
    ClaimExpectations own = new ClaimExpectations(Optional.of(ISSUER), Set.of(),
        true, false, false, false, ClockSkewPolicy.DEFAULT);
    return factory.create(new JwtValidatorSpec(jwksUri, AlgorithmProfile.STRICT_MODERN.toAllowList(), own));
  }

  /** Every method of the jwksUri shape, each recording one value. */
  static Stream<Arguments> jwksShapeMethods() {
    return Stream.of(
        field(".issuer(...)", j -> j.issuer(ISSUER)),
        field(".audience(...)", j -> j.audience(AUDIENCE)),
        field(".clockSkew(...)", j -> j.clockSkew(Duration.ofSeconds(10))),
        field(".tokenType(...)", j -> j.tokenType("at+jwt")),
        field(".algorithmProfile(...)", j -> j.algorithmProfile(AlgorithmProfile.STRICT_MODERN)),
        field(".algorithmAllowList(...)",
            j -> j.algorithmAllowList(AlgorithmProfile.STRICT_MODERN.toAllowList())),
        field(".jwksUri(...)", j -> j.jwksUri(jwksUri)));
  }

  private static Arguments field(String name, Consumer<JwtBootstrap> setter) {
    return Arguments.of(name, Named.of(name, setter));
  }

  private static void assertConflict(IllegalStateException refused, String field) {
    assertTrue(refused.getMessage().startsWith(CONFLICT), refused.getMessage());
    assertTrue(refused.getMessage().contains(field), field + " not named: " + refused.getMessage());
  }

  // ── 1. the builder refuses the mix, in both orders ──

  @ParameterizedTest(name = "{0} first, then .validator(...)")
  @MethodSource("jwksShapeMethods")
  @DisplayName("an expectation recorded first makes .validator(...) raise")
  void expectationThenValidator_raises(String field, Consumer<JwtBootstrap> setter) {
    JwtState state = new JwtState();
    RecordingJwtBootstrap builder = new RecordingJwtBootstrap(state);
    setter.accept(builder);
    JwtValidator validator = realValidator();

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> builder.validator(validator));

    assertConflict(refused, field);
    assertTrue(state.validator() == null, "the refused validator must not be recorded");
  }

  @ParameterizedTest(name = ".validator(...) first, then {0}")
  @MethodSource("jwksShapeMethods")
  @DisplayName(".validator(...) recorded first makes every jwksUri-shape method raise")
  void validatorThenExpectation_raises(String field, Consumer<JwtBootstrap> setter) {
    JwtState state = new JwtState();
    RecordingJwtBootstrap builder = new RecordingJwtBootstrap(state);
    builder.validator(realValidator());

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> setter.accept(builder));

    assertConflict(refused, field);
    assertTrue(state.jwksShapeSelection().isEmpty(), "the refused value must not be recorded");
  }

  // ── 2. the two documented shapes stay valid ──

  @Test
  @DisplayName("counter-check: .validator(...) alone and the full jwksUri shape are accepted")
  void documentedShapes_areAccepted() {
    assertDoesNotThrow(() -> new RecordingJwtBootstrap(new JwtState()).validator(realValidator()));
    assertDoesNotThrow(() -> new RecordingJwtBootstrap(new JwtState())
        .jwksUri(jwksUri)
        .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
        .issuer(ISSUER)
        .audience(AUDIENCE)
        .tokenType("at+jwt")
        .clockSkew(Duration.ofSeconds(10)));
  }

  // ── 3. the second line: a state written past the builder ──

  @Test
  @DisplayName("STRICT boots with .validator(...) alone and installs it")
  void strict_validatorAlone_boots() {
    JwtValidator validator = realValidator();
    JCustosRuntime runtime = strictBaseline().jwt(j -> j.validator(validator)).install();

    assertSame(validator, JCustosServiceResolver.findJwtValidator().orElseThrow());
    assertTrue(runtime.warnings().stream().noneMatch(w -> IGNORED.equals(w.code())), runtime.warnings().toString());
  }

  @Test
  @DisplayName("STRICT refuses to boot when validator and audience were written into the state directly")
  void strict_stateWrittenPastBuilder_refusesToBoot() throws Exception {
    RestJCustosBootstrap bootstrap = strictBaseline();
    JwtState jwt = bootstrapState(bootstrap).jwtState();
    jwt.validator(realValidator());
    jwt.addAudiences(AUDIENCE);
    bootstrapState(bootstrap).markJwtConfigured();

    JCustosBootstrapException failure = assertThrows(JCustosBootstrapException.class, bootstrap::install);

    assertTrue(failure.warnings().stream().anyMatch(w -> IGNORED.equals(w.code())
            && w.severity() == Severity.ERROR && w.message().contains(".audience(...)")),
        failure.warnings().toString());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(),
        "a validator whose expectations would be dropped must not be installed");
  }

  // ── 4. reference: the documented jwksUri shape enforces aud and typ end to end ──

  @Test
  @DisplayName("the jwksUri shape enforces aud and typ behind RestTokenCredentialFilter")
  void jwksUriShape_enforcesAudienceAndType() throws Exception {
    baseline(JCustosBootstrapMode.DEVELOPMENT)
        .jwt(j -> j.jwksUri(jwksUri)
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .tokenType("at+jwt"))
        .install();
    RestTokenCredentialFilter filter = new RestTokenCredentialFilter(store);

    TokenCredential accepted = bound(filter, token(AUDIENCE, "at+jwt"));
    assertTrue(assertInstanceOf(OidcAccessToken.class, accepted).validated().isPresent(),
        "a token for this API with typ at+jwt is validated");

    assertInstanceOf(BearerToken.class, bound(filter, token("other-api", "at+jwt")),
        "aud=other-api must not pass the installed validator");
    assertInstanceOf(BearerToken.class, bound(filter, token(AUDIENCE, null)),
        "a token without typ must not pass the installed validator");
  }

  // ── 5. the proof of concept, case D ──

  @Test
  @DisplayName("PoC case D: STRICT + .jwt(validator, issuer, audience, tokenType, clockSkew) raises")
  void pocCaseD_raises() {
    JwtValidator validator = realValidator();
    RestJCustosBootstrap bootstrap = strictBaseline();

    IllegalStateException refused = assertThrows(IllegalStateException.class, () ->
        bootstrap.jwt(j -> j.validator(validator)
            .issuer(ISSUER).audience(AUDIENCE).tokenType("at+jwt").clockSkew(Duration.ofSeconds(5))));

    assertConflict(refused, ".issuer(...)");
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty());
  }

  // ── 6. SL184: the clock-skew leeway is bounded ──

  @Test
  @DisplayName("SL184: STRICT with .clockSkew(12 hours) is refused at configuration time")
  void strict_excessiveClockSkew_isRefused() {
    RestJCustosBootstrap bootstrap = strictBaseline();

    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () ->
        bootstrap.jwt(j -> j.jwksUri(jwksUri).algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer(ISSUER).audience(AUDIENCE).clockSkew(Duration.ofHours(12))));

    assertTrue(refused.getMessage().contains("at most"), refused.getMessage());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(),
        "no validator may be installed with an excessive leeway");
  }

  @Test
  @DisplayName("SL184: .clockSkew(30 seconds) installs the validator")
  void ordinaryClockSkew_installs() {
    // DEVELOPMENT: STRICT refuses the plain-http loopback JWKS of this fixture; the bound itself
    // is checked at configuration time, in every mode (see the test above)
    baseline(JCustosBootstrapMode.DEVELOPMENT)
        .jwt(j -> j.jwksUri(jwksUri).algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer(ISSUER).audience(AUDIENCE).clockSkew(Duration.ofSeconds(30)))
        .install();

    assertTrue(JCustosServiceResolver.findJwtValidator().isPresent());
    assertDoesNotThrow(() -> new RecordingJwtBootstrap(new JwtState())
        .clockSkew(JoseLimits.MAX_CLOCK_SKEW));
  }

  @Test
  @DisplayName("SL184: with the largest leeway a token expired ten minutes ago is refused")
  void largestLeeway_refusesTokenExpiredTenMinutesAgo() throws Exception {
    JwtValidatorFactory factory = ServiceLoader.load(JwtValidatorFactory.class).findFirst()
        .orElseThrow();
    JwtValidator validator = factory.create(new JwtValidatorSpec(jwksUri,
        AlgorithmProfile.STRICT_MODERN.toAllowList(),
        new ClaimExpectations(Optional.of(ISSUER), Set.of(AUDIENCE), true, false, false, false,
            new ClockSkewPolicy(JoseLimits.MAX_CLOCK_SKEW))));
    Instant now = Instant.now();
    JWTClaimsSet claims = new JWTClaimsSet.Builder()
        .issuer(ISSUER).subject("alice").audience(AUDIENCE)
        .issueTime(Date.from(now.minus(Duration.ofMinutes(20))))
        .expirationTime(Date.from(now.minus(Duration.ofMinutes(10))))
        .build();
    SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KID).build(),
        claims);
    jwt.sign(new RSASSASigner(signingKey));

    JwtValidationError error = validator.validate(jwt.serialize()).fold(ok -> null, e -> e);

    assertInstanceOf(JwtValidationError.Expired.class, error);
  }

  // ── fixtures ──

  private RestJCustosBootstrap strictBaseline() {
    return baseline(JCustosBootstrapMode.STRICT);
  }

  private RestJCustosBootstrap baseline(JCustosBootstrapMode mode) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new NoSubjectResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class));
  }

  /**
   * Reaches the recorded state past {@link RecordingJwtBootstrap}, as a foreign
   * {@code JwtBootstrap} implementation or code with access to {@link JwtState} could.
   */
  private static BootstrapState bootstrapState(RestJCustosBootstrap bootstrap) throws Exception {
    Field field = AbstractJCustosBootstrap.class.getDeclaredField("state");
    field.setAccessible(true);
    return (BootstrapState) field.get(bootstrap);
  }

  private static String token(String audience, String type) throws Exception {
    Instant now = Instant.now();
    JWTClaimsSet claims = new JWTClaimsSet.Builder()
        .issuer(ISSUER).subject("alice").audience(audience)
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plusSeconds(300)))
        .build();
    JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KID);
    if (type != null) {
      header.type(new JOSEObjectType(type));
    }
    SignedJWT jwt = new SignedJWT(header.build(), claims);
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

  /** A resolver without a subject; a class, since a lambda resolver is reported as session-lifetime-inert. */
  static final class NoSubjectResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.empty();
    }

    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      return Optional.empty();
    }
  }
}
