package eu.jsentinel.jcustos.dx.bootstrap;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.internal.JwtState;
import eu.jsentinel.jcustos.dx.internal.RecordingJwtBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.JwtValidationError;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.ValidatedJwt;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.time.Duration;
import java.util.List;
import java.util.Locale;

import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName(".jwt(...) sub-builder recording + apply wiring")
class JwtBootstrapTest {

  private static final JwtValidator NOOP_VALIDATOR = compactJwt ->
      Result.failure(new JwtValidationError.MalformedJwt("noop"));

  /** Test-only bootstrap exposing the protected apply pass. */
  static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {
    List<JCustosBootstrapWarning> applyJwt() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyJwtConfiguration(services, warnings);
      return warnings;
    }

    List<RegisteredJCustosService> applyJwtServices() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      applyJwtConfiguration(services, new ArrayList<>());
      return services;
    }

    /** SB42: writes past RecordingJwtBootstrap, as a foreign JwtBootstrap could. */
    TestBootstrap writeStateDirectly(java.util.function.Consumer<JwtState> writer) {
      writer.accept(state.jwtState());
      state.markJwtConfigured();
      return this;
    }
  }

  @AfterEach
  void reset() {
    JCustosServiceResolver.setJwtValidator(null);
  }

  private static boolean hasError(List<JCustosBootstrapWarning> warnings, String code) {
    return warnings.stream().anyMatch(w ->
        w.code().equals(code) && w.severity() == Severity.ERROR);
  }

  private static boolean hasInfo(List<JCustosBootstrapWarning> warnings, String code) {
    return warnings.stream().anyMatch(w ->
        w.code().equals(code) && w.severity() == Severity.INFO);
  }

  @Test
  @DisplayName("an explicit .validator(...) is installed into the resolver")
  void explicitValidatorInstalled() {
    new TestBootstrap().jwt(j -> j.validator(NOOP_VALIDATOR)).applyJwt();
    assertSame(NOOP_VALIDATOR, JCustosServiceResolver.findJwtValidator().orElseThrow());
  }

  @Test
  @DisplayName(".validator(...) and .jwksUri(...) together raise at config time")
  void conflictingValidatorConfigRaises() {
    assertThrows(IllegalStateException.class, () ->
        new TestBootstrap().jwt(j -> j.validator(NOOP_VALIDATOR)
            .jwksUri(URI.create("https://idp.example/jwks"))));
  }

  @Test
  @DisplayName(".algorithmProfile(...) and .algorithmAllowList(...) together raise at config time")
  void conflictingAlgorithmConfigRaises() {
    JwtState state = new JwtState();
    RecordingJwtBootstrap b = new RecordingJwtBootstrap(state);
    b.algorithmProfile(AlgorithmProfile.STRICT_MODERN);
    assertThrows(IllegalStateException.class, () ->
        b.algorithmAllowList(AlgorithmProfile.STRICT_MODERN.toAllowList()));
  }

  @Test
  @DisplayName(".jwksUri(...) without a profile or allow-list is a STRICT-class error")
  void jwksUriWithoutAllowListIsError() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))).applyJwt();
    assertTrue(hasError(warnings, "jwt/no-algorithm-allow-list"));
  }

  @Test
  @DisplayName("neither .validator(...) nor .jwksUri(...) is a STRICT-class error")
  void missingJwksUriOrValidatorIsError() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.issuer("https://idp.example/")).applyJwt();
    assertTrue(hasError(warnings, "jwt/missing-jwks-uri-or-validator"));
  }

  @Test
  @DisplayName("JS-SEC-005: .jwt(...) without .audience(...) emits the claims/audience-empty INFO")
  void audienceEmptyEmitsInfo() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmAllowList(AlgorithmProfile.STRICT_MODERN.toAllowList())
            .issuer("https://idp.example/"))
        .applyJwt();
    assertTrue(hasInfo(warnings, "claims/audience-empty"));
  }

  @Test
  @DisplayName("JS-SEC-005: .jwt(...) with an .audience(...) does not emit claims/audience-empty")
  void audienceSetSuppressesInfo() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmAllowList(AlgorithmProfile.STRICT_MODERN.toAllowList())
            .issuer("https://idp.example/")
            .audience("api.example"))
        .applyJwt();
    assertFalse(hasInfo(warnings, "claims/audience-empty"));
  }

  // ── SC101: the audience remedy and the typ hint ──

  @Test
  @DisplayName("SC101: the remedy of claims/audience-empty names the API, not the OIDC client id")
  void audienceEmptyRemedyDoesNotRecommendClientId() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmAllowList(AlgorithmProfile.STRICT_MODERN.toAllowList())
            .issuer("https://idp.example/"))
        .applyJwt();
    JCustosBootstrapWarning finding = warnings.stream()
        .filter(w -> w.code().equals("claims/audience-empty")).findFirst().orElseThrow();
    assertEquals(AbstractJCustosBootstrap.AUDIENCE_EMPTY_REMEDY, finding.suggestedFix());
    assertFalse(finding.suggestedFix().contains("<your-client-id>"), finding.suggestedFix());
    assertTrue(finding.suggestedFix().contains("not the OIDC client id"), finding.suggestedFix());
  }

  @Test
  @DisplayName("SC101: .jwt(...) without .tokenType(...) emits the jwt/token-type-unset INFO")
  void tokenTypeUnsetEmitsInfo() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmAllowList(AlgorithmProfile.STRICT_MODERN.toAllowList())
            .issuer("https://idp.example/")
            .audience("api.example"))
        .applyJwt();
    JCustosBootstrapWarning finding = warnings.stream()
        .filter(w -> w.code().equals("jwt/token-type-unset")).findFirst().orElseThrow();
    assertEquals(Severity.INFO, finding.severity());
    assertEquals(AbstractJCustosBootstrap.TOKEN_TYPE_UNSET_REMEDY, finding.suggestedFix());
    assertFalse(warnings.stream().anyMatch(w -> w.code().equals("jwt/audience-is-client-id")),
        warnings.toString());
  }

  @Test
  @DisplayName("SC101: .tokenType(\"at+jwt\") suppresses jwt/token-type-unset")
  void tokenTypeSetSuppressesInfo() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmAllowList(AlgorithmProfile.STRICT_MODERN.toAllowList())
            .issuer("https://idp.example/")
            .audience("api.example")
            .tokenType("at+jwt"))
        .applyJwt();
    assertFalse(warnings.stream().anyMatch(w -> w.code().startsWith("jwt/token-type")),
        warnings.toString());
  }

  @Test
  @DisplayName("SC101: an audience equal to the recorded OIDC client id without tokenType warns, ERROR in STRICT")
  void audienceEqualToOidcClientIdWarns() {
    for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
      List<JCustosBootstrapWarning> warnings = new TestBootstrap()
          .mode(mode)
          .oidc(o -> o.issuer("https://idp.example/").clientId("my-rp-client"))
          .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
              .issuer("https://idp.example/")
              .audience("my-rp-client"))
          .applyJwt();
      Severity expected = mode == JCustosBootstrapMode.STRICT ? Severity.ERROR : Severity.WARNING;
      JCustosBootstrapWarning finding = warnings.stream()
          .filter(w -> w.code().equals("jwt/audience-is-client-id")).findFirst()
          .orElseThrow(() -> new AssertionError(mode + ": " + warnings));
      assertEquals(expected, finding.severity(), mode.toString());
      assertTrue(finding.message().contains("my-rp-client"), finding.message());
      assertEquals(AbstractJCustosBootstrap.AUDIENCE_IS_CLIENT_ID_REMEDY, finding.suggestedFix());
      assertFalse(warnings.stream().anyMatch(w -> w.code().equals("jwt/token-type-unset")),
          "the WARNING replaces the INFO: " + warnings);
    }
  }

  @Test
  @DisplayName("SC101: an audience equal to the recorded OAuth2 client id is reported as well")
  void audienceEqualToOAuth2ClientIdWarns() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .oauth2(o -> o.clientId("my-client"))
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer("https://idp.example/")
            .audience("api.example", "my-client"))
        .applyJwt();
    assertTrue(warnings.stream().anyMatch(w -> w.code().equals("jwt/audience-is-client-id")),
        warnings.toString());
  }

  @Test
  @DisplayName("SC101: the client id as audience with .tokenType(\"at+jwt\"), or an API audience, is no such finding")
  void clientIdAudienceWithTokenTypeOrApiAudienceIsNoFinding() {
    List<JCustosBootstrapWarning> withTokenType = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp.example/").clientId("my-rp-client"))
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer("https://idp.example/")
            .audience("my-rp-client")
            .tokenType("at+jwt"))
        .applyJwt();
    assertFalse(withTokenType.stream().anyMatch(w -> w.code().equals("jwt/audience-is-client-id")),
        withTokenType.toString());
    List<JCustosBootstrapWarning> apiAudience = new TestBootstrap()
        .oidc(o -> o.issuer("https://idp.example/").clientId("my-rp-client"))
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
            .issuer("https://idp.example/")
            .audience("api.example"))
        .applyJwt();
    assertFalse(apiAudience.stream().anyMatch(w -> w.code().equals("jwt/audience-is-client-id")),
        apiAudience.toString());
    assertTrue(hasInfo(apiAudience, "jwt/token-type-unset"), apiAudience.toString());
  }

  @Test
  @DisplayName("SC101-D2: .tokenType(\"JWT\") keeps no ID token out and counts as unset")
  void genericJwtTokenTypeCountsAsUnset() {
    for (String generic : List.of("JWT", "jwt", "application/JWT", " application/jwt ")) {
      List<JCustosBootstrapWarning> clientIdAudience = new TestBootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .oidc(o -> o.issuer("https://idp.example/").clientId("my-rp-client"))
          .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
              .issuer("https://idp.example/")
              .audience("my-rp-client")
              .tokenType(generic))
          .applyJwt();
      JCustosBootstrapWarning finding = clientIdAudience.stream()
          .filter(w -> w.code().equals("jwt/audience-is-client-id")).findFirst()
          .orElseThrow(() -> new AssertionError(generic + ": " + clientIdAudience));
      assertEquals(Severity.ERROR, finding.severity(), generic);
      assertTrue(finding.message().contains("which ID tokens carry as well"), finding.message());

      List<JCustosBootstrapWarning> apiAudience = new TestBootstrap()
          .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
              .issuer("https://idp.example/")
              .audience("api.example")
              .tokenType(generic))
          .applyJwt();
      assertTrue(hasInfo(apiAudience, "jwt/token-type-unset"), generic + ": " + apiAudience);
    }
  }

  @Test
  @DisplayName("SC101-D2: a specific token type other than JWT still suppresses both findings")
  void specificTokenTypeSuppressesFindings() {
    for (String specific : List.of("at+jwt", "application/at+jwt", "AT+JWT")) {
      List<JCustosBootstrapWarning> warnings = new TestBootstrap()
          .mode(JCustosBootstrapMode.STRICT)
          .oidc(o -> o.issuer("https://idp.example/").clientId("my-rp-client"))
          .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
              .issuer("https://idp.example/")
              .audience("my-rp-client")
              .tokenType(specific))
          .applyJwt();
      assertFalse(warnings.stream().anyMatch(w -> w.code().equals("jwt/audience-is-client-id")
          || w.code().equals("jwt/token-type-unset")), specific + ": " + warnings);
    }
  }

  @Test
  @DisplayName("a non-https JWKS URI is a STRICT-class error in STRICT mode")
  void nonHttpsJwksUriIsErrorInStrict() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .jwt(j -> j.jwksUri(URI.create("http://idp.example/jwks"))
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN))
        .applyJwt();
    assertTrue(hasError(warnings, "jwks/uri-not-https"));
  }

  @Test
  @DisplayName("F4: .tokenType(...) is recorded into the JWT state and flows to ClaimExpectations")
  void tokenTypeRecorded() {
    JwtState state = new JwtState();
    new RecordingJwtBootstrap(state).tokenType("at+jwt");
    assertEquals("at+jwt", state.tokenType());
    assertTrue(state.hasAnySelection(),
        "recording a tokenType must mark the .jwt(...) sub-builder as non-empty");
  }

  @Test
  @DisplayName("R11: a non-https JWKS URI is also an ERROR in PRODUCTION mode (was WARNING)")
  void nonHttpsJwksUriIsErrorInProduction() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .jwt(j -> j.jwksUri(URI.create("http://idp.example/jwks"))
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN))
        .applyJwt();
    assertTrue(hasError(warnings, "jwks/uri-not-https"),
        "PRODUCTION must reject a cleartext JWKS trust root, not merely warn");
  }

  @Test
  @DisplayName("R11/ER31: loopback http is NOT an error in DEVELOPMENT when -Djcustos.dev=true is set")
  void nonHttpsJwksUriIsNotErrorInDevelopment() {
    System.setProperty("jcustos.dev", "true");
    try {
      List<JCustosBootstrapWarning> warnings = new TestBootstrap()
          .mode(JCustosBootstrapMode.DEVELOPMENT)
          .jwt(j -> j.jwksUri(URI.create("http://localhost/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN))
          .applyJwt();
      assertFalse(hasError(warnings, "jwks/uri-not-https"),
          "DEVELOPMENT keeps loopback http at INFO with the dev flag, as the JWKS client does");
    } finally {
      System.clearProperty("jcustos.dev");
    }
  }

  @Test
  @DisplayName("ER31: loopback http without -Djcustos.dev=true is an ERROR in DEVELOPMENT, not an exception")
  void loopbackJwksWithoutDevFlagIsErrorInDevelopment() {
    System.clearProperty("jcustos.dev");
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .jwt(j -> j.jwksUri(URI.create("http://localhost/jwks"))
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN))
        .applyJwt();
    assertTrue(hasError(warnings, "jwks/uri-not-https"),
        "the JWKS client refuses loopback http without the flag; the bootstrap must say so");
  }

  @Test
  @DisplayName("ER31: http to a non-loopback host is an ERROR in DEVELOPMENT even with the dev flag")
  void remoteHttpJwksIsErrorInDevelopment() {
    System.setProperty("jcustos.dev", "true");
    try {
      List<JCustosBootstrapWarning> warnings = new TestBootstrap()
          .mode(JCustosBootstrapMode.DEVELOPMENT)
          .jwt(j -> j.jwksUri(URI.create("http://idp.example/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN))
          .applyJwt();
      assertTrue(hasError(warnings, "jwks/uri-not-https"),
          "the dev flag never admits cleartext to a remote JWKS");
    } finally {
      System.clearProperty("jcustos.dev");
    }
  }

  @Test
  @DisplayName("RF28: an https JWKS URI without a host is an ERROR, not an exception out of the validator factory")
  void hostlessHttpsJwksUriIsError() {
    for (String uri : List.of("https:///jwks", "https:jwks")) {
      for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
        List<JCustosBootstrapWarning> warnings = new TestBootstrap()
            .mode(mode)
            .jwt(j -> j.jwksUri(URI.create(uri))
                .algorithmProfile(AlgorithmProfile.STRICT_MODERN).issuer("https://idp.example/"))
            .applyJwt();
        assertTrue(hasError(warnings, "jwks/uri-not-https"), uri + " in " + mode + ": " + warnings);
        assertFalse(warnings.stream().anyMatch(w -> w.code().equals("jwt/factory-missing")),
            "the validator must not be built for a URI the JWKS client refuses: " + warnings);
        JCustosBootstrapWarning finding = warnings.stream()
            .filter(w -> w.code().equals("jwks/uri-not-https")).findFirst().orElseThrow();
        assertTrue(finding.message().contains("the endpoint must use https://"), finding.message());
      }
    }
  }

  @Test
  @DisplayName("RF28: https to a loopback host is no finding with or without the flag")
  void httpsLoopbackJwksUriIsNoFinding() {
    System.setProperty("jcustos.dev", "true");
    try {
      List<JCustosBootstrapWarning> warnings = new TestBootstrap()
          .mode(JCustosBootstrapMode.PRODUCTION)
          .jwt(j -> j.jwksUri(URI.create("https://localhost:8443/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN).issuer("https://idp.example/"))
          .applyJwt();
      assertFalse(warnings.stream().anyMatch(w -> w.code().equals("jwks/uri-not-https")),
          "the flag must not turn a real https endpoint into a development-only one: " + warnings);
    } finally {
      System.clearProperty("jcustos.dev");
    }
  }

  @Test
  @DisplayName("RF28: loopback http with the flag is an INFO in DEVELOPMENT only, an ERROR in every other mode (SL120)")
  void loopbackHttpJwksUriWithFlagByMode() {
    System.setProperty("jcustos.dev", "true");
    try {
      for (JCustosBootstrapMode mode : JCustosBootstrapMode.values()) {
        List<JCustosBootstrapWarning> warnings = new TestBootstrap()
            .mode(mode)
            .jwt(j -> j.jwksUri(URI.create("http://127.0.0.1:8080/jwks"))
                .algorithmProfile(AlgorithmProfile.STRICT_MODERN).issuer("https://idp.example/"))
            .applyJwt();
        // SL120: COMMUNITY_DEFAULTS no longer honours the development switch
        Severity expected = mode == JCustosBootstrapMode.DEVELOPMENT
            ? Severity.INFO : Severity.ERROR;
        assertTrue(warnings.stream().anyMatch(w -> w.code().equals("jwks/uri-not-https")
            && w.severity() == expected), mode + ": " + warnings);
      }
    } finally {
      System.clearProperty("jcustos.dev");
    }
  }

  @Test
  @DisplayName("the jwksUri path needs a JwtValidatorFactory — absent in dx itself (Nimbus-free)")
  void factoryMissingWhenJwtModuleAbsent() {
    // jCustos-dx does not depend on jCustos-jwt, so no factory is on the
    // classpath here — proving the DX layer stays JOSE-free.
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmProfile(AlgorithmProfile.STRICT_MODERN).issuer("https://idp.example/"))
        .applyJwt();
    assertTrue(hasError(warnings, "jwt/factory-missing"));
  }

  @Test
  @DisplayName("SC076: two JwtValidatorFactory implementations are jwt/factory-ambiguous; none is chosen")
  void twoFactoriesAreAmbiguous() throws IOException {
    CountingJwtValidatorFactory.CREATED.set(0);
    List<JCustosBootstrapWarning> warnings = withFactories(
        CountingJwtValidatorFactory.class.getName(),
        CountingJwtValidatorFactory.Second.class.getName());

    JCustosBootstrapWarning ambiguous = warnings.stream()
        .filter(w -> w.code().equals("jwt/factory-ambiguous")).findFirst().orElseThrow();
    assertEquals(Severity.ERROR, ambiguous.severity());
    assertTrue(ambiguous.message().contains(CountingJwtValidatorFactory.class.getName()),
        ambiguous.message());
    assertTrue(ambiguous.message().contains(CountingJwtValidatorFactory.Second.class.getName()),
        ambiguous.message());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(), "no validator installed");
    assertEquals(0, CountingJwtValidatorFactory.CREATED.get(), "no factory was asked");
  }

  @Test
  @DisplayName("SC076: one factory, registered twice, is not ambiguous and builds the validator")
  void oneFactoryIsUsed() throws IOException {
    CountingJwtValidatorFactory.CREATED.set(0);
    List<JCustosBootstrapWarning> warnings = withFactories(
        CountingJwtValidatorFactory.class.getName(), CountingJwtValidatorFactory.class.getName());

    assertFalse(warnings.stream().anyMatch(w -> w.code().startsWith("jwt/factory-")), warnings.toString());
    assertTrue(JCustosServiceResolver.findJwtValidator().isPresent());
    assertEquals(1, CountingJwtValidatorFactory.CREATED.get());
  }

  @Test
  @DisplayName("SC100: a JwtValidatorFactory registration that cannot be loaded is an ERROR, not a ServiceConfigurationError")
  void unloadableFactoryIsError() throws IOException {
    List<JCustosBootstrapWarning> warnings = withFactories("does.not.Exist");

    JCustosBootstrapWarning unloadable = warnings.stream()
        .filter(w -> w.code().equals("jwt/factory-unloadable")).findFirst()
        .orElseThrow(() -> new AssertionError(warnings.toString()));
    assertEquals(Severity.ERROR, unloadable.severity());
    assertTrue(unloadable.message().contains("does.not.Exist"), unloadable.message());
    assertFalse(warnings.stream().anyMatch(w -> w.code().equals("jwt/factory-missing")),
        warnings.toString());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(), "no validator installed");
  }

  @Test
  @DisplayName("SC100: a factory whose constructor fails is jwt/factory-unloadable, not an Error out of the bootstrap")
  void failingFactoryConstructorIsError() throws IOException {
    List<JCustosBootstrapWarning> warnings =
        withFactories(CountingJwtValidatorFactory.Failing.class.getName());

    assertTrue(hasError(warnings, "jwt/factory-unloadable"), warnings.toString());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(), "no validator installed");
  }

  @Test
  @DisplayName("SC100: a registered factory whose superclass is missing is jwt/factory-unloadable, not a NoClassDefFoundError")
  void factoryWithMissingSuperclassIsError(@TempDir Path dir) throws IOException {
    Path classes = compileBrokenFactories(dir);
    List<JCustosBootstrapWarning> warnings = assertDoesNotThrow(
        () -> withFactoriesIn(classes, "sc100.BaseLessFactory"),
        "a LinkageError must not escape the bootstrap past the ER46 rollback");

    JCustosBootstrapWarning unloadable = warnings.stream()
        .filter(w -> w.code().equals("jwt/factory-unloadable")).findFirst()
        .orElseThrow(() -> new AssertionError(warnings.toString()));
    assertEquals(Severity.ERROR, unloadable.severity());
    assertTrue(unloadable.message().contains("NoClassDefFoundError"), unloadable.message());
    assertTrue(unloadable.message().contains("MissingBase"), unloadable.message());
    assertFalse(warnings.stream().anyMatch(w -> w.code().equals("jwt/factory-missing")),
        warnings.toString());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(), "no validator installed");
  }

  @Test
  @DisplayName("SC100: a factory that cannot build the validator for a missing class is jwt/factory-unloadable")
  void factoryWithMissingDependencyInCreateIsError(@TempDir Path dir) throws IOException {
    Path classes = compileBrokenFactories(dir);
    List<JCustosBootstrapWarning> warnings = assertDoesNotThrow(
        () -> withFactoriesIn(classes, "sc100.HelperLessFactory"),
        "a LinkageError out of create(...) must not escape the bootstrap");

    JCustosBootstrapWarning unloadable = warnings.stream()
        .filter(w -> w.code().equals("jwt/factory-unloadable")).findFirst()
        .orElseThrow(() -> new AssertionError(warnings.toString()));
    assertEquals(Severity.ERROR, unloadable.severity());
    assertTrue(unloadable.message().contains("sc100.HelperLessFactory"), unloadable.message());
    assertTrue(unloadable.message().contains("MissingHelper"), unloadable.message());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(), "no validator installed");
  }

  /**
   * SC100: compiles two real factories with the system compiler and deletes a class each of
   * them needs - the superclass of {@code sc100.BaseLessFactory} and the helper that
   * {@code sc100.HelperLessFactory.create(...)} calls - as a stale entry in a shaded jar or
   * jCustos-jwt without its JOSE library leaves them.
   */
  private static Path compileBrokenFactories(Path dir) throws IOException {
    Path sources = Files.createDirectories(dir.resolve("src/sc100"));
    Path classes = Files.createDirectories(dir.resolve("classes"));
    String api = "import eu.jsentinel.jcustos.jwt.api.JwtValidator;\n"
        + "import eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory;\n"
        + "import eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec;\n";
    Files.writeString(sources.resolve("MissingBase.java"),
        "package sc100;\npublic abstract class MissingBase {}\n", StandardCharsets.UTF_8);
    Files.writeString(sources.resolve("BaseLessFactory.java"),
        "package sc100;\n" + api
            + "public class BaseLessFactory extends MissingBase implements JwtValidatorFactory {\n"
            + "  public JwtValidator create(JwtValidatorSpec spec) {\n"
            + "    throw new UnsupportedOperationException();\n  }\n}\n",
        StandardCharsets.UTF_8);
    Files.writeString(sources.resolve("MissingHelper.java"),
        "package sc100;\n" + api
            + "final class MissingHelper {\n"
            + "  static JwtValidator build() { throw new UnsupportedOperationException(); }\n}\n",
        StandardCharsets.UTF_8);
    Files.writeString(sources.resolve("HelperLessFactory.java"),
        "package sc100;\n" + api
            + "public class HelperLessFactory implements JwtValidatorFactory {\n"
            + "  public JwtValidator create(JwtValidatorSpec spec) {\n"
            + "    return MissingHelper.build();\n  }\n}\n",
        StandardCharsets.UTF_8);

    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
    String classPath = System.getProperty("java.class.path") + java.io.File.pathSeparator
        + Path.of(URI.create(eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory.class
            .getProtectionDomain().getCodeSource().getLocation().toString()));
    try (StandardJavaFileManager files =
             compiler.getStandardFileManager(diagnostics, Locale.ROOT, StandardCharsets.UTF_8);
         java.util.stream.Stream<Path> listed = Files.list(sources)) {
      boolean compiled = compiler.getTask(null, files, diagnostics,
          List.of("-classpath", classPath, "-d", classes.toString(), "-proc:none"), null,
          files.getJavaFileObjectsFromPaths(listed.toList())).call();
      assertTrue(compiled, diagnostics.getDiagnostics().toString());
    }
    Files.delete(classes.resolve("sc100/MissingBase.class"));
    Files.delete(classes.resolve("sc100/MissingHelper.class"));
    return classes;
  }

  @Test
  @DisplayName("SC100: the factory that built the validator is listed in the services")
  void usedFactoryIsListed() throws IOException {
    Path dir = serviceDirectory(CountingJwtValidatorFactory.class.getName());
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[]{dir.toUri().toURL()},
        JwtBootstrapTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      List<RegisteredJCustosService> services = new TestBootstrap()
          .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN).issuer("https://idp.example/"))
          .applyJwtServices();
      assertTrue(services.stream().anyMatch(s ->
              s.impl() == CountingJwtValidatorFactory.class),
          services.toString());
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  @Test
  @DisplayName("SC176: the FIPS profile asks the factory for a JWKS client pinned to TLS 1.3; other profiles do not")
  void fipsProfilePinsTheJwksTransport() throws IOException {
    assertTrue(specFor(AlgorithmProfile.FIPS_140_3).tls13Only(),
        "FIPS_140_3 admits TLS 1.3 only for the JWKS endpoint");
    assertFalse(specFor(AlgorithmProfile.STRICT_MODERN).tls13Only(),
        "the other profiles keep the JDK default protocols");
  }

  /** The spec the bootstrap hands to the single registered factory for {@code profile}. */
  private static eu.jsentinel.jcustos.jwt.api.JwtValidatorSpec specFor(AlgorithmProfile profile)
      throws IOException {
    CountingJwtValidatorFactory.LAST_SPEC.set(null);
    Path dir = serviceDirectory(CountingJwtValidatorFactory.class.getName());
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[]{dir.toUri().toURL()},
        JwtBootstrapTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      new TestBootstrap()
          .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
              .algorithmProfile(profile).issuer("https://idp.example/"))
          .applyJwt();
    } finally {
      thread.setContextClassLoader(previous);
    }
    return java.util.Objects.requireNonNull(CountingJwtValidatorFactory.LAST_SPEC.get(),
        "the factory was not asked");
  }

  /** Writes a {@code META-INF/services} file for {@code providers} into a fresh directory. */
  private static Path serviceDirectory(String... providers) throws IOException {
    return serviceDirectoryIn(Files.createTempDirectory("sc076-factories"), providers);
  }

  /** Writes a {@code META-INF/services} file for {@code providers} into {@code dir}. */
  private static Path serviceDirectoryIn(Path dir, String... providers) throws IOException {
    Path file = dir.resolve("META-INF/services/eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory");
    Files.createDirectories(file.getParent());
    Files.writeString(file, String.join("\n", providers) + "\n", StandardCharsets.UTF_8);
    return dir;
  }

  /** Applies a jwksUri configuration with {@code providers} visible to the ServiceLoader. */
  private static List<JCustosBootstrapWarning> withFactories(String... providers)
      throws IOException {
    return withFactoriesIn(Files.createTempDirectory("sc076-factories"), providers);
  }

  /**
   * Applies a jwksUri configuration with {@code providers} registered in {@code dir}, which is
   * put on the thread context class loader together with any classes it holds.
   */
  private static List<JCustosBootstrapWarning> withFactoriesIn(Path classes, String... providers)
      throws IOException {
    Path dir = serviceDirectoryIn(classes, providers);
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[]{dir.toUri().toURL()},
        JwtBootstrapTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return new TestBootstrap()
          .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
              .algorithmProfile(AlgorithmProfile.STRICT_MODERN).issuer("https://idp.example/"))
          .applyJwt();
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  @Test
  @DisplayName("the CUSTOM profile without an explicit allow-list fails gracefully, not by exception (RF02)")
  void customProfileFailsGracefully() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .jwt(j -> j.jwksUri(URI.create("https://idp.example/jwks"))
            .algorithmProfile(AlgorithmProfile.CUSTOM))
        .applyJwt();
    assertTrue(hasError(warnings, "jwt/custom-profile-needs-allow-list"));
  }

  // ── SB42: .validator(...) beside the .jwksUri(...) shape ──

  @Test
  @DisplayName("SB42: a second .jwt(...) call cannot add an expectation to an earlier .validator(...)")
  void secondJwtCallCannotAddExpectationToValidator() {
    TestBootstrap bootstrap = new TestBootstrap().jwt(j -> j.validator(NOOP_VALIDATOR));
    IllegalStateException refused = assertThrows(IllegalStateException.class, () ->
        bootstrap.jwt(j -> j.audience("api.example")));
    assertTrue(refused.getMessage().startsWith("jwt/conflicting-validator-config"),
        refused.getMessage());
    assertTrue(refused.getMessage().contains(".audience(...)"), refused.getMessage());
  }

  @Test
  @DisplayName("SB42: .validator(...) names every expectation recorded before it")
  void validatorNamesAllRecordedExpectations() {
    JwtState state = new JwtState();
    RecordingJwtBootstrap b = new RecordingJwtBootstrap(state);
    b.issuer("https://idp.example/").audience("api.example").tokenType("at+jwt")
        .clockSkew(Duration.ofSeconds(10));
    IllegalStateException refused = assertThrows(IllegalStateException.class, () ->
        b.validator(NOOP_VALIDATOR));
    for (String field : List.of(".issuer(...)", ".audience(...)", ".tokenType(...)",
        ".clockSkew(...)")) {
      assertTrue(refused.getMessage().contains(field), field + " missing: " + refused.getMessage());
    }
    assertNull(state.validator(), "the refused validator must not be recorded");
  }

  @Test
  @DisplayName("SB42: a state with validator and audience written past the builder is an ERROR and installs nothing")
  void stateWrittenPastBuilderIsErrorAndInstallsNothing() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .writeStateDirectly(state -> {
          state.validator(NOOP_VALIDATOR);
          state.addAudiences("api.example");
        })
        .applyJwt();
    assertTrue(hasError(warnings, "jwt/expectations-ignored-with-validator"), warnings.toString());
    JCustosBootstrapWarning finding = warnings.stream()
        .filter(w -> w.code().equals("jwt/expectations-ignored-with-validator"))
        .findFirst().orElseThrow();
    assertTrue(finding.message().contains(".audience(...)"), finding.message());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(),
        "the validator must not be installed when expectations would be dropped");
  }

  @Test
  @DisplayName("SB42: a state with only a validator still installs it, without the new finding")
  void validatorOnlyStateStillInstalls() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap()
        .writeStateDirectly(state -> state.validator(NOOP_VALIDATOR))
        .applyJwt();
    assertTrue(warnings.isEmpty(), warnings.toString());
    assertSame(NOOP_VALIDATOR, JCustosServiceResolver.findJwtValidator().orElseThrow());
  }

  @Test
  @DisplayName("SB42: the full .jwksUri(...) shape is accepted by the builder")
  void fullJwksShapeIsAccepted() {
    JwtState state = new JwtState();
    new RecordingJwtBootstrap(state)
        .jwksUri(URI.create("https://idp.example/jwks"))
        .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
        .issuer("https://idp.example/")
        .audience("api.example")
        .tokenType("at+jwt")
        .clockSkew(Duration.ofSeconds(10));
    assertEquals(List.of(".jwksUri(...)", ".algorithmProfile(...)", ".issuer(...)",
        ".audience(...)", ".clockSkew(...)", ".tokenType(...)"), state.jwksShapeSelection());
  }
}
