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

import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.jwt.api.AlgorithmProfile;
import eu.jsentinel.jcustos.jwt.api.JwtValidator;
import eu.jsentinel.jcustos.jwt.api.JwtValidatorFactory;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidator;
import eu.jsentinel.jcustos.jwt.impl.NimbusJwtValidatorFactory;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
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
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC100 (CWE-430, CWE-1188): the validator for inbound JWTs is built from the one visible
 * {@link JwtValidatorFactory}. With a second factory beside {@code NimbusJwtValidatorFactory}
 * the bootstrap used to install whichever the service loader found first - class-path order
 * decided over the trust anchor, and STRICT started without a finding.
 *
 * <p>No mocks: the first factory is the shipped {@link NimbusJwtValidatorFactory} of
 * {@code jCustos-jwt}, the second the real {@link SecondJwtValidatorFactory}, made visible
 * through a {@code META-INF/services} file in a temporary directory on the thread context class
 * loader, which {@code ServiceLoader.load(Class)} uses.
 */
@DisplayName("RestSecurity.bootstrap().jwt(jwksUri) - exactly one JwtValidatorFactory (SC100)")
class JwtValidatorFactoryAmbiguityBootstrapTest {

  private static final String AMBIGUOUS = "jwt/factory-ambiguous";
  private static final URI JWKS = URI.create("https://idp.example/jwks");

  @TempDir
  Path serviceDirectory;

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  @Test
  @DisplayName("STRICT with two visible factories refuses the start, names both and installs no validator")
  void strict_twoFactories_refusesTheStart() throws IOException {
    JCustosBootstrapException refused = withSecondFactory(() ->
        assertThrows(JCustosBootstrapException.class, () -> jwksBootstrap(JCustosBootstrapMode.STRICT).install()));

    JCustosBootstrapWarning ambiguous = refused.warnings().stream()
        .filter(w -> AMBIGUOUS.equals(w.code())).findFirst()
        .orElseThrow(() -> new AssertionError(refused.warnings().toString()));
    assertEquals(Severity.ERROR, ambiguous.severity());
    assertTrue(ambiguous.message().contains(NimbusJwtValidatorFactory.class.getName()),
        ambiguous.message());
    assertTrue(ambiguous.message().contains(SecondJwtValidatorFactory.class.getName()),
        ambiguous.message());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(), "no validator installed");
  }

  @Test
  @DisplayName("PRODUCTION with two visible factories reports the ERROR and installs no validator")
  void production_twoFactories_installsNoValidator() throws IOException {
    JCustosRuntime runtime = withSecondFactory(() ->
        jwksBootstrap(JCustosBootstrapMode.PRODUCTION).install());

    assertTrue(runtime.warnings().stream().anyMatch(w -> AMBIGUOUS.equals(w.code())
        && w.severity() == Severity.ERROR), runtime.warnings().toString());
    assertTrue(JCustosServiceResolver.findJwtValidator().isEmpty(), "no validator installed");
  }

  @Test
  @DisplayName("counter-check: one factory installs the Nimbus validator and lists the factory")
  void oneFactory_installsNimbusValidator() {
    JCustosRuntime runtime = jwksBootstrap(JCustosBootstrapMode.STRICT).install();

    assertFalse(runtime.warnings().stream().anyMatch(w -> w.code().startsWith("jwt/factory-")),
        runtime.warnings().toString());
    assertInstanceOf(NimbusJwtValidator.class,
        JCustosServiceResolver.findJwtValidator().orElseThrow());
    assertTrue(runtime.services().stream().anyMatch(s -> s.spi() == JwtValidatorFactory.class
        && s.impl() == NimbusJwtValidatorFactory.class), runtime.services().toString());
  }

  @Test
  @DisplayName("counter-check: a pre-built validator needs no factory and starts in STRICT with two visible")
  void prebuiltValidator_twoFactories_starts() throws IOException {
    JwtValidator own = new SecondJwtValidatorFactory().create(null);
    JCustosRuntime runtime = withSecondFactory(() ->
        baseline(JCustosBootstrapMode.STRICT).jwt(j -> j.validator(own)).install());

    assertFalse(runtime.warnings().stream().anyMatch(w -> AMBIGUOUS.equals(w.code())),
        runtime.warnings().toString());
    assertEquals(own, JCustosServiceResolver.findJwtValidator().orElseThrow());
  }

  // ── fixtures ──

  private RestJCustosBootstrap jwksBootstrap(JCustosBootstrapMode mode) {
    return baseline(mode).jwt(j -> j.jwksUri(JWKS)
        .algorithmProfile(AlgorithmProfile.STRICT_MODERN)
        .issuer("https://idp.example/")
        .audience("api.example"));
  }

  private static RestJCustosBootstrap baseline(JCustosBootstrapMode mode) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new RestJwtValidatorExpectationsBootstrapTest.NoSubjectResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class));
  }

  /** Runs {@code action} with {@link SecondJwtValidatorFactory} visible beside the Nimbus one. */
  private <T> T withSecondFactory(Supplier<T> action) throws IOException {
    Path file = serviceDirectory.resolve(
        "META-INF/services/" + JwtValidatorFactory.class.getName());
    Files.createDirectories(file.getParent());
    Files.writeString(file, SecondJwtValidatorFactory.class.getName() + "\n",
        StandardCharsets.UTF_8);
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[]{serviceDirectory.toUri().toURL()},
        JwtValidatorFactoryAmbiguityBootstrapTest.class.getClassLoader())) {
      thread.setContextClassLoader(loader);
      return action.get();
    } finally {
      thread.setContextClassLoader(previous);
    }
  }
}
