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
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.bootstrap.OAuth2Bootstrap;
import eu.jsentinel.jcustos.dx.bootstrap.OidcBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB41 (CWE-684, CWE-358): the configuration recorded by {@code .oauth2(...)} and
 * {@code .oidc(...)} reaches no flow - no shipped jCustos module reads it. Until 00.84.30 the
 * bootstrap nevertheless listed it in {@code JCustosRuntime.services()} as
 * {@code bootstrap-oauth2} / {@code bootstrap-oidc}, STRICT booted green, and plain-http token
 * endpoints and issuers passed. The real {@code RestSecurity.bootstrap()} now reports
 * {@code dx/<sub-builder>-recorded-not-wired} (ERROR in STRICT, WARNING otherwise), lists no
 * service, and refuses plain-http endpoints and issuers.
 */
@DisplayName("RestSecurity.bootstrap().oauth2(...) / .oidc(...) - recorded, not wired (SB41)")
class RestRelyingPartyRecordedNotWiredBootstrapTest {

  private static final String OIDC_NOT_WIRED = "dx/oidc-recorded-not-wired";
  private static final String OAUTH2_NOT_WIRED = "dx/oauth2-recorded-not-wired";

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    JCustosServiceResolver.setDenyByDefault(false);
    JCustosServiceResolver.setAuthenticationService((AuthenticationService<?, ?>) null);
    JCustosServiceResolver.setAuthorizationService((AuthorizationService<?>) null);
  }

  /** A configuration that boots STRICT green without the sub-builders (see the control test). */
  private static RestJCustosBootstrap base(JCustosBootstrapMode mode) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(new MetadataResolver())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .sessions(s -> s.policy(TimeoutSessionPolicy.secureDefault("/login")));
  }

  private static final Consumer<OidcBootstrap> COMPLETE_OIDC = o -> o
      .issuer("https://idp.example/realm")
      .clientId("rp")
      .scope("openid")
      .redirectUri(URI.create("https://app.example/cb"));

  private static final Consumer<OAuth2Bootstrap> COMPLETE_OAUTH2 = o -> o
      .clientId("rp")
      .tokenEndpoint(URI.create("https://idp.example/token"));

  @Test
  @DisplayName("control: the base configuration boots STRICT without either finding")
  void control_baseBootsStrict() {
    JCustosRuntime runtime = base(JCustosBootstrapMode.STRICT).install();

    assertEquals(Optional.empty(), severity(runtime.warnings(), OIDC_NOT_WIRED));
    assertEquals(Optional.empty(), severity(runtime.warnings(), OAUTH2_NOT_WIRED));
  }

  @Test
  @DisplayName("STRICT + complete .oidc(...) refuses to boot with dx/oidc-recorded-not-wired")
  void strict_oidc_refusesToBoot() {
    JCustosBootstrapException failure = assertThrows(JCustosBootstrapException.class,
        () -> base(JCustosBootstrapMode.STRICT).oidc(COMPLETE_OIDC).install());

    assertEquals(Optional.of(Severity.ERROR), severity(failure.warnings(), OIDC_NOT_WIRED));
  }

  @Test
  @DisplayName("PRODUCTION + complete .oidc(...) boots, warns, and lists no bootstrap-oidc service")
  void production_oidc_warnsWithoutService() {
    JCustosRuntime runtime = base(JCustosBootstrapMode.PRODUCTION).oidc(COMPLETE_OIDC).install();

    assertEquals(Optional.of(Severity.WARNING), severity(runtime.warnings(), OIDC_NOT_WIRED));
    assertFalse(runtime.services().stream().anyMatch(s -> "bootstrap-oidc".equals(s.source())),
        runtime.services().toString());
  }

  @Test
  @DisplayName("STRICT + complete .oauth2(...) refuses to boot with dx/oauth2-recorded-not-wired")
  void strict_oauth2_refusesToBoot() {
    JCustosBootstrapException failure = assertThrows(JCustosBootstrapException.class,
        () -> base(JCustosBootstrapMode.STRICT).oauth2(COMPLETE_OAUTH2).install());

    assertEquals(Optional.of(Severity.ERROR), severity(failure.warnings(), OAUTH2_NOT_WIRED));
  }

  @Test
  @DisplayName("PRODUCTION + complete .oauth2(...) boots, warns, and lists no bootstrap-oauth2 service")
  void production_oauth2_warnsWithoutService() {
    JCustosRuntime runtime = base(JCustosBootstrapMode.PRODUCTION).oauth2(COMPLETE_OAUTH2).install();

    assertEquals(Optional.of(Severity.WARNING), severity(runtime.warnings(), OAUTH2_NOT_WIRED));
    assertFalse(runtime.services().stream().anyMatch(s -> "bootstrap-oauth2".equals(s.source())),
        runtime.services().toString());
  }

  @Test
  @DisplayName("STRICT refuses a plain-http token endpoint and a plain-http issuer")
  void strict_plainHttpEndpoints_refused() {
    JCustosBootstrapException oauth2 = assertThrows(JCustosBootstrapException.class,
        () -> base(JCustosBootstrapMode.STRICT)
            .oauth2(o -> o.clientId("rp").tokenEndpoint(URI.create("http://idp.example/token")))
            .install());
    JCustosBootstrapException oidc = assertThrows(JCustosBootstrapException.class,
        () -> base(JCustosBootstrapMode.STRICT)
            .oidc(o -> o.issuer("http://idp.example/realm").clientId("rp").scope("openid"))
            .install());

    assertTrue(has(oauth2.warnings(), "oauth2/endpoint-not-https"), oauth2.warnings().toString());
    assertTrue(has(oidc.warnings(), "oidc/issuer-not-https"), oidc.warnings().toString());
  }

  @Test
  @DisplayName("a block that only disables the nonce is validated (oidc/missing-issuer), not skipped")
  void flagOnlyBlock_isValidated() {
    JCustosRuntime runtime = base(JCustosBootstrapMode.PRODUCTION)
        .oidc(o -> o.requireNonce(false)).install();

    assertEquals(Optional.of(Severity.ERROR), severity(runtime.warnings(), "oidc/missing-issuer"));
    assertEquals(Optional.of(Severity.WARNING), severity(runtime.warnings(), OIDC_NOT_WIRED));
  }

  private static boolean has(List<JCustosBootstrapWarning> warnings, String code) {
    return severity(warnings, code).filter(Severity.ERROR::equals).isPresent();
  }

  private static Optional<Severity> severity(List<JCustosBootstrapWarning> warnings, String code) {
    return warnings.stream().filter(w -> code.equals(w.code()))
        .map(JCustosBootstrapWarning::severity).findFirst();
  }

  /** Overrides resolveSessionMetadata, so the bootstrap does not report rest/session-lifetime-inert. */
  static final class MetadataResolver implements RestSubjectResolver {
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
