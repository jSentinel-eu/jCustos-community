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

import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.authentication.AuthenticationService;
import eu.jsentinel.jcustos.authorization.api.AuthorizationDecision;
import eu.jsentinel.jcustos.authorization.api.AuthorizationService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestOriginGuard;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSessionRevocation;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * ER46 (CWE-665): a refused {@code RestSecurity.bootstrap().install()} leaves no process-wide
 * state behind. Until 00.87.00 the bootstrap published authentication, authorisation, audit,
 * deny-by-default, decision mapper, session store, origin guard, CORS configuration and OpenAPI
 * metadata before its {@code STRICT} gate, so a failed start left a half-configured JVM; a
 * conflicting CORS configuration escaped as {@link IllegalStateException} halfway through.
 * Real bootstraps and real holders, no mocks.
 */
@DisplayName("RestSecurity.bootstrap() - a refused install() restores the process-wide state (ER46)")
class RestStrictInstallRollbackTest {

  private static final String ORIGIN_BEFORE = "https://before.example";
  private static final String ORIGIN_REFUSED = "https://refused.example";

  private static final RestSubjectResolver RESOLVER = new RestSubjectResolver() {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.empty();
    }

    // SC015: the session lifetime is checked from this method; the tests have no session
    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      return Optional.empty();
    }
  };

  /** A contract-abiding mapper: {@code true} for a granted decision only. */
  private static final RestDecisionMapper MAPPER =
      (decision, response) -> decision instanceof AuthorizationDecision.Granted;

  @BeforeEach
  @AfterEach
  void resetHolders() {
    JCustosServiceResolver.resetAll();
    RestDecisionContext.reset();
    RestCorsContext.reset();
    RestOpenApiContext.reset();
    RestOriginGuard.reset();
    RestSessionRevocation.reset();
  }

  @Test
  @DisplayName("STRICT refuses the start: every holder is back to its value before install()")
  void refusedStrictInstall_restoresEveryHolder() {
    AuthenticationService<String, String> authenticationBefore =
        FakeAuthenticationService.forType(String.class);
    JCustosServiceResolver.setAuthenticationService(authenticationBefore);
    RestOriginGuard guardBefore = RestOriginGuard.sameOrigin();
    RestOriginGuard.install(guardBefore);
    SessionStore storeBefore = new InMemorySessionStore();
    RestSessionRevocation.useSessionStore(storeBefore);
    RestOpenApiMetadataBuilder openApi = new RestOpenApiMetadataBuilder();
    openApi.title("Before").version("1");
    RestOpenApiMetadata openApiBefore = openApi.toMetadata();
    RestOpenApiContext.publish(openApiBefore);
    Optional<AuthorizationService<Object>> authorizationBefore =
        JCustosServiceResolver.findAuthorizationService();

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class, () ->
        RestSecurity.bootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .denyByDefault(true)
            .audit(a -> a.logging())
            .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
            .decisionMapper(MAPPER)
            .sessions(s -> s.storeBacked(new InMemorySessionStore()).timeout(Duration.ofMinutes(5)))
            .originGuard(RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(ORIGIN_REFUSED)))
            .cors(c -> c.allowedOrigins(ORIGIN_REFUSED).allowCredentials(true))
            .openApiMetadata(o -> o.title("Refused").version("2"))
            // no subject resolver: missing-rest-subject-resolver (ERROR) closes the STRICT gate
            .install());

    assertTrue(refused.warnings().stream()
            .anyMatch(w -> "missing-rest-subject-resolver".equals(w.code())),
        "the start is refused for the missing resolver, got: " + refused.warnings());
    assertTrue(RestDecisionContext.mapper().isEmpty(), "the decision mapper stays unpublished");
    assertSame(authenticationBefore,
        JCustosServiceResolver.findAuthenticationService().orElseThrow(),
        "the authentication service before install() is in force again");
    assertEquals(authorizationBefore, JCustosServiceResolver.findAuthorizationService());
    assertFalse(JCustosServiceResolver.isDenyByDefault(), "deny-by-default is not left switched on");
    assertTrue(RestCorsContext.configuration().isEmpty(), "the CORS configuration is not left behind");
    assertSame(openApiBefore, RestOpenApiContext.metadata().orElseThrow());
    assertSame(guardBefore, RestOriginGuard.installed().orElseThrow());
    assertSame(storeBefore, RestSessionRevocation.findSessionStore().orElseThrow());
    assertTrue(JCustosServiceResolver.findSessionPolicy().isEmpty(),
        "the session policy of the refused start is not registered");
  }

  @ParameterizedTest
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("a conflicting CORS configuration refuses the start with JCustosBootstrapException in every mode and changes nothing")
  void conflictingCors_refusesWithBootstrapException(JCustosBootstrapMode mode) {
    RestCorsConfigurationBuilder published = new RestCorsConfigurationBuilder();
    published.allowedOrigins(ORIGIN_BEFORE);
    RestCorsConfiguration before = published.toConfiguration();
    RestCorsContext.publish(before);

    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class, () ->
        RestSecurity.bootstrap()
            .mode(mode)
            .authentication(FakeAuthenticationService.forType(String.class))
            .authorization(new FakeAuthorizationService<String>())
            .subjectResolver(RESOLVER)
            .denyByDefault(true)
            .cors(c -> c.allowedOrigins(ORIGIN_REFUSED))
            .install());

    assertEquals(1, refused.warnings().stream()
            .filter(w -> RestJCustosBootstrapImpl.CODE_CORS_CONFLICTING_CONFIGURATION.equals(w.code())
                && w.severity() == Severity.ERROR)
            .count(),
        "one ERROR cors/conflicting-configuration, got: " + refused.warnings());
    assertEquals(before, RestCorsContext.configuration().orElseThrow(),
        "the first application keeps its CORS configuration");
    assertTrue(JCustosServiceResolver.findAuthenticationService().isEmpty(),
        "the refused start registers no authentication service");
    assertFalse(JCustosServiceResolver.isDenyByDefault());
    assertTrue(RestDecisionContext.mapper().isEmpty());
  }

  @Test
  @DisplayName("an equal CORS configuration is no conflict")
  void equalCors_isNoConflict() {
    RestCorsConfigurationBuilder published = new RestCorsConfigurationBuilder();
    published.allowedOrigins(ORIGIN_BEFORE);
    RestCorsContext.publish(published.toConfiguration());

    JCustosRuntime runtime = RestSecurity.bootstrap()
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(RESOLVER)
        .cors(c -> c.allowedOrigins(ORIGIN_BEFORE))
        .install();

    assertTrue(runtime.warnings().stream()
        .noneMatch(w -> RestJCustosBootstrapImpl.CODE_CORS_CONFLICTING_CONFIGURATION.equals(w.code())));
    assertEquals(List.of(ORIGIN_BEFORE), RestCorsContext.configuration().orElseThrow().allowedOrigins());
  }

  @Test
  @DisplayName("a STRICT start without ERROR still publishes everything")
  void greenStrictInstall_publishesEverything() {
    AuthenticationService<String, String> authentication =
        FakeAuthenticationService.forType(String.class);
    RestOriginGuard guard = RestOriginGuard.sameOrigin().withAllowedOrigins(Set.of(ORIGIN_BEFORE));

    JCustosRuntime runtime = RestSecurity.bootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .authentication(authentication)
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(RESOLVER)
        .denyByDefault(true)
        .audit(a -> a.logging())
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .decisionMapper(MAPPER)
        .originGuard(guard)
        .cors(c -> c.allowedOrigins(ORIGIN_BEFORE).allowCredentials(true))
        .openApiMetadata(o -> o.title("Green").version("1"))
        .install();

    assertTrue(runtime.warnings().stream().noneMatch(w -> w.severity() == Severity.ERROR),
        "no ERROR expected, got: " + runtime.warnings());
    assertSame(MAPPER, RestDecisionContext.mapper().orElseThrow());
    assertSame(authentication, JCustosServiceResolver.findAuthenticationService().orElseThrow());
    assertTrue(JCustosServiceResolver.isDenyByDefault());
    assertEquals(List.of(ORIGIN_BEFORE), RestCorsContext.configuration().orElseThrow().allowedOrigins());
    assertEquals("Green", RestOpenApiContext.metadata().orElseThrow().title());
    assertSame(guard, RestOriginGuard.installed().orElseThrow());
  }
}
