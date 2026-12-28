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

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.JCustosSubject;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.dx.bootstrap.JCustosBootstrapException;
import eu.jsentinel.jcustos.dx.bootstrap.SessionBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectClearingLogoutService;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.rest.RestDecisionContext;
import eu.jsentinel.jcustos.rest.RestJCustosVersionContext;
import eu.jsentinel.jcustos.rest.RestRequest;
import eu.jsentinel.jcustos.rest.RestSessionRevocation;
import eu.jsentinel.jcustos.rest.RestSubjectResolver;
import eu.jsentinel.jcustos.session.InMemoryJCustosVersionStore;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionMetadata;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import eu.jsentinel.jcustos.test.FakeAuthenticationService;
import eu.jsentinel.jcustos.test.FakeAuthorizationService;
import eu.jsentinel.jcustos.test.InMemorySubjectStore;
import eu.jsentinel.jcustos.test.RecordingAuditSink;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB60 (CWE-613, CWE-1188, CWE-684): the REST filters read the session lifetime from
 * {@code RestSubjectResolver.resolveSessionMetadata} and the security-version context from
 * {@code resolveJCustosVersionContext}, whose defaults supply nothing - and a lambda resolver
 * cannot override them. Until 00.84.30 the bootstrap listed policy and version store as
 * registered, announced the secure default and reported nothing, in every mode. The real
 * bootstrap, real stores, no mocks.
 */
@DisplayName("SB60, SC015, SC081 - the REST bootstrap reports a resolver that leaves lifetime or drift inert")
class RestInertSessionChecksBootstrapTest {

  private static final String NO_TIMEOUT_POLICY = "sessions/no-timeout-policy";

  private final RecordingAuditSink recording = new RecordingAuditSink();

  @BeforeEach
  @AfterEach
  void resetGlobals() {
    RestDecisionContext.reset();
    RestSessionRevocation.reset();
    JCustosServiceResolver.resetAll();
  }

  private RestJCustosBootstrap bootstrap(RestSubjectResolver resolver, JCustosBootstrapMode mode) {
    return RestSecurity.bootstrap()
        .mode(mode)
        .authentication(FakeAuthenticationService.forType(String.class))
        .authorization(new FakeAuthorizationService<String>())
        .subjectResolver(resolver)
        .logout(new SubjectClearingLogoutService<>(new InMemorySubjectStore(), String.class))
        .audit(a -> a.securityAuditService(recording));
  }

  private static Consumer<SessionBootstrap> storeWithTimeout() {
    return s -> s.storeBacked(new InMemorySessionStore()).timeout(Duration.ofMinutes(30));
  }

  private static Consumer<SessionBootstrap> securityVersion() {
    SubjectIdResolver<String> subjectIds = SubjectId::of;
    return s -> s.securityVersion(new InMemoryJCustosVersionStore()).subjectIdResolver(subjectIds);
  }

  // ── (a) / (b): the session lifetime ──

  @Test
  @DisplayName("(a) resolver with resolveSubject and resolveSessionId only: rest/session-lifetime-inert, WARNING outside PRODUCTION")
  void lifetimeWithoutMetadata_isReportedAsWarning() {
    JCustosRuntime runtime = bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.DEVELOPMENT)
        .sessions(storeWithTimeout())
        .install();

    JCustosBootstrapWarning inert =
        single(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
    assertEquals(Severity.WARNING, inert.severity());
    assertTrue(inert.message().contains(SessionIdOnlyResolver.class.getName()), inert.message());
    assertTrue(inert.message().contains("resolveSessionMetadata"), inert.message());
    assertTrue(inert.message().contains("createdAt of the session record"),
        "with resolveSessionId the record bounds the absolute lifetime: " + inert.message());
  }

  @Test
  @DisplayName("(a) PRODUCTION: rest/session-lifetime-inert is an ERROR")
  void lifetimeWithoutMetadata_isAnErrorInProduction() {
    JCustosRuntime runtime = bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.PRODUCTION)
        .sessions(storeWithTimeout())
        .install();

    assertEquals(Severity.ERROR,
        single(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT).severity());
  }

  @Test
  @DisplayName("(a) STRICT: the bootstrap refuses to start, naming rest/session-lifetime-inert")
  void lifetimeWithoutMetadata_failsStrict() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.STRICT)
            .sessions(storeWithTimeout())
            .install());

    assertEquals(Severity.ERROR,
        single(refused.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT).severity());
  }

  @Test
  @DisplayName("(a) a lambda resolver cannot override resolveSessionMetadata and is reported, naming the class")
  void lambdaResolver_isReported() {
    RestSubjectResolver lambda = request -> Optional.of(alice());

    JCustosRuntime runtime = bootstrap(lambda, JCustosBootstrapMode.PRODUCTION)
        .sessions(s -> s.storeBacked(new InMemorySessionStore())
            .timeout(Duration.ofMinutes(15)).absoluteLifetime(Duration.ofHours(8)))
        .install();

    JCustosBootstrapWarning inert =
        single(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
    assertTrue(inert.message().contains(lambda.getClass().getName()), inert.message());
    assertTrue(inert.message().contains("nor the absolute lifetime"),
        "without resolveSessionId nothing is checked: " + inert.message());
  }

  @Test
  @DisplayName("(b) PRODUCTION: a resolver that overrides resolveSessionMetadata is not reported")
  void lifetimeWithMetadata_isNotReported() {
    JCustosRuntime runtime = bootstrap(new FullResolver(), JCustosBootstrapMode.PRODUCTION)
        .sessions(storeWithTimeout())
        .install();

    assertNone(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
  }

  @Test
  @DisplayName("an explicit NoopSessionPolicy enforces nothing and is not reported as inert")
  void noopPolicy_isNotReported() {
    JCustosRuntime runtime = bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.PRODUCTION)
        .sessions(s -> s.policy(new NoopSessionPolicy<>()))
        .install();

    assertNone(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
  }

  // ── SC015: the secure default without .sessions(...) ──

  @Test
  @DisplayName("SC015 (a) STRICT without .sessions(...) and a lambda resolver: refused, rest/session-lifetime-inert")
  void noSessionConfiguration_failsStrict() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(request -> Optional.of(alice()), JCustosBootstrapMode.STRICT).install(),
        "until 00.86.00 the start succeeded without a finding");

    JCustosBootstrapWarning inert =
        single(refused.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
    assertEquals(Severity.ERROR, inert.severity());
    assertTrue(inert.message().startsWith("No session lifetime is configured, so the secure "
        + "default SessionPolicy"), inert.message());
    assertFalse(inert.suggestedFix().contains("remove the session lifetime configuration"),
        inert.suggestedFix());
    assertTrue(inert.suggestedFix().contains("lifetimeBoundByToken()"), inert.suggestedFix());
    assertNone(refused.warnings(), RestJCustosBootstrapImpl.CODE_SECURITY_VERSION_INERT);
  }

  @Test
  @DisplayName("SC015 (b) PRODUCTION without .sessions(...): rest/session-lifetime-inert is an ERROR")
  void noSessionConfiguration_isAnErrorInProduction() {
    JCustosRuntime runtime = bootstrap(request -> Optional.of(alice()), JCustosBootstrapMode.PRODUCTION)
        .install();

    assertEquals(Severity.ERROR,
        single(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT).severity());
  }

  @Test
  @DisplayName("SC015 (f) an empty .sessions(s -> {}) behaves as no .sessions(...)")
  void emptySessionConfiguration_failsStrict() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(request -> Optional.of(alice()), JCustosBootstrapMode.STRICT)
            .sessions(s -> { })
            .install());

    assertEquals(Severity.ERROR,
        single(refused.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT).severity());
  }

  @Test
  @DisplayName("SC015 (c) control: a resolver with resolveSessionMetadata and no .sessions(...) is not reported")
  void noSessionConfigurationWithMetadata_isNotReported() {
    JCustosRuntime runtime = bootstrap(new FullResolver(), JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .install();

    assertNone(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
  }

  @Test
  @DisplayName("SC015 (d, g) lifetimeBoundByToken(): STRICT starts with the INFO rest/session-lifetime-delegated; the global policy stays enforcing")
  void lifetimeBoundByToken_isDelegated() {
    JCustosRuntime runtime = bootstrap(request -> Optional.of(alice()), JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .sessions(SessionBootstrap::lifetimeBoundByToken)
        .install();

    assertNone(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
    assertEquals(Severity.INFO, single(runtime.warnings(),
        RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_DELEGATED).severity());
    assertInstanceOf(TimeoutSessionPolicy.class, JCustosServiceResolver.sessionPolicy(),
        "the declaration does not switch the lifetime off for other adapters");
  }

  @Test
  @DisplayName("SC015 (d), SL121: the NoopSessionPolicy opt-out is sessions/noop-policy, not rest/session-lifetime-inert; STRICT refuses it")
  void noopPolicy_isSessionsNoopPolicy() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(request -> Optional.of(alice()), JCustosBootstrapMode.STRICT)
            .denyByDefault(true)
            .sessions(s -> s.policy(new NoopSessionPolicy<>()))
            .install());
    assertEquals(Severity.ERROR, single(refused.warnings(), "sessions/noop-policy").severity(),
        "until 00.87.00 STRICT started with the opt-out and no finding");
    assertNone(refused.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);

    JCustosServiceResolver.resetAll();
    JCustosRuntime development =
        bootstrap(request -> Optional.of(alice()), JCustosBootstrapMode.DEVELOPMENT)
            .denyByDefault(true)
            .sessions(s -> s.policy(new NoopSessionPolicy<>()))
            .install();
    assertEquals(Severity.WARNING,
        single(development.warnings(), "sessions/noop-policy").severity());
    assertNone(development.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
  }

  @Test
  @DisplayName("SC015 (i) .storeBacked(...) and a lambda resolver are still refused in STRICT (SB60 unchanged)")
  void storeBackedLambda_stillFailsStrict() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(request -> Optional.of(alice()), JCustosBootstrapMode.STRICT)
            .sessions(s -> s.storeBacked(new InMemorySessionStore()))
            .install());

    assertTrue(single(refused.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT)
        .message().startsWith("A SessionPolicy is in effect"));
  }

  // ── (c): the security version ──

  @Test
  @DisplayName("(c) .securityVersion(...) with a resolver without resolveJCustosVersionContext: rest/security-version-inert")
  void securityVersionWithoutContext_isReported() {
    JCustosRuntime development = bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.DEVELOPMENT)
        .sessions(securityVersion())
        .install();
    JCustosBootstrapWarning inert =
        single(development.warnings(), RestJCustosBootstrapImpl.CODE_SECURITY_VERSION_INERT);
    assertEquals(Severity.WARNING, inert.severity());
    assertTrue(inert.message().contains(SessionIdOnlyResolver.class.getName()), inert.message());
    assertTrue(inert.suggestedFix().contains("RestJCustosVersionFilter"),
        "the filter has to be put into the chain by the application: " + inert.suggestedFix());
    // SC015: the secure default applies without lifetime settings as well
    assertEquals(Severity.WARNING, single(development.warnings(),
        RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT).severity());

    resetGlobals();
    JCustosRuntime production = bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.PRODUCTION)
        .sessions(securityVersion())
        .install();
    assertEquals(Severity.ERROR,
        single(production.warnings(), RestJCustosBootstrapImpl.CODE_SECURITY_VERSION_INERT).severity());

    resetGlobals();
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.STRICT)
            .sessions(securityVersion())
            .install());
    single(refused.warnings(), RestJCustosBootstrapImpl.CODE_SECURITY_VERSION_INERT);
  }

  @Test
  @DisplayName("(c) PRODUCTION: a resolver that overrides resolveJCustosVersionContext is not reported")
  void securityVersionWithContext_isNotReported() {
    JCustosRuntime runtime = bootstrap(new FullResolver(), JCustosBootstrapMode.PRODUCTION)
        .sessions(securityVersion())
        .install();

    assertNone(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SECURITY_VERSION_INERT);
  }

  // ── SC081: the revocation check follows the same gate ──

  @Test
  @DisplayName("SC081 (1) STRICT: a resolver class with resolveSessionMetadata but without resolveSessionId refuses the start with rest/session-revocation-inert")
  void revocationWithoutSessionIds_failsStrict() {
    JCustosBootstrapException refused = assertThrows(JCustosBootstrapException.class,
        () -> bootstrap(new MetadataOnlyResolver(), JCustosBootstrapMode.STRICT)
            .denyByDefault(true)
            .sessions(s -> s.storeBacked(new InMemorySessionStore()))
            .install(),
        "until 00.86.00 STRICT started with an inert revocation check");

    JCustosBootstrapWarning inert =
        single(refused.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_REVOCATION_INERT);
    assertEquals(Severity.ERROR, inert.severity());
    assertTrue(inert.message().contains(MetadataOnlyResolver.class.getName()), inert.message());
    assertNone(refused.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
  }

  @Test
  @DisplayName("SC081 (2) PRODUCTION: rest/session-revocation-inert is an ERROR")
  void revocationWithoutSessionIds_isAnErrorInProduction() {
    JCustosRuntime runtime = bootstrap(new MetadataOnlyResolver(), JCustosBootstrapMode.PRODUCTION)
        .denyByDefault(true)
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();

    assertEquals(Severity.ERROR,
        single(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_REVOCATION_INERT).severity());
  }

  @Test
  @DisplayName("SC081 (3) DEVELOPMENT and COMMUNITY_DEFAULTS: rest/session-revocation-inert stays a WARNING")
  void revocationWithoutSessionIds_isAWarningInTheDevelopmentModes() {
    for (JCustosBootstrapMode mode
        : List.of(JCustosBootstrapMode.DEVELOPMENT, JCustosBootstrapMode.COMMUNITY_DEFAULTS)) {
      resetGlobals();
      JCustosRuntime runtime = bootstrap(new MetadataOnlyResolver(), mode)
          .denyByDefault(true)
          .sessions(s -> s.storeBacked(new InMemorySessionStore()))
          .install();

      assertEquals(Severity.WARNING, single(runtime.warnings(),
          RestJCustosBootstrapImpl.CODE_SESSION_REVOCATION_INERT).severity(), mode.name());
    }
  }

  @Test
  @DisplayName("SC081 (4) control: STRICT starts with a resolver class that also overrides resolveSessionId")
  void revocationWithSessionIds_startsStrict() {
    JCustosRuntime runtime = bootstrap(new FullResolver(), JCustosBootstrapMode.STRICT)
        .denyByDefault(true)
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();

    assertNone(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_REVOCATION_INERT);
  }

  // ── (d): the secure default ──

  @Test
  @DisplayName("(d) .storeBacked(...) without limits and a resolver without metadata: no 'secure default applies', the new code instead")
  void secureDefaultWithoutMetadata_isNotAnnounced() {
    JCustosRuntime runtime = bootstrap(new SessionIdOnlyResolver(), JCustosBootstrapMode.DEVELOPMENT)
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();

    assertNone(runtime.warnings(), NO_TIMEOUT_POLICY);
    assertEquals(Severity.WARNING,
        single(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT).severity());
  }

  @Test
  @DisplayName("(d) control: with resolveSessionMetadata the secure default is still announced as INFO")
  void secureDefaultWithMetadata_isAnnounced() {
    JCustosRuntime runtime = bootstrap(new FullResolver(), JCustosBootstrapMode.DEVELOPMENT)
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();

    assertEquals(Severity.INFO, single(runtime.warnings(), NO_TIMEOUT_POLICY).severity());
    assertNone(runtime.warnings(), RestJCustosBootstrapImpl.CODE_SESSION_LIFETIME_INERT);
  }

  // ── helpers ──

  private static JCustosBootstrapWarning single(List<JCustosBootstrapWarning> warnings, String code) {
    List<JCustosBootstrapWarning> matching = warnings.stream()
        .filter(w -> code.equals(w.code()))
        .toList();
    assertEquals(1, matching.size(), "expected exactly one " + code + ", got: " + warnings);
    return matching.getFirst();
  }

  private static void assertNone(List<JCustosBootstrapWarning> warnings, String code) {
    assertFalse(warnings.stream().anyMatch(w -> code.equals(w.code())),
        "expected no " + code + ", got: " + warnings);
  }

  private static JCustosSubject alice() {
    return new JCustosSubject("alice", "Alice", Set.of(new RoleName("USER")), Set.of());
  }

  /** Implements only resolveSubject and resolveSessionId - the shape of the finding. */
  private static class SessionIdOnlyResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.of(alice());
    }

    @Override
    public Optional<SessionId> resolveSessionId(RestRequest request) {
      return Optional.of(SessionId.of("session-row-4711"));
    }
  }

  /**
   * SC081: overrides resolveSubject and resolveSessionMetadata but keeps the default
   * resolveSessionId - the only shape that escapes rest/session-lifetime-inert and reached a
   * STRICT start with an inert revocation check.
   */
  private static final class MetadataOnlyResolver implements RestSubjectResolver {
    @Override
    public Optional<JCustosSubject> resolveSubject(RestRequest request) {
      return Optional.of(alice());
    }

    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      Instant now = Instant.now();
      return Optional.of(new SessionMetadata("alice", now, now));
    }
  }

  /** Supplies all session data, through a supertype for the session id. */
  private static final class FullResolver extends SessionIdOnlyResolver {
    @Override
    public Optional<SessionMetadata> resolveSessionMetadata(RestRequest request) {
      Instant now = Instant.now();
      return Optional.of(new SessionMetadata("alice", now, now));
    }

    @Override
    public Optional<RestJCustosVersionContext> resolveJCustosVersionContext(RestRequest request) {
      return Optional.empty();
    }
  }
}
