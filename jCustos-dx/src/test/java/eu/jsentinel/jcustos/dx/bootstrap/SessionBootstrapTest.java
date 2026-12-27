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
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.RingBufferAuditSink;
import eu.jsentinel.jcustos.audit.SessionCreated;
import eu.jsentinel.jcustos.audit.SessionInvalidated;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectIdResolver;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.JCustosVersionKey;
import eu.jsentinel.jcustos.session.JCustosVersionStore;
import eu.jsentinel.jcustos.session.SessionContext;
import eu.jsentinel.jcustos.session.SessionPolicy;
import eu.jsentinel.jcustos.session.SessionStore;
import eu.jsentinel.jcustos.session.TimeoutSessionPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * V00.73 session-bootstrap behaviour tests. Tests run against real
 * implementations of {@link SessionStore} / {@link SessionPolicy}
 * etc.; no Mockito.
 */
@DisplayName("SessionBootstrap real surface (V00.73)")
class SessionBootstrapTest {

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("timeout + storeBacked constructs and registers a TimeoutSessionPolicy")
  void timeoutAndStoreConstructsTimeoutPolicy() {
    SessionStore store = new InMemorySessionStore();
    JCustosRuntime runtime = new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(store).timeout(Duration.ofMinutes(15)))
        .install();

    SessionPolicy<?> policy = JCustosServiceResolver.findSessionPolicy().orElseThrow();
    assertInstanceOf(TimeoutSessionPolicy.class, policy);
    assertTrue(runtime.services().stream()
        .anyMatch(s -> SessionPolicy.class.equals(s.spi())));
    assertTrue(runtime.services().stream()
        .anyMatch(s -> SessionStore.class.equals(s.spi())
            && InMemorySessionStore.class.equals(s.impl())));
  }

  @Test
  @DisplayName("custom .policy(...) wins over timeout-derived construction")
  void customPolicyWinsOverTimeout() {
    SessionPolicy<?> custom = new TimeoutSessionPolicy<>();
    new VaadinTestBootstrap()
        .sessions(s -> s.policy(custom).timeout(Duration.ofHours(1)))
        .install();
    SessionPolicy<?> registered = JCustosServiceResolver.findSessionPolicy().orElseThrow();
    assertSame(custom, registered, "custom policy must not be wrapped or replaced");
  }

  @Test
  @DisplayName(".securityVersion(...) + .subjectIdResolver(...) register both via resolver")
  void securityVersionAndSubjectIdResolverRegister() {
    JCustosVersionStore vstore = new RecordingVersionStore();
    SubjectIdResolver<String> resolver = subject -> SubjectId.of(subject);
    new VaadinTestBootstrap()
        .sessions(s -> s.securityVersion(vstore).subjectIdResolver(resolver))
        .install();
    assertSame(vstore, JCustosServiceResolver.findJCustosVersionStore().orElseThrow());
    Optional<SubjectIdResolver<Object>> found = JCustosServiceResolver.findSubjectIdResolver();
    assertTrue(found.isPresent());
  }

  @Test
  @DisplayName("STRICT timeout without store throws sessions/missing-store")
  void strictTimeoutWithoutStoreThrows() {
    JCustosBootstrapException ex = assertThrows(
        JCustosBootstrapException.class,
        () -> new VaadinTestBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .sessions(s -> s.timeout(Duration.ofMinutes(5)))
            .install());
    assertTrue(ex.warnings().stream()
        .anyMatch(w -> "sessions/missing-store".equals(w.code())));
  }

  @Test
  @DisplayName("STRICT invalid timeout (zero) throws sessions/invalid-timeout")
  void strictInvalidTimeoutThrows() {
    JCustosBootstrapException ex = assertThrows(
        JCustosBootstrapException.class,
        () -> new VaadinTestBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .sessions(s -> s.storeBacked(new InMemorySessionStore()).timeout(Duration.ZERO))
            .install());
    assertTrue(ex.warnings().stream()
        .anyMatch(w -> "sessions/invalid-timeout".equals(w.code())));
  }

  @Test
  @DisplayName("BL06/JS-SEC-065: STRICT store-backed sessions without explicit lifetime boot on the secure default and report INFO")
  void strictStoreWithoutLifetimeBootsOnSecureDefault() {
    var runtime = new VaadinTestBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.logging()) // JS-SEC-080: STRICT refuses to boot without an audit trail
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();
    assertTrue(runtime.warnings().stream()
        .anyMatch(w -> "sessions/no-timeout-policy".equals(w.code())
            && w.severity() == eu.jsentinel.jcustos.dx.runtime.Severity.INFO),
        "since 00.84.00 the resolver default enforces 30 min / 12 h, so the finding is INFO, not a gate");
  }

  @Test
  @DisplayName("BL06: outside STRICT/PRODUCTION the missing lifetime stays a non-fatal finding")
  void defaultModeStoreWithoutLifetimeBoots() {
    // default (dev) mode: the same setup boots — the finding is INFO, not a gate
    new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();
  }

  @Test
  @DisplayName("BL06: a configured timeout silences sessions/no-timeout-policy")
  void configuredTimeoutSilencesTheFinding() {
    JCustosBootstrapException ex = assertThrows(
        JCustosBootstrapException.class,
        () -> new VaadinTestBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .sessions(s -> s.storeBacked(new InMemorySessionStore()).timeout(Duration.ZERO))
            .install());
    // invalid-timeout still fires, but never the no-timeout-policy code
    assertTrue(ex.warnings().stream()
        .noneMatch(w -> "sessions/no-timeout-policy".equals(w.code())));
  }

  @Test
  @DisplayName("STRICT securityVersion without subjectIdResolver throws security-version-without-subject-id-resolver")
  void strictJCustosVersionWithoutResolverThrows() {
    JCustosBootstrapException ex = assertThrows(
        JCustosBootstrapException.class,
        () -> new VaadinTestBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .sessions(s -> s.securityVersion(new RecordingVersionStore()))
            .install());
    assertTrue(ex.warnings().stream()
        .anyMatch(w -> "security-version-without-subject-id-resolver".equals(w.code())));
  }

  @Test
  @DisplayName("standalone .sessions(...) records INFO standalone/sessions-not-applicable")
  void standaloneSessionsRecordsInfo() {
    JCustosRuntime runtime = new StandaloneTestBootstrap()
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();
    assertTrue(runtime.warnings().stream()
        .anyMatch(w -> "standalone/sessions-not-applicable".equals(w.code())
            && w.severity() == Severity.INFO));
    // resolver must not be touched
    assertFalse(JCustosServiceResolver.findSessionPolicy().isPresent());
  }

  @Test
  @DisplayName("REST .storeBacked(...) lists the store like Vaadin, reports nothing, and wires policy/version")
  void restStoreBackedIsListedAndOthersWired() {
    SessionStore store = new InMemorySessionStore();
    JCustosVersionStore vstore = new RecordingVersionStore();
    SubjectIdResolver<String> resolver = s -> SubjectId.of(s);
    JCustosRuntime runtime = new RestTestBootstrap()
        .sessions(s -> s.storeBacked(store).securityVersion(vstore).subjectIdResolver(resolver)
            .timeout(Duration.ofMinutes(10)))
        .install();
    // JS-SEC-131: REST reads the store since 00.84.00 (the REST bootstrap hands it to
    // RestSessionRevocation); the base no longer reports rest/session-store-unused.
    assertTrue(runtime.warnings().stream().noneMatch(w -> w.code().startsWith("rest/")),
        "no REST finding for a store REST uses, got: " + runtime.warnings());
    assertTrue(runtime.services().stream().anyMatch(
            r -> r.spi() == SessionStore.class && r.impl() == InMemorySessionStore.class
                && "bootstrap-explicit".equals(r.source())),
        "the store is listed among the registered services, got: " + runtime.services());
    assertTrue(JCustosServiceResolver.findSessionPolicy().isPresent(),
        "REST still wires SessionPolicy/JCustosVersion/SubjectIdResolver");
  }

  @Test
  @DisplayName("SL058: a lifetime or timeout beyond the time line is refused as sessions/invalid-timeout")
  void durationBeyondTheTimeLineIsRefused() {
    for (Duration endless : List.of(ChronoUnit.FOREVER.getDuration(),
        Duration.ofSeconds(Long.MAX_VALUE))) {
      JCustosBootstrapException lifetime = assertThrows(JCustosBootstrapException.class,
          () -> new VaadinTestBootstrap()
              .mode(JCustosBootstrapMode.STRICT)
              .sessions(s -> s.storeBacked(new InMemorySessionStore()).absoluteLifetime(endless))
              .install(), endless.toString());
      assertTrue(lifetime.warnings().stream()
          .anyMatch(w -> "sessions/invalid-timeout".equals(w.code())
              && w.message().contains("finite")), lifetime.warnings().toString());
      JCustosServiceResolver.resetAll();
      JCustosBootstrapException idle = assertThrows(JCustosBootstrapException.class,
          () -> new VaadinTestBootstrap()
              .mode(JCustosBootstrapMode.STRICT)
              .sessions(s -> s.storeBacked(new InMemorySessionStore()).timeout(endless))
              .install(), endless.toString());
      assertTrue(idle.warnings().stream()
          .anyMatch(w -> "sessions/invalid-timeout".equals(w.code())), idle.warnings().toString());
      JCustosServiceResolver.resetAll();
      // gate EEEE: an ERROR in the default mode as well, and no policy is built from it
      JCustosRuntime lenient = new VaadinTestBootstrap()
          .sessions(s -> s.storeBacked(new InMemorySessionStore()).absoluteLifetime(endless))
          .install();
      assertTrue(lenient.warnings().stream()
          .anyMatch(w -> "sessions/invalid-timeout".equals(w.code())
              && w.severity() == Severity.ERROR), lenient.warnings().toString());
      JCustosServiceResolver.resetAll();
    }
  }

  // ── SL126: .storeBacked(null) is reported ─────────────────────────

  @Test
  @DisplayName("SL126: STRICT .storeBacked(null) throws sessions/missing-store")
  void strictNullStoreThrows() {
    JCustosBootstrapException ex = assertThrows(
        JCustosBootstrapException.class,
        () -> new VaadinTestBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .sessions(s -> s.storeBacked(null))
            .install());
    assertTrue(ex.warnings().stream()
        .anyMatch(w -> "sessions/missing-store".equals(w.code()) && w.severity() == Severity.ERROR),
        ex.warnings().toString());
  }

  @Test
  @DisplayName("SL126: PRODUCTION .storeBacked(null) next to a timeout reports one ERROR and wires no store or policy")
  void productionNullStoreWithTimeoutReportsOnce() {
    for (BaseTestBootstrap<?> bootstrap
        : List.<BaseTestBootstrap<?>>of(new VaadinTestBootstrap(), new RestTestBootstrap())) {
      JCustosServiceResolver.resetAll();
      JCustosRuntime runtime = bootstrap
          .mode(JCustosBootstrapMode.PRODUCTION)
          .sessions(s -> s.storeBacked(null).timeout(Duration.ofMinutes(15)))
          .install();
      List<JCustosBootstrapWarning> missing = runtime.warnings().stream()
          .filter(w -> "sessions/missing-store".equals(w.code()))
          .toList();
      assertEquals(1, missing.size(),
          "one sessions/missing-store per configuration: " + runtime.warnings());
      assertEquals(Severity.ERROR, missing.getFirst().severity());
      assertEquals(".storeBacked(null) is not a valid session configuration.",
          missing.getFirst().message());
      // a timeout without a store or policy has no home - as in 00.86 nothing is composed
      assertFalse(runtime.services().stream()
          .anyMatch(s -> SessionPolicy.class.equals(s.spi()) || SessionStore.class.equals(s.spi())),
          "no store and no composed policy: " + runtime.services());
    }
  }

  @Test
  @DisplayName("SL126: .storeBacked(null) skips only the store - policy, version store and subject id resolver stay wired")
  void nullStoreKeepsPolicyVersionStoreAndResolver() {
    for (JCustosBootstrapMode mode : List.of(JCustosBootstrapMode.PRODUCTION,
        JCustosBootstrapMode.COMMUNITY_DEFAULTS, JCustosBootstrapMode.DEVELOPMENT)) {
      for (BaseTestBootstrap<?> bootstrap
          : List.<BaseTestBootstrap<?>>of(new VaadinTestBootstrap(), new RestTestBootstrap())) {
        JCustosServiceResolver.resetAll();
        TimeoutSessionPolicy<Object> custom = new TimeoutSessionPolicy<>();
        JCustosVersionStore versions = new RecordingVersionStore();
        SubjectIdResolver<String> resolver = subject -> SubjectId.of(subject);
        JCustosRuntime runtime = bootstrap
            .mode(mode)
            .sessions(s -> s.storeBacked(null).policy(custom).securityVersion(versions)
                .subjectIdResolver(resolver))
            .install();

        String context = mode + " " + bootstrap.getClass().getSimpleName() + ": ";
        assertEquals(1, runtime.warnings().stream()
                .filter(w -> "sessions/missing-store".equals(w.code())
                    && w.severity() == Severity.ERROR)
                .count(),
            context + runtime.warnings());
        assertSame(custom, JCustosServiceResolver.findSessionPolicy().orElseThrow(),
            context + "the application's own policy stays in force");
        assertSame(versions, JCustosServiceResolver.findJCustosVersionStore().orElseThrow(),
            context + "drift detection stays wired");
        assertTrue(JCustosServiceResolver.findSubjectIdResolver().isPresent(),
            context + "the subject id resolver stays registered");
        assertTrue(runtime.services().stream().anyMatch(s -> SessionPolicy.class.equals(s.spi())),
            context + runtime.services());
        assertFalse(runtime.services().stream().anyMatch(s -> SessionStore.class.equals(s.spi())),
            context + "a null store is not listed: " + runtime.services());
      }
    }
  }

  @Test
  @DisplayName("SL126: .storeBacked(null) next to .securityVersion(...) alone is reported and the version store is set")
  void nullStoreNextToVersionIsReported() {
    JCustosVersionStore versions = new RecordingVersionStore();
    JCustosRuntime withVersion = new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(null).securityVersion(versions))
        .install();
    assertTrue(withVersion.warnings().stream()
        .anyMatch(w -> "sessions/missing-store".equals(w.code())), withVersion.warnings().toString());
    assertSame(versions, JCustosServiceResolver.findJCustosVersionStore().orElseThrow());
  }

  @Test
  @DisplayName("SL126: a real store and an empty .sessions(s -> {}) report no sessions/missing-store")
  void realStoreAndEmptySelectionAreNoFinding() {
    JCustosRuntime withStore = new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();
    assertFalse(withStore.warnings().stream()
        .anyMatch(w -> "sessions/missing-store".equals(w.code())), withStore.warnings().toString());
    JCustosServiceResolver.resetAll();

    JCustosRuntime empty = new VaadinTestBootstrap().sessions(s -> { }).install();
    assertFalse(empty.warnings().stream()
        .anyMatch(w -> w.code().startsWith("sessions/")), empty.warnings().toString());
  }

  // ── SL127: the bootstrap-built policy resolves the audit service per event ──

  @Test
  @DisplayName("SL127: an audit service set after install() receives the events of the .timeout(...) policy")
  @SuppressWarnings({"unchecked", "rawtypes"})
  void lateAuditServiceReceivesSessionEvents() {
    new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(new InMemorySessionStore()).timeout(Duration.ofMinutes(15)))
        .install();
    SessionPolicy policy = JCustosServiceResolver.findSessionPolicy().orElseThrow();
    assertInstanceOf(TimeoutSessionPolicy.class, policy);

    RingBufferAuditSink first = new RingBufferAuditSink(16);
    JCustosServiceResolver.setJCustosAuditService(new CompositeAuditService(first));
    policy.onLogin(sessionContext("s-1"));
    assertEquals(1, first.query(AuditQuery.ofType(SessionCreated.class)).size(),
        "the service set after install() must receive SessionCreated");

    RingBufferAuditSink second = new RingBufferAuditSink(16);
    JCustosServiceResolver.setJCustosAuditService(new CompositeAuditService(second));
    policy.onLogout(sessionContext("s-1"));
    assertEquals(1, second.query(AuditQuery.ofType(SessionInvalidated.class)).size(),
        "a replaced service receives the next event");
    assertEquals(0, first.query(AuditQuery.ofType(SessionInvalidated.class)).size(),
        "the replaced service receives nothing more");
  }

  @Test
  @DisplayName("SL127: with .audit(...) the configured service receives the events, as before")
  @SuppressWarnings({"unchecked", "rawtypes"})
  void configuredAuditServiceReceivesSessionEvents() {
    RingBufferAuditSink ring = new RingBufferAuditSink(16);
    new VaadinTestBootstrap()
        .audit(a -> a.securityAuditService(new CompositeAuditService(ring)))
        .sessions(s -> s.storeBacked(new InMemorySessionStore()).timeout(Duration.ofMinutes(15)))
        .install();
    SessionPolicy policy = JCustosServiceResolver.findSessionPolicy().orElseThrow();
    policy.onLogin(sessionContext("s-2"));
    assertEquals(1, ring.query(AuditQuery.ofType(SessionCreated.class)).size());
  }

  @Test
  @DisplayName("SL127: the .timeout(...) policy and the resolver default publish the same events")
  @SuppressWarnings({"unchecked", "rawtypes"})
  void bootstrapPolicyMatchesResolverDefault() {
    new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(new InMemorySessionStore()).timeout(Duration.ofMinutes(15)))
        .install();
    SessionPolicy built = JCustosServiceResolver.findSessionPolicy().orElseThrow();
    RingBufferAuditSink builtRing = new RingBufferAuditSink(16);
    JCustosServiceResolver.setJCustosAuditService(new CompositeAuditService(builtRing));
    built.onLogin(sessionContext("s-3"));
    built.onLogout(sessionContext("s-3"));
    JCustosServiceResolver.resetAll();

    new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .install();
    SessionPolicy secureDefault = JCustosServiceResolver.sessionPolicy();
    RingBufferAuditSink defaultRing = new RingBufferAuditSink(16);
    JCustosServiceResolver.setJCustosAuditService(new CompositeAuditService(defaultRing));
    secureDefault.onLogin(sessionContext("s-3"));
    secureDefault.onLogout(sessionContext("s-3"));

    assertEquals(2, builtRing.query(AuditQuery.all()).size(), builtRing.query(AuditQuery.all()).toString());
    assertEquals(defaultRing.query(AuditQuery.all()).size(), builtRing.query(AuditQuery.all()).size());
  }

  private static SessionContext<Object> sessionContext(String sessionId) {
    return new SessionContext<>("alice", sessionId, Instant.now(), null, null, Map.of());
  }

  @Test
  @DisplayName("SL058: the longest finite lifetime boots and its policy decides without overflowing")
  void longestFiniteLifetimeBoots() {
    Duration longest = Duration.between(Instant.EPOCH, Instant.MAX);
    new VaadinTestBootstrap()
        .sessions(s -> s.storeBacked(new InMemorySessionStore()).absoluteLifetime(longest))
        .install();
    SessionPolicy<?> policy = JCustosServiceResolver.findSessionPolicy().orElseThrow();
    Instant now = Instant.now();
    assertInstanceOf(eu.jsentinel.jcustos.session.SessionPolicyDecision.Active.class,
        policy.evaluate(new eu.jsentinel.jcustos.session.SessionMetadata("alice", now, now)));
  }

  // ── adapter test doubles ─────────────────────────────────────────

  /**
   * Shared install routine for the three test bootstraps. Lives as a
   * static method that subclasses dispatch to via `super`-protected
   * access to the package-private aggregate; the {@link AdapterKind}
   * is the only thing that varies across them.
   */
  private abstract static class BaseTestBootstrap<B extends BaseTestBootstrap<B>>
      extends AbstractJCustosBootstrap<B> {

    abstract AdapterKind adapterKind();

    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuditConfiguration(services, warnings);
      applySessionConfiguration(adapterKind(), services, warnings);
      JCustosBootstrapMode mode = state.mode();
      boolean strictError = mode == JCustosBootstrapMode.STRICT
          && warnings.stream().anyMatch(w -> w.severity() == Severity.ERROR);
      if (strictError) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(services, warnings, mode);
    }
  }

  private static final class VaadinTestBootstrap extends BaseTestBootstrap<VaadinTestBootstrap> {
    @Override AdapterKind adapterKind() { return AdapterKind.VAADIN; }
  }

  private static final class RestTestBootstrap extends BaseTestBootstrap<RestTestBootstrap> {
    @Override AdapterKind adapterKind() { return AdapterKind.REST; }
  }

  private static final class StandaloneTestBootstrap extends BaseTestBootstrap<StandaloneTestBootstrap> {
    @Override AdapterKind adapterKind() { return AdapterKind.STANDALONE; }
  }

  /** Empty JCustosVersionStore stub — just needs to be a real instance. */
  private static final class RecordingVersionStore implements JCustosVersionStore {
    private JCustosVersion version = JCustosVersion.INITIAL;
    @Override public JCustosVersion current(JCustosVersionKey key) { return version; }
    @Override public JCustosVersion increment(JCustosVersionKey key) {
      version = version.next();
      return version;
    }
    @Override public void reset(JCustosVersionKey key) {
      version = JCustosVersion.INITIAL;
    }
  }
}
