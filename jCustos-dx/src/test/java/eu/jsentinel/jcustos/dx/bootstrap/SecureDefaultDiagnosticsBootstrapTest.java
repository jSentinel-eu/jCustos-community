package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.audit.NoopJCustosAuditService;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.Health;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import eu.jsentinel.jcustos.session.NoopSessionPolicy;
import eu.jsentinel.jcustos.session.SessionPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL120 (CWE-1188) and SL121 (CWE-778, CWE-613, CWE-1188): the bootstrap reports a secure
 * default that is not in force.
 *
 * <ul>
 *   <li>SL120: a bootstrap without {@code .mode(...)} runs as {@code COMMUNITY_DEFAULTS}; it is
 *       told so with {@code bootstrap/mode-defaulted}, allow-by-omission is reported in every
 *       mode, and {@code COMMUNITY_DEFAULTS} no longer honours the development switch.</li>
 *   <li>SL121: an explicit {@code NoopJCustosAuditService} is {@code audit/noop-service}, a
 *       {@code NoopSessionPolicy} in force - passed, set on the resolver or registered through
 *       {@code META-INF/services} - is {@code sessions/noop-policy}, and the INFO "the secure
 *       default applies" appears only where it does.</li>
 * </ul>
 * Real configuration passes of the shared bootstrap, real services; no mocks.
 */
@DisplayName("SL120 / SL121 - the bootstrap reports a secure default that is not in force")
class SecureDefaultDiagnosticsBootstrapTest {

  private static final String MODE_DEFAULTED = "bootstrap/mode-defaulted";
  private static final String ALLOW_BY_OMISSION = "authorization/allow-by-omission";
  private static final String AUDIT_NOOP_SERVICE = "audit/noop-service";
  private static final String SESSIONS_NOOP_POLICY = "sessions/noop-policy";
  private static final String NO_TIMEOUT_POLICY = "sessions/no-timeout-policy";
  private static final String SECURE_DEFAULT_APPLIES = "secure default applies";

  /** Expected severity of allow-by-omission per mode; {@code null} = no finding. */
  private static final Map<JCustosBootstrapMode, Severity> ALLOW_BY_OMISSION_SEVERITY = Map.of(
      JCustosBootstrapMode.COMMUNITY_DEFAULTS, Severity.WARNING,
      JCustosBootstrapMode.DEVELOPMENT, Severity.INFO,
      JCustosBootstrapMode.PRODUCTION, Severity.WARNING,
      JCustosBootstrapMode.STRICT, Severity.ERROR);

  /** Expected severity of the two SL121 findings per mode - the gate of bruteforce/noop-policy. */
  private static final Map<JCustosBootstrapMode, Severity> NOOP_SEVERITY = Map.of(
      JCustosBootstrapMode.COMMUNITY_DEFAULTS, Severity.WARNING,
      JCustosBootstrapMode.DEVELOPMENT, Severity.WARNING,
      JCustosBootstrapMode.PRODUCTION, Severity.ERROR,
      JCustosBootstrapMode.STRICT, Severity.ERROR);

  @TempDir
  Path work;

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private static Optional<JCustosBootstrapWarning> finding(List<JCustosBootstrapWarning> warnings,
                                                           String code) {
    return warnings.stream().filter(w -> code.equals(w.code())).findFirst();
  }

  // ── SL120 ──────────────────────────────────────────────────────────

  @Test
  @DisplayName("SL120: without .mode(...) the defaulted mode and allow-by-omission are WARNINGs; health is DEGRADED")
  void withoutMode_modeDefaultedAndAllowByOmissionAreWarnings() {
    TestBootstrap bootstrap = new TestBootstrap("REST");
    List<JCustosBootstrapWarning> warnings = bootstrap.apply();

    assertEquals(Optional.of(Severity.WARNING),
        finding(warnings, MODE_DEFAULTED).map(JCustosBootstrapWarning::severity), warnings.toString());
    assertTrue(finding(warnings, MODE_DEFAULTED).orElseThrow().suggestedFix()
        .contains(".mode(JCustosBootstrapMode.PRODUCTION)"));
    assertEquals(Optional.of(Severity.WARNING),
        finding(warnings, ALLOW_BY_OMISSION).map(JCustosBootstrapWarning::severity),
        "until 00.87.00 allow-by-omission was not reported without .mode(...): " + warnings);

    JCustosRuntime runtime = new JCustosRuntime(List.of(), warnings,
        JCustosBootstrapMode.COMMUNITY_DEFAULTS);
    assertEquals(Health.DEGRADED, runtime.healthCheck().overall());
    assertTrue(runtime.summary().contains("| 0 errors |"), runtime.summary());
    assertFalse(runtime.summary().contains("| 0 warnings |"), runtime.summary());
  }

  @Test
  @DisplayName("SL120: with .mode(DEVELOPMENT) allow-by-omission is an INFO and the mode is not reported")
  void development_allowByOmissionIsInfo() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("REST")
        .mode(JCustosBootstrapMode.DEVELOPMENT).apply();

    assertEquals(Optional.of(Severity.INFO),
        finding(warnings, ALLOW_BY_OMISSION).map(JCustosBootstrapWarning::severity));
    assertTrue(finding(warnings, MODE_DEFAULTED).isEmpty(), warnings.toString());
  }

  @Test
  @DisplayName("SL120: with .mode(PRODUCTION) and .denyByDefault(true) neither finding is made")
  void productionWithDenyByDefault_noFinding() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("REST")
        .mode(JCustosBootstrapMode.PRODUCTION).denyByDefault(true).apply();

    assertTrue(finding(warnings, MODE_DEFAULTED).isEmpty(), warnings.toString());
    assertTrue(finding(warnings, ALLOW_BY_OMISSION).isEmpty(), warnings.toString());
  }

  @Test
  @DisplayName("SL120: an explicit .mode(COMMUNITY_DEFAULTS) is a choice, not a default")
  void explicitCommunityDefaults_isNotReportedAsDefaulted() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("REST")
        .mode(JCustosBootstrapMode.COMMUNITY_DEFAULTS).apply();

    assertTrue(finding(warnings, MODE_DEFAULTED).isEmpty(), warnings.toString());
    assertEquals(Optional.of(Severity.WARNING),
        finding(warnings, ALLOW_BY_OMISSION).map(JCustosBootstrapWarning::severity));
  }

  @ParameterizedTest
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("SL120: allow-by-omission is reported in every mode with the severity of the table")
  void allowByOmission_everyMode(JCustosBootstrapMode mode) {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("VAADIN").mode(mode).apply();

    assertEquals(Optional.of(ALLOW_BY_OMISSION_SEVERITY.get(mode)),
        finding(warnings, ALLOW_BY_OMISSION).map(JCustosBootstrapWarning::severity), mode.name());
    assertTrue(ALLOW_BY_OMISSION_SEVERITY.get(JCustosBootstrapMode.COMMUNITY_DEFAULTS)
            .compareTo(ALLOW_BY_OMISSION_SEVERITY.get(JCustosBootstrapMode.PRODUCTION)) >= 0,
        "COMMUNITY_DEFAULTS is not more lenient than PRODUCTION");
  }

  // ── SL121: audit ───────────────────────────────────────────────────

  @ParameterizedTest
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("SL121: an explicit NoopJCustosAuditService is audit/noop-service - ERROR in PRODUCTION and STRICT")
  void explicitNoopAudit_isReported(JCustosBootstrapMode mode) {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("REST")
        .mode(mode)
        .audit(a -> a.securityAuditService(NoopJCustosAuditService.INSTANCE))
        .apply();

    assertEquals(Optional.of(NOOP_SEVERITY.get(mode)),
        finding(warnings, AUDIT_NOOP_SERVICE).map(JCustosBootstrapWarning::severity),
        mode + ": " + warnings);
  }

  @Test
  @DisplayName("SL121: a real audit service is no finding")
  void loggingAudit_isNotReported() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("REST")
        .mode(JCustosBootstrapMode.STRICT).audit(a -> a.logging()).apply();

    assertTrue(finding(warnings, AUDIT_NOOP_SERVICE).isEmpty(), warnings.toString());
  }

  // ── SL121: sessions ────────────────────────────────────────────────

  @ParameterizedTest
  @EnumSource(JCustosBootstrapMode.class)
  @DisplayName("SL121: .sessions(s -> s.policy(NoopSessionPolicy)) is sessions/noop-policy on REST and Vaadin")
  void explicitNoopSessionPolicy_isReported(JCustosBootstrapMode mode) {
    for (String adapter : List.of("REST", "VAADIN")) {
      JCustosServiceResolver.resetAll();
      List<JCustosBootstrapWarning> warnings = new TestBootstrap(adapter)
          .mode(mode)
          .sessions(s -> s.storeBacked(new InMemorySessionStore())
              .policy(NoopSessionPolicy.instance()))
          .apply();

      assertEquals(Optional.of(NOOP_SEVERITY.get(mode)),
          finding(warnings, SESSIONS_NOOP_POLICY).map(JCustosBootstrapWarning::severity),
          adapter + " " + mode + ": " + warnings);
    }
  }

  @Test
  @DisplayName("SL121: the standalone adapter has no session model and is not checked")
  void standalone_isNotChecked() {
    JCustosServiceResolver.setSessionPolicy(NoopSessionPolicy.instance());
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("STANDALONE")
        .mode(JCustosBootstrapMode.STRICT).apply();

    assertTrue(finding(warnings, SESSIONS_NOOP_POLICY).isEmpty(), warnings.toString());
  }

  @Test
  @DisplayName("SL121: a NoopSessionPolicy set on the resolver - no 'secure default applies', sessions/noop-policy instead")
  void resolverNoopSessionPolicy_noFalseSecureDefault() {
    JCustosServiceResolver.setSessionPolicy(NoopSessionPolicy.instance());

    List<JCustosBootstrapWarning> warnings = new TestBootstrap("VAADIN")
        .mode(JCustosBootstrapMode.STRICT)
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .apply();

    assertTrue(warnings.stream().noneMatch(w -> w.message().contains(SECURE_DEFAULT_APPLIES)),
        "until 00.87.00 the INFO claimed the secure default: " + warnings);
    assertEquals(Optional.of(Severity.ERROR),
        finding(warnings, SESSIONS_NOOP_POLICY).map(JCustosBootstrapWarning::severity));
  }

  @Test
  @DisplayName("SL121: a NoopSessionPolicy registered through META-INF/services is found as well, also without .sessions(...)")
  void registeredNoopSessionPolicy_isReported() throws IOException {
    Path services = Files.createDirectories(work.resolve("META-INF").resolve("services"));
    Files.writeString(services.resolve(SessionPolicy.class.getName()),
        NoopSessionPolicy.class.getName() + "\n", StandardCharsets.UTF_8);
    ClassLoader previous = Thread.currentThread().getContextClassLoader();
    try (URLClassLoader loader = new URLClassLoader(new URL[] {work.toUri().toURL()},
        SecureDefaultDiagnosticsBootstrapTest.class.getClassLoader())) {
      Thread.currentThread().setContextClassLoader(loader);
      JCustosServiceResolver.resetAll();

      List<JCustosBootstrapWarning> withStore = new TestBootstrap("REST")
          .mode(JCustosBootstrapMode.PRODUCTION)
          .sessions(s -> s.storeBacked(new InMemorySessionStore()))
          .apply();
      assertTrue(withStore.stream().noneMatch(w -> w.message().contains(SECURE_DEFAULT_APPLIES)),
          withStore.toString());
      assertEquals(Optional.of(Severity.ERROR),
          finding(withStore, SESSIONS_NOOP_POLICY).map(JCustosBootstrapWarning::severity),
          withStore.toString());

      JCustosServiceResolver.resetAll();
      List<JCustosBootstrapWarning> withoutSessions = new TestBootstrap("VAADIN")
          .mode(JCustosBootstrapMode.PRODUCTION).apply();
      assertEquals(Optional.of(Severity.ERROR),
          finding(withoutSessions, SESSIONS_NOOP_POLICY).map(JCustosBootstrapWarning::severity),
          withoutSessions.toString());
    } finally {
      Thread.currentThread().setContextClassLoader(previous);
      JCustosServiceResolver.resetAll();
    }
  }

  @Test
  @DisplayName("SL121 counter-check: with the resolver default the INFO stays and nothing new is reported")
  void resolverDefault_keepsTheInfo() {
    List<JCustosBootstrapWarning> warnings = new TestBootstrap("VAADIN")
        .mode(JCustosBootstrapMode.STRICT)
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .apply();

    JCustosBootstrapWarning info = finding(warnings, NO_TIMEOUT_POLICY).orElseThrow(
        () -> new AssertionError("expected " + NO_TIMEOUT_POLICY + ": " + warnings));
    assertEquals(Severity.INFO, info.severity());
    assertTrue(info.message().contains("(30 min idle, 12 h absolute, rotation after login)"),
        info.message());
    assertTrue(finding(warnings, SESSIONS_NOOP_POLICY).isEmpty(), warnings.toString());
    assertTrue(finding(warnings, AUDIT_NOOP_SERVICE).isEmpty(), warnings.toString());
  }

  /** The shared configuration pass of the adapters, on a chosen adapter kind. */
  private static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {
    private final AdapterKind adapter;

    /** @param adapter the name of an {@code AdapterKind}: REST, VAADIN or STANDALONE */
    private TestBootstrap(String adapter) {
      this.adapter = AdapterKind.valueOf(adapter);
    }

    List<JCustosBootstrapWarning> apply() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyCommonConfiguration(adapter, services, warnings);
      return warnings;
    }
  }
}
