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
package eu.jsentinel.jcustos.dx.standalone.diagnostics;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.authorization.api.SubjectStores;
import eu.jsentinel.jcustos.bruteforce.InMemoryLoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptContext;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptDecision;
import eu.jsentinel.jcustos.bruteforce.LoginAttemptPolicy;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.diagnostics.DiagnosticContributor;
import eu.jsentinel.jcustos.dx.diagnostics.JCustosDiagnostics;
import eu.jsentinel.jcustos.dx.diagnostics.JCustosServiceReport;
import eu.jsentinel.jcustos.dx.diagnostics.MissingRecommendedService;
import eu.jsentinel.jcustos.dx.diagnostics.ServiceWarning;
import eu.jsentinel.jcustos.dx.standalone.bootstrap.StandaloneSecurity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL173 (CWE-392, CWE-684): the standalone contribution to {@link JCustosDiagnostics#inspect()}
 * reports the login throttling that is in force. A real {@code ServiceLoader} reads a real
 * {@code META-INF/services} file below a temporary directory, used as the thread's context class
 * loader; the policies are the shipped ones. No mocking framework.
 */
class StandaloneDiagnosticContributorTest {

  private static final String NOOP_POLICY = "bruteforce/noop-policy";

  private final StandaloneDiagnosticContributor contributor = new StandaloneDiagnosticContributor();

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
    SubjectStores.reset();
    CountingPolicy.INSTANCES.set(0);
  }

  @Test
  void idIsStandalone() {
    assertEquals("standalone", contributor.id());
  }

  @Test
  void implementsDiagnosticContributor() {
    assertTrue(contributor instanceof DiagnosticContributor);
  }

  @Test
  @DisplayName("(a) nothing registered: the resolver default throttles - no missing entry, no warning")
  void secureDefault_isNotReported(@TempDir Path root) throws IOException {
    JCustosServiceReport report = inspectWith(root);

    assertTrue(missingLoginAttemptPolicy(report).isEmpty(),
        "the resolver default throttles; reporting it as missing is a false alarm: "
            + report.missing());
    assertTrue(noopWarnings(report).isEmpty(), report.warnings().toString());
  }

  @Test
  @DisplayName("(b) a Noop registered through META-INF/services is one bruteforce/noop-policy warning")
  void noopByServiceFile_isWarned(@TempDir Path root) throws IOException {
    JCustosServiceReport report = inspectWith(root, NoopLoginAttemptPolicy.class);

    assertEquals(1, noopWarnings(report).size(), report.warnings().toString());
    assertTrue(missingLoginAttemptPolicy(report).isEmpty());
  }

  @Test
  @DisplayName("(c) a Noop set through the bootstrap is the same warning")
  void noopByBootstrap_isWarned(@TempDir Path root) throws IOException {
    StandaloneSecurity.bootstrap().bruteForce(new NoopLoginAttemptPolicy()).install();

    JCustosServiceReport report = inspectWith(root);

    assertEquals(1, noopWarnings(report).size(), report.warnings().toString());
  }

  @Test
  @DisplayName("(c) a Noop set on the resolver is the same warning")
  void noopByResolver_isWarned(@TempDir Path root) throws IOException {
    JCustosServiceResolver.setLoginAttemptPolicy(new NoopLoginAttemptPolicy());

    JCustosServiceReport report = inspectWith(root);

    assertEquals(1, noopWarnings(report).size(), report.warnings().toString());
  }

  @Test
  @DisplayName("(d) a throttling policy passed to bruteForce(...) is neither missing nor warned")
  void throttlingPolicyByBootstrap_isNotReported(@TempDir Path root) throws IOException {
    StandaloneSecurity.bootstrap().bruteForce(new InMemoryLoginAttemptPolicy()).install();

    JCustosServiceReport report = inspectWith(root);

    assertTrue(missingLoginAttemptPolicy(report).isEmpty(), report.missing().toString());
    assertTrue(noopWarnings(report).isEmpty(), report.warnings().toString());
  }

  @Test
  @DisplayName("(d) a Noop registration overridden by a throttling policy of the bootstrap is not warned")
  void throttlingPolicyWinsOverANoopRegistration(@TempDir Path root) throws IOException {
    StandaloneSecurity.bootstrap().bruteForce(new InMemoryLoginAttemptPolicy()).install();

    JCustosServiceReport report = inspectWith(root, NoopLoginAttemptPolicy.class);

    assertTrue(noopWarnings(report).isEmpty(), report.warnings().toString());
  }

  @Test
  @DisplayName("(e) the diagnostics run does not instantiate a registered policy")
  void registeredPolicy_isNotInstantiated(@TempDir Path root) throws IOException {
    JCustosServiceReport report = inspectWith(root, CountingPolicy.class);

    assertEquals(0, CountingPolicy.INSTANCES.get(),
        "inspect() must stay side-effect free and not run the policy's constructor");
    assertTrue(noopWarnings(report).isEmpty(), report.warnings().toString());
    assertTrue(missingLoginAttemptPolicy(report).isEmpty(), report.missing().toString());
  }

  @Test
  @DisplayName("two registrations are reported as ambiguous, not as a contributor failure")
  void twoRegistrations_areReportedAsAmbiguous(@TempDir Path root) throws IOException {
    JCustosServiceReport report =
        inspectWith(root, NoopLoginAttemptPolicy.class, CountingPolicy.class);

    assertEquals(1, report.warnings().stream()
        .filter(w -> w.code().equals("ambiguous-login-attempt-policy"))
        .count(), report.warnings().toString());
    assertTrue(report.warnings().stream()
        .noneMatch(w -> w.code().equals("diagnostics/contributor-failure")),
        report.warnings().toString());
    assertEquals(0, CountingPolicy.INSTANCES.get());
  }

  // ── helpers ──────────────────────────────────────────────────────

  /**
   * Runs {@link JCustosDiagnostics#inspect()} with a context class loader over {@code root}, whose
   * {@code META-INF/services} file for {@link LoginAttemptPolicy} lists {@code providers}.
   */
  private static JCustosServiceReport inspectWith(Path root, Class<?>... providers)
      throws IOException {
    Path services = Files.createDirectories(root.resolve("META-INF/services"));
    StringBuilder lines = new StringBuilder();
    for (Class<?> provider : providers) {
      lines.append(provider.getName()).append('\n');
    }
    Files.writeString(services.resolve(LoginAttemptPolicy.class.getName()), lines);
    try (URLClassLoader loader = new URLClassLoader(new URL[]{root.toUri().toURL()},
        StandaloneDiagnosticContributorTest.class.getClassLoader())) {
      return withContextClassLoader(loader, JCustosDiagnostics::inspect);
    }
  }

  private static <T> T withContextClassLoader(ClassLoader loader, Supplier<T> action) {
    Thread thread = Thread.currentThread();
    ClassLoader previous = thread.getContextClassLoader();
    thread.setContextClassLoader(loader);
    try {
      return action.get();
    } finally {
      thread.setContextClassLoader(previous);
    }
  }

  private static List<ServiceWarning> noopWarnings(JCustosServiceReport report) {
    return report.warnings().stream().filter(w -> w.code().equals(NOOP_POLICY)).toList();
  }

  private static List<MissingRecommendedService> missingLoginAttemptPolicy(
      JCustosServiceReport report) {
    return report.missing().stream().filter(m -> m.spi() == LoginAttemptPolicy.class).toList();
  }

  /** A throttling policy whose constructor leaves a trace. */
  public static final class CountingPolicy implements LoginAttemptPolicy {

    static final AtomicInteger INSTANCES = new AtomicInteger();

    public CountingPolicy() {
      INSTANCES.incrementAndGet();
    }

    @Override
    public LoginAttemptDecision beforeAttempt(LoginAttemptContext context) {
      return LoginAttemptDecision.allowed();
    }

    @Override
    public void recordSuccess(LoginAttemptContext context) {
    }

    @Override
    public void recordFailure(LoginAttemptContext context) {
    }
  }
}
