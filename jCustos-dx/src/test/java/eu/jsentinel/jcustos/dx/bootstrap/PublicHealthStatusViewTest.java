package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.bruteforce.NoopLoginAttemptPolicy;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.Health;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import eu.jsentinel.jcustos.session.InMemorySessionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL123 (CWE-497, CWE-200): the status-only view of {@link JCustosRuntime} for a public probe
 * names neither a class, nor a finding code, message or suggested fix - only the overall
 * classification. The runtime comes from a real configuration pass of the shared bootstrap with
 * findings of all three severities, among them {@code bruteforce/noop-policy} through a
 * registered {@link NoopLoginAttemptPolicy}.
 */
@DisplayName("SL123 - the public health view carries the overall status only")
class PublicHealthStatusViewTest {

  @BeforeEach
  @AfterEach
  void reset() {
    JCustosServiceResolver.resetAll();
  }

  private static JCustosRuntime weakProductionRuntime() {
    List<RegisteredJCustosService> services = new ArrayList<>();
    List<JCustosBootstrapWarning> warnings = new ArrayList<>();
    new TestBootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .bruteForce(new NoopLoginAttemptPolicy())
        .audit(a -> a.logging())
        .sessions(s -> s.storeBacked(new InMemorySessionStore()))
        .apply(services, warnings);
    return new JCustosRuntime(services, warnings, JCustosBootstrapMode.PRODUCTION);
  }

  @Test
  @DisplayName("the precondition: the full report names services and findings of all three severities")
  void fullReport_namesTheWeaknesses() {
    JCustosRuntime runtime = weakProductionRuntime();

    Set<Severity> severities = runtime.warnings().stream()
        .map(JCustosBootstrapWarning::severity)
        .collect(Collectors.toCollection(() -> EnumSet.noneOf(Severity.class)));
    assertEquals(EnumSet.allOf(Severity.class), severities, runtime.warnings().toString());
    assertFalse(runtime.services().isEmpty());
    assertTrue(runtime.toJson().contains("bruteforce/noop-policy"),
        "the operator report keeps every finding: " + runtime.toJson());
  }

  @Test
  @DisplayName("toStatusJson() carries no class name, code, message or suggested fix")
  void statusJson_disclosesNothingButTheStatus() {
    JCustosRuntime runtime = weakProductionRuntime();
    String status = runtime.toStatusJson();

    assertEquals("{\"" + JCustosRuntime.STATUS_KEY + "\":\"" + Health.FAILED.name() + "\"}",
        status);
    for (RegisteredJCustosService service : runtime.services()) {
      assertFalse(status.contains(service.impl().getName()), status);
      assertFalse(status.contains(service.impl().getSimpleName()), status);
      assertFalse(status.contains(service.spi().getSimpleName()), status);
      assertFalse(status.contains(service.source()), status);
    }
    for (JCustosBootstrapWarning warning : runtime.warnings()) {
      assertFalse(status.contains(warning.code()), status);
      assertFalse(status.contains(warning.message()), status);
      if (warning.suggestedFix() != null) {
        assertFalse(status.contains(warning.suggestedFix()), status);
      }
    }
    assertFalse(status.contains(JCustosBootstrapMode.PRODUCTION.name()), status);
  }

  @Test
  @DisplayName("toStatusMap() has the single key 'status' with the healthCheck() classification")
  void statusMap_singleKey() {
    JCustosRuntime runtime = weakProductionRuntime();

    assertEquals(Map.of(JCustosRuntime.STATUS_KEY, runtime.healthCheck().overall().name()),
        runtime.toStatusMap());

    JCustosRuntime clean = new JCustosRuntime(List.of(), List.of(), JCustosBootstrapMode.STRICT);
    assertEquals("{\"status\":\"HEALTHY\"}", clean.toStatusJson());
    JCustosRuntime degraded = new JCustosRuntime(List.of(), List.of(new JCustosBootstrapWarning(
        Severity.WARNING, "x/y", "m", "f")), JCustosBootstrapMode.STRICT);
    assertEquals("{\"status\":\"DEGRADED\"}", degraded.toStatusJson());
  }

  /** The shared configuration pass of the adapters, as the Vaadin adapter runs it. */
  private static final class TestBootstrap extends AbstractJCustosBootstrap<TestBootstrap> {
    void apply(List<RegisteredJCustosService> services, List<JCustosBootstrapWarning> warnings) {
      applyCommonConfiguration(AdapterKind.VAADIN, services, warnings);
    }
  }
}
