/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */
package eu.jsentinel.jcustos.dx.bootstrap;

import eu.jsentinel.jcustos.audit.CompositeAuditService;
import eu.jsentinel.jcustos.audit.InMemoryAuditEventStore;
import eu.jsentinel.jcustos.authorization.api.JCustosServiceResolver;
import eu.jsentinel.jcustos.dx.internal.AbstractJCustosBootstrap;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapMode;
import eu.jsentinel.jcustos.dx.runtime.JCustosBootstrapWarning;
import eu.jsentinel.jcustos.dx.runtime.JCustosRuntime;
import eu.jsentinel.jcustos.dx.runtime.RegisteredJCustosService;
import eu.jsentinel.jcustos.dx.runtime.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL008 (CWE-778, CWE-770): a composed audit service whose only record is the in-memory ring
 * buffer - {@code .audit(a -> a.ringBuffer(n))} without {@code .logging()} and without
 * {@code .storeBacked(...)} - is reported as {@code audit/volatile-only}: WARNING in PRODUCTION,
 * ERROR in STRICT, nothing in the development modes. The remedies of
 * {@code audit/noop-fallback} and {@code audit/missing-service} no longer offer
 * {@code .ringBuffer(n)} on its own. Drives the real
 * {@link AbstractJCustosBootstrap#applyAuditConfiguration} through a minimal adapter with the
 * STRICT error gate of the shipped adapters. No mocks.
 */
@DisplayName("audit/volatile-only (SL008)")
class AuditVolatileOnlyDiagnosticTest {

  private static final String CODE = "audit/volatile-only";

  @BeforeEach
  @AfterEach
  void resetResolver() {
    JCustosServiceResolver.resetAll();
  }

  @Test
  @DisplayName("PRODUCTION: .ringBuffer(64) alone is reported as WARNING and still registered")
  void productionWarnsAndRegisters() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .audit(a -> a.ringBuffer(64))
        .install();

    List<JCustosBootstrapWarning> findings = findings(runtime.warnings());
    assertEquals(1, findings.size(), runtime.warnings().toString());
    assertEquals(Severity.WARNING, findings.getFirst().severity());
    assertTrue(findings.getFirst().suggestedFix().contains(".logging()"),
        findings.getFirst().suggestedFix());
    assertInstanceOf(CompositeAuditService.class,
        JCustosServiceResolver.findJCustosAuditService().orElseThrow());
  }

  @Test
  @DisplayName("STRICT: .ringBuffer(64) alone is reported as ERROR and the start is refused")
  void strictRefusesTheStart() {
    JCustosBootstrapException ex = assertThrows(JCustosBootstrapException.class,
        () -> new AuditOnlyBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .audit(a -> a.ringBuffer(64))
            .install());

    List<JCustosBootstrapWarning> findings = findings(ex.warnings());
    assertEquals(1, findings.size(), ex.warnings().toString());
    assertEquals(Severity.ERROR, findings.getFirst().severity());
  }

  @Test
  @DisplayName("no finding: .ringBuffer(64).logging() in STRICT")
  void withLoggingIsNotReported() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.ringBuffer(64).logging())
        .install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
  }

  @Test
  @DisplayName("no finding: .ringBuffer(64).storeBacked(bounded in-memory store) in STRICT")
  void withStoreIsNotReported() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.STRICT)
        .audit(a -> a.ringBuffer(64).storeBacked(new InMemoryAuditEventStore(1000)))
        .install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
  }

  @Test
  @DisplayName("no finding: .ringBuffer(64) alone in DEVELOPMENT")
  void developmentIsNotReported() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.DEVELOPMENT)
        .audit(a -> a.ringBuffer(64))
        .install();
    assertTrue(findings(runtime.warnings()).isEmpty(), runtime.warnings().toString());
  }

  @Test
  @DisplayName("audit/noop-fallback no longer recommends .ringBuffer(n) without a durable sink")
  void noopFallbackRemedyNeedsADurableSink() {
    JCustosRuntime runtime = new AuditOnlyBootstrap()
        .mode(JCustosBootstrapMode.PRODUCTION)
        .install();

    JCustosBootstrapWarning noop = runtime.warnings().stream()
        .filter(w -> "audit/noop-fallback".equals(w.code()))
        .findFirst().orElseThrow(() -> new AssertionError(runtime.warnings().toString()));
    assertFalse(noop.suggestedFix().contains("(or .ringBuffer(n), .storeBacked(...))"),
        noop.suggestedFix());
    assertTrue(noop.suggestedFix().contains(".ringBuffer(n) only together with .logging()"),
        noop.suggestedFix());
  }

  @Test
  @DisplayName("audit/missing-service no longer offers .ringBuffer(n) as a selection of its own")
  void missingServiceRemedyNeedsADurableSink() {
    JCustosBootstrapException ex = assertThrows(JCustosBootstrapException.class,
        () -> new AuditOnlyBootstrap()
            .mode(JCustosBootstrapMode.STRICT)
            .audit(a -> { })
            .install());

    JCustosBootstrapWarning missing = ex.warnings().stream()
        .filter(w -> "audit/missing-service".equals(w.code()))
        .findFirst().orElseThrow(() -> new AssertionError(ex.warnings().toString()));
    assertTrue(missing.suggestedFix().contains(".ringBuffer(n) only together with .logging()"),
        missing.suggestedFix());
  }

  private static List<JCustosBootstrapWarning> findings(List<JCustosBootstrapWarning> warnings) {
    return warnings.stream().filter(w -> CODE.equals(w.code())).toList();
  }

  /** Minimal adapter: audit wiring plus the STRICT error gate of the shipped adapters. */
  private static final class AuditOnlyBootstrap
      extends AbstractJCustosBootstrap<AuditOnlyBootstrap> {

    @Override
    public JCustosRuntime install() {
      List<RegisteredJCustosService> services = new ArrayList<>();
      List<JCustosBootstrapWarning> warnings = new ArrayList<>();
      applyAuditConfiguration(services, warnings);
      JCustosBootstrapMode mode = state.mode();
      if (mode == JCustosBootstrapMode.STRICT && warningsContainError(warnings)) {
        throw new JCustosBootstrapException(warnings);
      }
      return new JCustosRuntime(services, warnings, mode);
    }
  }
}
