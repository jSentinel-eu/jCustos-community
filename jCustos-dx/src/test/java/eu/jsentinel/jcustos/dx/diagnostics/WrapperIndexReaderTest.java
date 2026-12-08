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
package eu.jsentinel.jcustos.dx.diagnostics;

import eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureHandWrittenSourceSecured;
import eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureNamedGuard;
import eu.jsentinel.jcustos.dx.diagnostics.fixture.FixturePropagatingSource;
import eu.jsentinel.jcustos.dx.diagnostics.fixture.FixturePropagatingSourcePropagating;
import eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureSourceType;
import eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureSourceTypeSecured;
import eu.jsentinel.jcustos.dx.diagnostics.fixture.FixtureStaleSourceSecured;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies WrapperIndexReader + JCustosDiagnostics integration. The
 * src/test/resources/META-INF/jcustos/generated-wrappers.idx
 * fixture contains one valid entry plus two failure cases; since 00.84.30 (SB44) also a
 * stale wrapper, a hand-written class under the wrapper name and a valid wrapper under a
 * {@code @ProxyName}.
 */
class WrapperIndexReaderTest {

  @Test
  void inspectsValidWrapperEntry() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    boolean found = report.processorReport().wrappers().stream()
        .anyMatch(w -> w.sourceType() == FixtureSourceType.class
            && w.generatedType() == FixtureSourceTypeSecured.class
            && "test-processor".equals(w.processor())
            && "00.11.00".equals(w.proxyBuilderVersion())
            && w.delegatedMethods().contains("doWork"));

    assertTrue(found, "expected valid fixture wrapper entry; got: "
        + report.processorReport().wrappers());
  }

  @Test
  void unknownSourceProducesSecuredWithoutWrapperWarning() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    boolean found = report.warnings().stream()
        .anyMatch(w -> "secured-without-wrapper".equals(w.code())
            && w.message().contains("UnknownSourceType"));
    assertTrue(found, "expected secured-without-wrapper warning for unknown source");
  }

  @Test
  void mismatchedWrapperFqnProducesSecuredWithoutWrapperWarning() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    boolean found = report.warnings().stream()
        .anyMatch(w -> "secured-without-wrapper".equals(w.code())
            && w.message().contains("java.lang.String")
            && w.message().contains("java.lang.Object"));
    assertTrue(found, "expected mismatch warning for String/Object pair");
  }

  @Test
  void warningsAlsoSurfaceInProcessorReport() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    long processorWarnings = report.processorReport().warnings().stream()
        .filter(w -> "secured-without-wrapper".equals(w.code()))
        .count();
    assertTrue(processorWarnings >= 2,
        "expected at least 2 secured-without-wrapper entries in the processor report");
  }

  @Test
  void resourcePathConstantIsStable() {
    assertEquals("META-INF/jcustos/generated-wrappers.idx",
        WrapperIndexReader.internalsForTesting().get("path"));
  }

  @Test
  void v0073ShapedEntryDefaultsToSecuredKind() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    boolean found = report.processorReport().wrappers().stream()
        .anyMatch(w -> w.sourceType() == FixtureSourceType.class
            && w.generatedType() == FixtureSourceTypeSecured.class
            && w.kind() == GeneratedJCustosWrapper.Kind.SECURED);

    assertTrue(found, "5-field V00.73 line must parse with kind=SECURED");
  }

  @Test
  void v0074PropagatingKindIsRecognised() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    boolean found = report.processorReport().wrappers().stream()
        .anyMatch(w -> w.sourceType() == FixturePropagatingSource.class
            && w.generatedType() == FixturePropagatingSourcePropagating.class
            && w.kind() == GeneratedJCustosWrapper.Kind.PROPAGATING
            && w.delegatedMethods().contains("load"));

    assertTrue(found, "V00.74 :propagating line must yield kind=PROPAGATING; got: "
        + report.processorReport().wrappers());
  }

  // ── SB44 (CWE-862, CWE-636): a loadable class is not proof of a guard ──

  @Test
  void validWrapperRaisesNoSb44Warning() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    List<ProcessorWarning> aboutValid = warningsNaming(report, FixtureSourceTypeSecured.class);
    assertTrue(aboutValid.isEmpty(),
        "a marked wrapper that declares its guarded methods is valid; got: " + aboutValid);
  }

  @Test
  void staleWrapperMissingAListedMethodIsReported() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    List<ProcessorWarning> found = report.processorReport().warnings().stream()
        .filter(w -> "processor/wrapper-missing-guarded-methods".equals(w.code()))
        .filter(w -> w.message().contains(FixtureStaleSourceSecured.class.getName()))
        .toList();
    assertEquals(1, found.size(), "expected one warning for the stale wrapper; got: "
        + report.processorReport().warnings());
    assertTrue(found.getFirst().message().contains(
            "index lists guarded methods that the wrapper "),
        found.getFirst().message());
    assertTrue(found.getFirst().message().contains("does not declare: wipe ("),
        "only wipe() is missing, read() is declared: " + found.getFirst().message());
  }

  @Test
  void handWrittenClassUnderTheWrapperNameIsReported() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    List<ProcessorWarning> aboutHandWritten =
        warningsNaming(report, FixtureHandWrittenSourceSecured.class);
    assertEquals(List.of("processor/wrapper-not-generated"),
        aboutHandWritten.stream().map(ProcessorWarning::code).toList(),
        "a class without the marker of jCustos-processor is no proof of a guard; got: "
            + aboutHandWritten);
  }

  @Test
  void markedWrapperUnderAProxyNameIsNotAMismatch() {
    JCustosServiceReport report = JCustosDiagnostics.inspect();

    List<ProcessorWarning> aboutNamed = warningsNaming(report, FixtureNamedGuard.class);
    assertTrue(aboutNamed.isEmpty(),
        "a marked wrapper may carry a @ProxyName; got: " + aboutNamed);
    assertTrue(report.processorReport().wrappers().stream()
            .anyMatch(w -> w.generatedType() == FixtureNamedGuard.class),
        "the named wrapper must be listed");
  }

  private static List<ProcessorWarning> warningsNaming(JCustosServiceReport report, Class<?> type) {
    return report.processorReport().warnings().stream()
        .filter(w -> w.message().contains(type.getName()))
        .toList();
  }
}
