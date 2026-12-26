/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential;

import eu.jsentinel.jcustos.credential.metrics.CredentialJCustosMetrics;
import eu.jsentinel.jcustos.credential.metrics.CredentialMetricEvent;
import eu.jsentinel.jcustos.credential.tenant.TenantAwarePasswordHashPolicyResolver;
import eu.jsentinel.jcustos.credential.tenant.TenantAwarePepperReferenceResolver;
import eu.jsentinel.jcustos.credential.tenant.TenantCredentialContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SL117 (CWE-684, CWE-778): the traceability matrix states what the code does.
 * Until 00.86.00 it marked the credential metrics SPI (PWH-M1) and the tenant
 * resolvers (PWH-R1..R3) as implemented controls (✅), under a type name that
 * no longer existed, although no class of the framework calls or registers
 * them. The test reads the matrix and scans the compiled main classes of this
 * module: as long as nothing outside the two SPI packages refers to the types,
 * the rows must say "SPI only"; once something does, the test fails and the
 * rows are to be revisited.
 */
@DisplayName("SL117 - the traceability matrix does not claim unwired SPIs as controls")
class UnwiredCredentialSpiDocumentationTest {

  private static final Path STANDARDS = Path.of("../docs/security/credentials/standards");
  private static final String SPI_ONLY = "🔌";
  private static final String IMPLEMENTED = "✅";
  private static final List<Class<?>> UNWIRED = List.of(
      CredentialJCustosMetrics.class, CredentialMetricEvent.class,
      TenantCredentialContext.class, TenantAwarePasswordHashPolicyResolver.class,
      TenantAwarePepperReferenceResolver.class);
  private static final List<String> SPI_PACKAGES = List.of(
      "eu/jsentinel/jcustos/credential/metrics/", "eu/jsentinel/jcustos/credential/tenant/");

  private static List<String> lines(String file) throws IOException {
    return Files.readAllLines(STANDARDS.resolve(file), StandardCharsets.UTF_8);
  }

  private static String row(String prefix) throws IOException {
    return lines("traceability-matrix.md").stream()
        .filter(line -> line.startsWith(prefix))
        .findFirst()
        .orElseThrow(() -> new AssertionError("traceability-matrix.md has no row " + prefix));
  }

  /** The status column: the third cell of a table row. */
  private static String status(String row) {
    return row.split("\\|")[3].strip();
  }

  /**
   * Main classes of this module that name one of the types - outside the SPI
   * packages, or inside them when {@code withinSpiPackages} is set.
   */
  private static List<String> consumers(boolean withinSpiPackages)
      throws IOException, URISyntaxException {
    Path classes = Path.of(CredentialJCustosMetrics.class.getProtectionDomain()
        .getCodeSource().getLocation().toURI());
    List<String> found = new ArrayList<>();
    try (Stream<Path> files = Files.walk(classes)) {
      for (Path file : files.filter(f -> f.toString().endsWith(".class")).toList()) {
        String name = classes.relativize(file).toString().replace('\\', '/');
        if (SPI_PACKAGES.stream().anyMatch(name::startsWith) != withinSpiPackages) {
          continue;
        }
        // the constant pool holds every referenced class under its internal name
        String bytes = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
        for (Class<?> type : UNWIRED) {
          if (bytes.contains(type.getName().replace('.', '/'))) {
            found.add(name + " -> " + type.getSimpleName());
          }
        }
      }
    }
    return found;
  }

  @Test
  @DisplayName("no main class outside the SPI packages refers to the metrics or tenant SPI types")
  void spisHaveNoConsumer() throws Exception {
    // control: the scan sees the references the SPI packages make among themselves
    assertTrue(consumers(true).stream().anyMatch(found -> found.startsWith(
        "eu/jsentinel/jcustos/credential/metrics/NoOpCredentialJCustosMetrics.class")),
        "the class scan finds references at all");
    assertEquals(List.of(), consumers(false), "the SPIs are wired now: revisit PWH-M1 and"
        + " PWH-R1..R3 of traceability-matrix.md and the SL117 row of gaps.md");
  }

  @Test
  @DisplayName("PWH-M1 and PWH-R1..R3 are marked SPI only, not as implemented controls")
  void rowsSaySpiOnly() throws IOException {
    for (String id : List.of("PWH-M1", "PWH-R1", "PWH-R2", "PWH-R3")) {
      String row = row("| " + id + " ");
      assertEquals(SPI_ONLY, status(row), row);
      assertFalse(row.contains(IMPLEMENTED), row);
      assertTrue(row.contains("SPI only") && row.contains("SL117"), row);
    }
    assertTrue(String.join("\n", lines("traceability-matrix.md")).contains(SPI_ONLY + " marks"),
        "the matrix explains its additional status symbol");
  }

  @Test
  @DisplayName("PWH-M1 names the type that exists, not the name from before the rename")
  void metricsRowNamesTheExistingType() throws IOException {
    String row = row("| PWH-M1 ");
    assertTrue(row.contains("`" + CredentialJCustosMetrics.class.getSimpleName() + "`"), row);
    assertFalse(String.join("\n", lines("traceability-matrix.md"))
        .contains("CredentialJSentinelMetrics"), "the type was renamed");
  }

  @Test
  @DisplayName("gaps.md lists the unwired SPIs as a documented limitation")
  void gapsNameTheLimitation() throws IOException {
    String gap = lines("gaps.md").stream()
        .filter(line -> line.startsWith("| Credential metrics and tenant SPIs "))
        .findFirst()
        .orElseThrow(() -> new AssertionError("gaps.md has no row for the unwired SPIs"));
    assertTrue(gap.contains("SL117"), gap);
    for (Class<?> type : UNWIRED) {
      assertTrue(gap.contains(type.getSimpleName()), type.getSimpleName() + " in " + gap);
    }
  }
}
