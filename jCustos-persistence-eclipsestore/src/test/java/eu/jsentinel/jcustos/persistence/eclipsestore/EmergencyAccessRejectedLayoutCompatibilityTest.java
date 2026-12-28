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
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.audit.AuditEnvelope;
import eu.jsentinel.jcustos.audit.AuditEventStore;
import eu.jsentinel.jcustos.audit.AuditQuery;
import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.audit.SessionRef;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.ChildJvm;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.EmergencyAuditWriter0860;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC066 (CWE-778, CWE-223): 00.87.00 adds {@code tenant} (SC011), {@code host} and
 * {@code requestedAccount} to {@link EmergencyAccessRejected}. The audit store keeps the record
 * as part of the object graph of its {@link AuditEnvelope}, so a refusal that 00.86.00 stored
 * with its five components must still load after the upgrade: Eclipse Store's legacy type
 * mapping fills the three new components with {@code null}, the record reads as one from
 * before the attribution, and its audit fields stay those of 00.86.00. The storage is written by
 * {@link EmergencyAuditWriter0860} in a child JVM on the released artefacts of
 * {@value #RELEASE}. Synthetic data only.
 */
@DisplayName("SC066 - an emergency refusal stored by 00.86.00 loads without host and account")
class EmergencyAccessRejectedLayoutCompatibilityTest {

  /** The release whose layout is read. */
  static final String RELEASE = "00.86.00";

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("the refusal of " + RELEASE + " loads with tenant, host and requestedAccount null,"
      + " and a refusal of this version is stored beside it")
  void refusalOfTheReleaseLoads() throws Exception {
    Path storageDir = tempDir.resolve("written-by-" + RELEASE);
    Files.createDirectories(storageDir);
    String envelopeId;
    try (ChildJvm child = ChildJvm.start(releaseClassPath(), EmergencyAuditWriter0860.class,
        storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String components = child.nextLine();
      assertEquals("record-components timestamp,subjectId,reason,sessionRef,refusals",
          components, child::transcript);
      String written = child.nextLine();
      assertTrue(written.startsWith("envelope "), child::transcript);
      envelopeId = written.substring("envelope ".length());
      assertEquals("written", child.nextLine(), child::transcript);
      assertEquals(0, child.awaitExit(), child::transcript);
    }

    EmergencyAccessRejected current = new EmergencyAccessRejected(
        Instant.parse("2026-12-28T10:00:00Z"), null, EmergencyAccessRejected.Reason.NOT_ELIGIBLE,
        null, 1, TenantId.DEFAULT.value(), "host-a", "root");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      AuditEventStore audit = storage.auditEventStore();
      EmergencyAccessRejected legacy = only(audit, envelopeId);
      assertEquals(EmergencyAuditWriter0860.TIMESTAMP, legacy.timestamp());
      assertEquals(EmergencyAuditWriter0860.SUBJECT, legacy.subjectId());
      assertEquals(EmergencyAccessRejected.Reason.PUK_INVALID, legacy.reason());
      assertEquals(SessionRef.of(EmergencyAuditWriter0860.SESSION_REF), legacy.sessionRef());
      assertEquals(EmergencyAuditWriter0860.REFUSALS, legacy.refusals());
      assertNull(legacy.tenant(), "the legacy mapping fills tenant with null");
      assertNull(legacy.host(), "the legacy mapping fills host with null");
      assertNull(legacy.requestedAccount(), "the legacy mapping fills requestedAccount with null");
      assertFalse(legacy.auditFields().containsKey("host"), legacy.auditFields().toString());
      assertFalse(legacy.auditFields().containsKey("requestedAccount"),
          legacy.auditFields().toString());
      audit.append(TenantId.DEFAULT, current);
    }
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      List<AuditEnvelope> stored = storage.auditEventStore().query(TenantId.DEFAULT,
          AuditQuery.ofType(EmergencyAccessRejected.class));
      assertEquals(2, stored.size(), stored::toString);
      assertNull(((EmergencyAccessRejected) stored.getFirst().event()).host(),
          "the record of " + RELEASE + " keeps its form after a write of this version");
      assertEquals(current, stored.getLast().event(), "the attributed refusal survives the reopen");
    }
  }

  private static EmergencyAccessRejected only(AuditEventStore audit, String envelopeId) {
    List<AuditEnvelope> stored = audit.query(TenantId.DEFAULT,
        AuditQuery.ofType(EmergencyAccessRejected.class));
    assertEquals(1, stored.size(), stored::toString);
    assertEquals(envelopeId, stored.getFirst().id());
    return assertInstanceOf(EmergencyAccessRejected.class, stored.getFirst().event());
  }

  /**
   * The class path of the child: this module's test classes, the released artefacts of
   * {@value #RELEASE}, and every other entry of the running class path except the jCustos
   * classes under test.
   */
  private static String releaseClassPath() throws URISyntaxException {
    Path released = Path.of(System.getProperty("basedir", "."), "target", "released-" + RELEASE);
    Path core = released.resolve("jCustos-core-" + RELEASE + ".jar");
    Path persistence = released.resolve("jCustos-persistence-eclipsestore-" + RELEASE + ".jar");
    assertTrue(Files.isRegularFile(core) && Files.isRegularFile(persistence),
        () -> "the build copies the released artefacts of " + RELEASE + " to " + released);
    Path testClasses = Path.of(EmergencyAuditWriter0860.class.getProtectionDomain()
        .getCodeSource().getLocation().toURI());
    List<String> entries = new ArrayList<>();
    entries.add(testClasses.toString());
    entries.add(core.toString());
    entries.add(persistence.toString());
    Stream.of(System.getProperty("java.class.path").split(File.pathSeparator))
        .filter(entry -> !entry.isBlank())
        .filter(entry -> !Path.of(entry).equals(testClasses))
        .filter(entry -> !entry.contains("jCustos-"))
        .forEach(entries::add);
    return String.join(File.pathSeparator, entries);
  }
}
