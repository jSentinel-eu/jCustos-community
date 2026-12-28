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
package eu.jsentinel.jcustos.persistence.eclipsestore.testsupport;

import eu.jsentinel.jcustos.audit.EmergencyAccessRejected;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;

/**
 * Writes a security store with one {@link EmergencyAccessRejected} audit record in the layout of
 * 00.86.00 (SC066): run in a child JVM whose class path carries the released artefacts
 * {@code jCustos-core} and {@code jCustos-persistence-eclipsestore} 00.86.00 instead of the ones
 * under test. Its record has the five components of 00.86.00 - no {@code tenant} (SC011), no
 * {@code host} and no {@code requestedAccount} (SC066). It uses only public API that exists
 * unchanged in both releases, so it is compiled with the tests and linked against the 00.86.00
 * classes when it runs. Synthetic data only.
 *
 * <p>Protocol (lines with {@link ChildJvm#PREFIX}): {@code storage-class <code source>} - where
 * the storage class was loaded from; {@code record-components <names>} - the components of the
 * released {@code EmergencyAccessRejected}; {@code envelope <id>} - the id of the stored audit
 * envelope; {@code written}.</p>
 */
public final class EmergencyAuditWriter0860 {

  /** The time of the stored refusal. */
  public static final Instant TIMESTAMP = Instant.parse("2026-12-01T09:30:00Z");
  /** The subject of the stored refusal. */
  public static final String SUBJECT = "alice";
  /** The session reference of the stored refusal. */
  public static final String SESSION_REF = "sref-layout-0860";
  /** The number of refusals the stored record stands for. */
  public static final int REFUSALS = 3;

  private EmergencyAuditWriter0860() {
  }

  /**
   * @param args the empty storage directory
   */
  public static void main(String[] args) throws Exception {
    Path directory = Path.of(args[0]);
    String envelope;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory)) {
      envelope = storage.auditEventStore().append(TenantId.DEFAULT,
          new EmergencyAccessRejected(TIMESTAMP, SUBJECT,
              EmergencyAccessRejected.Reason.PUK_INVALID, SESSION_REF, REFUSALS)).id();
    }
    System.out.println(ChildJvm.PREFIX + "storage-class " + EclipseStoreJCustosStorage.class
        .getProtectionDomain().getCodeSource().getLocation());
    System.out.println(ChildJvm.PREFIX + "record-components " + String.join(",", Arrays.stream(
        EmergencyAccessRejected.class.getRecordComponents())
        .map(java.lang.reflect.RecordComponent::getName).toList()));
    System.out.println(ChildJvm.PREFIX + "envelope " + envelope);
    System.out.println(ChildJvm.PREFIX + "written");
  }
}
