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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.UserVerification;
import eu.jsentinel.jcustos.credential.webauthn.policy.AcceptedKeyClass;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonySpec;
import eu.jsentinel.jcustos.credential.webauthn.store.OpenedCeremony;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.EclipseStoreJCustosStorage;

import java.nio.file.Path;
import java.time.Clock;
import java.util.Arrays;
import java.util.Set;

/**
 * Writes a security store with an open registration ceremony in the layout of 00.86.00 (SC048):
 * run in a child JVM whose class path carries the released artefacts {@code jCustos-core} and
 * {@code jCustos-persistence-eclipsestore} 00.86.00 instead of the ones under test. Its
 * {@code CeremonyRecord} has no removal epoch yet. It uses only public API that exists unchanged
 * in both releases, so it is compiled with the tests and linked against the 00.86.00 classes when
 * it runs. Synthetic data only.
 *
 * <p>Protocol (lines with {@link ChildJvm#PREFIX}): {@code storage-class <code source>} - where
 * the storage class was loaded from; {@code record-components <names>} - the components of the
 * released {@code CeremonyRecord}; {@code ceremony <id>} - the id of the open registration of
 * {@code alice}, bound to {@link #SESSION_REF}; {@code written}.</p>
 */
public final class CeremonyTablesWriter0860 {

  /** The session the ceremony is bound to. */
  public static final String SESSION_REF = "layout-0860-session";
  /** The origin of the binding. */
  public static final String ORIGIN = "https://login.example.org";
  /** The RP ID of the ceremony. */
  public static final String RP_ID = "login.example.org";

  private CeremonyTablesWriter0860() {
  }

  /**
   * @param args the empty storage directory
   */
  public static void main(String[] args) throws Exception {
    Path directory = Path.of(args[0]);
    OpenedCeremony opened;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory)) {
      WebAuthnCeremonyStore ceremonies = storage.webAuthnCeremonyStore(Clock.systemUTC());
      opened = ceremonies.open(TenantId.DEFAULT, CeremonyBinding.of(SESSION_REF, ORIGIN),
          CeremonySpec.registration(CeremonyKind.REGISTRATION, RP_ID, SubjectId.of("alice"),
              new UserHandle(new byte[UserHandle.LENGTH]), UserVerification.REQUIRED,
              new AcceptedKeyClass.DeviceBound(), Set.of())).getOrThrow();
    }
    System.out.println(ChildJvm.PREFIX + "storage-class " + EclipseStoreJCustosStorage.class
        .getProtectionDomain().getCodeSource().getLocation());
    Class<?> record = Class.forName(
        "eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord");
    System.out.println(ChildJvm.PREFIX + "record-components " + String.join(",", Arrays.stream(
        record.getRecordComponents()).map(java.lang.reflect.RecordComponent::getName).toList()));
    System.out.println(ChildJvm.PREFIX + "ceremony " + opened.id().value());
    System.out.println(ChildJvm.PREFIX + "written");
  }
}
