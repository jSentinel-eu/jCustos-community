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

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.webauthn.AttestationTrust;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyBinding;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyError;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyId;
import eu.jsentinel.jcustos.credential.webauthn.CeremonyKind;
import eu.jsentinel.jcustos.credential.webauthn.CredentialId;
import eu.jsentinel.jcustos.credential.webauthn.KeyStatus;
import eu.jsentinel.jcustos.credential.webauthn.KeyTransport;
import eu.jsentinel.jcustos.credential.webauthn.UserHandle;
import eu.jsentinel.jcustos.credential.webauthn.store.CeremonyRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.SecurityKeyStoreRefusal;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialRecord;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCeremonyStore;
import eu.jsentinel.jcustos.credential.webauthn.store.WebAuthnCredentialStore;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.CeremonyTablesWriter0860;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.ChildJvm;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * SC048 (CWE-362, CWE-367): 00.87.00 adds the removal epoch to the stored
 * {@link CeremonyRecord}, so the shape of the ceremony table changed. A registration ceremony
 * that 00.86.00 stored and that is still open at the upgrade is read through Eclipse Store's
 * legacy type mapping with the epoch {@code 0}; the key store starts at a random epoch, so the
 * registration is refused as overtaken by a reset - it fails closed and is started again. Since
 * SC052 the binding digest covers the origin, so the ceremony is already refused as
 * {@code BindingMismatch} by its own binding; the record is read below that check here. The
 * storage is written by {@link CeremonyTablesWriter0860} in a child JVM on the released
 * artefacts of {@value #RELEASE}. Synthetic data only.
 */
@DisplayName("SC048 - a registration ceremony stored by 00.86.00 lapses at the upgrade")
class CeremonyRecordLayoutCompatibilityTest {

  /** The release whose layout is read. */
  static final String RELEASE = "00.86.00";

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("the ceremony of " + RELEASE + " opens, is refused by its binding (SC052), and "
      + "its key is refused as overtaken")
  void openCeremonyOfTheReleaseFailsClosed() throws Exception {
    Path storageDir = tempDir.resolve("written-by-" + RELEASE);
    Files.createDirectories(storageDir);
    String ceremony;
    try (ChildJvm child = ChildJvm.start(releaseClassPath(), CeremonyTablesWriter0860.class,
        storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String components = child.nextLine();
      assertTrue(components.startsWith("record-components ")
              && components.endsWith(",credentialIds") && !components.contains("removalEpoch"),
          () -> "the record of " + RELEASE + ": " + components);
      String opened = child.nextLine();
      assertTrue(opened.startsWith("ceremony "), child::transcript);
      ceremony = opened.substring("ceremony ".length());
      assertEquals("written", child.nextLine(), child::transcript);
      assertEquals(0, child.awaitExit(), child::transcript);
    }

    CeremonyBinding binding = CeremonyBinding.of(CeremonyTablesWriter0860.SESSION_REF,
        CeremonyTablesWriter0860.ORIGIN);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      // SC052: the binding digest of 00.87.00 covers the origin as well, so the ceremony of the
      // release is no longer consumed by the same binding - it lapses before its epoch matters
      assertInstanceOf(CeremonyError.BindingMismatch.class, failure(
          storage.webAuthnCeremonyStore(Clock.systemUTC()).consume(TenantId.DEFAULT,
              new CeremonyId(ceremony), binding, CeremonyKind.REGISTRATION)));

      // SC048: read below the binding check, the legacy mapping fills the new component
      CeremonyRecord record = storage.singleUseTokenStore(CeremonyRecord.class,
              WebAuthnCeremonyStore.DEFAULT_MAX_PENDING_PER_BINDING)
          .find(WebAuthnCeremonyStore.purposeOf(CeremonyKind.REGISTRATION),
              WebAuthnCeremonyStore.lookupKey(new CeremonyId(ceremony)))
          .orElseThrow();
      assertEquals(Optional.of(SubjectId.of("alice")), record.subject());
      assertEquals(0L, record.removalEpoch(), "the legacy mapping fills the new component");

      WebAuthnCredentialStore keys = storage.webAuthnCredentialStore();
      Result<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> added =
          keys.addIfNotRemovedSince(key(), record.removalEpoch());
      if (added instanceof Result.Failure<WebAuthnCredentialRecord, SecurityKeyStoreRefusal> f) {
        assertInstanceOf(SecurityKeyStoreRefusal.Stale.class, f.error());
      } else {
        fail("the key of a ceremony stored before the epoch must be refused: " + added);
      }
      assertEquals(List.of(), keys.listFor(TenantId.DEFAULT, SubjectId.of("alice"),
          CeremonyTablesWriter0860.RP_ID));
      assertTrue(keys.addIfNotRemovedSince(key(), keys.removalEpoch()).isSuccess(),
          "a ceremony started after the upgrade registers");
    }
  }

  private static CeremonyError failure(Result<CeremonyRecord, CeremonyError> result) {
    if (result instanceof Result.Failure<CeremonyRecord, CeremonyError> f) {
      return f.error();
    }
    return fail("the ceremony of " + RELEASE + " must not be consumed: " + result);
  }

  private static WebAuthnCredentialRecord key() {
    return new WebAuthnCredentialRecord(TenantId.DEFAULT, SubjectId.of("alice"),
        CeremonyTablesWriter0860.RP_ID, new CredentialId(new byte[] {1, 9, 9, 9}),
        new UserHandle(new byte[UserHandle.LENGTH]), new byte[] {(byte) 0xA5, 1, 2, 3}, 0L,
        Optional.of(UUID.fromString("2fc0579f-8113-47ea-b116-bb5a8db9202a")),
        Set.of(KeyTransport.USB), "packed", AttestationTrust.TRUSTED_ANCHOR, Optional.empty(),
        true, false, false, "layout key", KeyStatus.ACTIVE, Instant.now(), Optional.empty(), 0L);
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
    Path testClasses = Path.of(CeremonyTablesWriter0860.class.getProtectionDomain()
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
