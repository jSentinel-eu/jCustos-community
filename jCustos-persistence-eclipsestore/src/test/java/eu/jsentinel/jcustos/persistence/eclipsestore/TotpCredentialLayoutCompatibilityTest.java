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

import eu.jsentinel.jcustos.authentication.totp.AesGcmTotpSecretCipher;
import eu.jsentinel.jcustos.authentication.totp.EncryptedSecret;
import eu.jsentinel.jcustos.authentication.totp.TotpAlgorithm;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialId;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialRecord;
import eu.jsentinel.jcustos.authentication.totp.TotpCredentialStore;
import eu.jsentinel.jcustos.authentication.totp.TotpParameters;
import eu.jsentinel.jcustos.authentication.totp.TotpSecrets;
import eu.jsentinel.jcustos.authentication.totp.TotpVerifier;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.token.Sha256TokenHasher;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.ChildJvm;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.TokenTablesReader0850;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.TokenTablesWriter0850;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T2: a security store written by 00.85.00 receives the TOTP table on the first call of
 * {@code totpCredentialStore()}; until a credential is stored it stays readable for 00.85.00,
 * the first stored credential is the documented one-way step (rollback-boundaries.md). The
 * storage is written by {@link TokenTablesWriter0850} in a child JVM on the released artefacts
 * of {@value SingleUseTokenLayoutCompatibilityTest#RELEASE} and read back by
 * {@link TokenTablesReader0850} the same way. Synthetic data only.
 */
@DisplayName("T2 - TOTP credentials in a storage written by 00.85.00 and the rollback boundary")
class TotpCredentialLayoutCompatibilityTest {

  private static final String RELEASE = SingleUseTokenLayoutCompatibilityTest.RELEASE;

  @TempDir
  Path tempDir;

  private Path storageDir;

  @BeforeEach
  void writeStorageWithTheRelease() throws Exception {
    storageDir = tempDir.resolve("written-by-" + RELEASE);
    Files.createDirectories(storageDir);
    try (ChildJvm child = ChildJvm.start(SingleUseTokenLayoutCompatibilityTest.releaseClassPath(),
        TokenTablesWriter0850.class, storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String fields = child.nextLine();
      assertTrue(fields.startsWith("tables-fields ") && !fields.contains("totpCredentials"),
          () -> "the layout of " + RELEASE + ": " + fields);
      assertEquals("written", child.nextLine(), child::transcript);
      assertEquals(0, child.awaitExit(), child::transcript);
    }
  }

  @Test
  @DisplayName("the first call creates the empty table; the storage stays readable for " + RELEASE)
  void emptyTableKeepsTheStorageReadable() throws Exception {
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      assertNull(storage.tables().totpCredentials, "opening alone creates no TOTP table");
      TotpCredentialStore store = storage.totpCredentialStore();
      assertNotNull(storage.tables().totpCredentials);
      assertEquals(Optional.empty(), store.find(TenantId.DEFAULT, SubjectId.of("alice")));
      assertTrue(store.advanceLastStep(record(new byte[] {1}), 1, Instant.EPOCH).isFailure());
    }
    assertEquals("opened alice-open=true", readWithTheRelease(),
        "no credential was stored, so the release opens the storage");
  }

  @Test
  @DisplayName("a stored credential survives the reopen with this version, and " + RELEASE
      + " refuses the storage from then on")
  void firstCredentialIsThePointOfNoReturn() throws Exception {
    byte[] key = new byte[AesGcmTotpSecretCipher.KEY_BYTES];
    new SecureRandom().nextBytes(key);
    AesGcmTotpSecretCipher cipher = AesGcmTotpSecretCipher.builder()
        .activeKey("totp-2026", key).build();
    byte[] secret = TotpSecrets.generate(TotpAlgorithm.SHA1, new SecureRandom());
    TotpCredentialId enrolment = new TotpCredentialId("e1");
    EncryptedSecret sealed = cipher.seal(secret, TotpCredentialRecord.associatedData(
        TenantId.DEFAULT, SubjectId.of("alice"), enrolment)).getOrThrow();
    TotpCredentialRecord alice = TotpCredentialRecord.activated(TenantId.DEFAULT,
        SubjectId.of("alice"), enrolment, TotpParameters.DEFAULT, sealed,
        TotpVerifier.NO_ACCEPTED_STEP, Instant.parse("2026-12-13T10:00:00Z"));

    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      TotpCredentialStore store = storage.totpCredentialStore();
      store.activate(alice).getOrThrow();
      store.advanceLastStep(alice, 42L, Instant.parse("2026-12-13T10:00:05Z")).getOrThrow();
    }
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(storageDir)) {
      TotpCredentialRecord found = storage.totpCredentialStore()
          .find(TenantId.DEFAULT, SubjectId.of("alice")).orElseThrow();
      assertEquals(42L, found.lastAcceptedStep());
      assertEquals(1L, found.version());
      assertArrayEquals(secret, cipher.open(found.sealed(), found.associatedData()).getOrThrow());
      assertTrue(storage.passwordResetTokenStore().findByHash(
              new Sha256TokenHasher().hash("reset-alice".toCharArray())).isPresent(),
          "the data of the release are untouched");
    }

    String outcome = readWithTheRelease();
    assertTrue(outcome.startsWith("refused ") && outcome.contains("Missing runtime type"),
        () -> "the documented one-way step (rollback-boundaries.md): " + outcome);
  }

  private static TotpCredentialRecord record(byte[] ciphertext) {
    return TotpCredentialRecord.activated(TenantId.DEFAULT, SubjectId.of("alice"),
        new TotpCredentialId("e0"), TotpParameters.DEFAULT,
        new EncryptedSecret("k", new byte[12], ciphertext), TotpVerifier.NO_ACCEPTED_STEP,
        Instant.EPOCH);
  }

  /** Opens the storage in a child JVM on the released artefacts and returns its verdict. */
  private String readWithTheRelease() throws Exception {
    try (ChildJvm child = ChildJvm.start(SingleUseTokenLayoutCompatibilityTest.releaseClassPath(),
        TokenTablesReader0850.class, storageDir.toString())) {
      String storageClass = child.nextLine();
      assertTrue(storageClass.contains("jCustos-persistence-eclipsestore-" + RELEASE + ".jar"),
          () -> "the child ran on the released classes: " + storageClass);
      String outcome = child.nextLine();
      assertEquals(0, child.awaitExit(), child::transcript);
      return outcome;
    }
  }
}
