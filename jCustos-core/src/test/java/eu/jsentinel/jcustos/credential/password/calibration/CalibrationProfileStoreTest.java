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
package eu.jsentinel.jcustos.credential.password.calibration;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2Defaults;
import eu.jsentinel.jcustos.credential.password.pbkdf2.Pbkdf2ParameterNames;
import eu.jsentinel.jcustos.credential.password.policy.DefaultPasswordHashPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class CalibrationProfileStoreTest {

  private final CalibrationProfileStore store = new CalibrationProfileStore();

  private static CalibrationProfile sampleProfile() {
    Map<String, String> params = new LinkedHashMap<>();
    params.put(Pbkdf2ParameterNames.ITERATIONS, "750000");
    params.put(Pbkdf2ParameterNames.KEY_LENGTH, "32");
    return new CalibrationProfile(
        Pbkdf2ParameterNames.ALGORITHM,
        Pbkdf2ParameterNames.PROVIDER_ID,
        params,
        250L,
        247L,
        Instant.parse("2026-06-01T12:34:56Z"));
  }

  private static boolean posix() {
    return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
  }

  /** Hand-written test files get the permissions the store writes (SC036). */
  private static void ownerOnly(Path file) throws IOException {
    if (posix()) {
      Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
    }
  }

  private static String validProfileText() {
    return "algorithm=PBKDF2WithHmacSHA256\n"
        + "providerId=pbkdf2-jdk\n"
        + "targetMillis=250\n"
        + "measuredMillis=247\n"
        + "calibratedAt=2026-06-01T12:34:56Z\n"
        + "param.i=750000\n";
  }

  private static void assertRefused(Runnable action) {
    IllegalStateException refused = assertThrows(IllegalStateException.class, action::run);
    assertTrue(refused.getMessage().startsWith(CalibrationProfileStore.REFUSED_CODE),
        refused.getMessage());
  }

  @Test
  @DisplayName("save followed by load reproduces the same profile")
  void roundtrip(@TempDir Path tmp) {
    Path file = tmp.resolve("profile.properties");
    CalibrationProfile original = sampleProfile();
    store.save(original, file);
    CalibrationProfile reloaded = store.load(file);
    assertEquals(original, reloaded);
  }

  @Test
  @DisplayName("Saved file is deterministic across saves (no spurious diffs)")
  void deterministicSerialisation(@TempDir Path tmp) throws Exception {
    Path file = tmp.resolve("profile.properties");
    CalibrationProfile profile = sampleProfile();
    store.save(profile, file);
    String first = Files.readString(file);
    store.save(profile, file);
    String second = Files.readString(file);
    assertEquals(first, second,
        "two saves of the same profile must produce byte-identical files");
  }

  @Test
  @DisplayName("load rejects a missing file with UncheckedIOException")
  void missingFileRejected(@TempDir Path tmp) {
    Path file = tmp.resolve("absent.properties");
    assertThrows(RuntimeException.class, () -> store.load(file));
  }

  @Test
  @DisplayName("load rejects a malformed file without substituting defaults (CWE-754)")
  void malformedFileRejected(@TempDir Path tmp) throws Exception {
    Path file = tmp.resolve("broken.properties");
    Files.writeString(file, "algorithm=PBKDF2WithHmacSHA256\n");
    ownerOnly(file);
    // missing providerId / targetMillis / measuredMillis / calibratedAt
    assertThrows(IllegalArgumentException.class, () -> store.load(file));
  }

  @Test
  @DisplayName("load rejects a malformed calibratedAt timestamp")
  void malformedTimestampRejected(@TempDir Path tmp) throws Exception {
    Path file = tmp.resolve("badts.properties");
    Files.writeString(file,
        "algorithm=PBKDF2WithHmacSHA256\n"
            + "providerId=pbkdf2-jdk\n"
            + "targetMillis=250\n"
            + "measuredMillis=247\n"
            + "calibratedAt=not-an-instant\n"
            + "param.i=750000\n");
    ownerOnly(file);
    assertThrows(IllegalArgumentException.class, () -> store.load(file));
  }

  @Test
  @DisplayName("Reloading the same profile twice yields the exact same parameters (no auto-recalibration)")
  void noAutoRecalibrationOnReload(@TempDir Path tmp) {
    Path file = tmp.resolve("stable.properties");
    CalibrationProfile profile = sampleProfile();
    store.save(profile, file);
    CalibrationProfile first = store.load(file);
    CalibrationProfile second = store.load(file);
    assertEquals(first.parameters(), second.parameters());
    assertEquals(first.calibratedAt(), second.calibratedAt(),
        "loading must never overwrite calibratedAt with 'now'");
  }

  @Test
  @DisplayName("CalibrationProfile rejects blank algorithm / non-positive targetMillis")
  void invariants() {
    assertThrows(IllegalArgumentException.class,
        () -> new CalibrationProfile(" ", "pbkdf2-jdk",
            Map.of("i", "1000"), 100L, 90L, Instant.now()));
    assertThrows(IllegalArgumentException.class,
        () -> new CalibrationProfile("PBKDF2WithHmacSHA256", "pbkdf2-jdk",
            Map.of("i", "1000"), 0L, 90L, Instant.now()));
  }

  @Test
  @DisplayName("Parameter map of a saved profile is unmodifiable after roundtrip")
  void parametersUnmodifiable(@TempDir Path tmp) {
    Path file = tmp.resolve("p.properties");
    store.save(sampleProfile(), file);
    CalibrationProfile reloaded = store.load(file);
    assertThrows(UnsupportedOperationException.class,
        () -> reloaded.parameters().put("evil", "x"));
    assertTrue(reloaded.parameters().containsKey(Pbkdf2ParameterNames.ITERATIONS));
  }

  @Nested
  @DisplayName("SC036 - file rules of save and load")
  class FileTrust {

    @Test
    @DisplayName("a link planted at the old fixed temporary name is not followed")
    void linkAtTheOldTemporaryNameIsNotFollowed(@TempDir Path dir) throws Exception {
      Path sentinel = dir.resolve("sentinel.txt");
      Files.writeString(sentinel, "ORIGINAL");
      Files.createSymbolicLink(dir.resolve("kdf.properties.tmp"), sentinel);
      Path profile = dir.resolve("kdf.properties");

      store.save(sampleProfile(), profile);

      assertEquals("ORIGINAL", Files.readString(sentinel));
      assertFalse(Files.isSymbolicLink(profile));
      assertTrue(Files.isRegularFile(profile, LinkOption.NOFOLLOW_LINKS));
      if (posix()) {
        assertEquals("rw-------",
            PosixFilePermissions.toString(Files.getPosixFilePermissions(profile)));
      }
      assertEquals(sampleProfile(), store.load(profile));
    }

    @Test
    @DisplayName("a symbolic link at the profile path is refused by save and left alone")
    void linkAtTheProfilePathIsRefusedBySave(@TempDir Path dir) throws Exception {
      Path sentinel = dir.resolve("sentinel.txt");
      Files.writeString(sentinel, "ORIGINAL");
      Path profile = dir.resolve("kdf.properties");
      Files.createSymbolicLink(profile, sentinel);

      assertRefused(() -> store.save(sampleProfile(), profile));
      assertEquals("ORIGINAL", Files.readString(sentinel));
      assertTrue(Files.isSymbolicLink(profile));
    }

    @Test
    @DisplayName("a link swapped in for the temporary file after its creation is not followed (RF06)")
    void linkSwappedInForTheTemporaryFileIsNotFollowed(@TempDir Path dir) throws Exception {
      // deleting the open temporary file is a POSIX file-system behaviour
      assumeTrue(posix());
      Path sentinel = dir.resolve("sentinel.txt");
      Files.writeString(sentinel, "ORIGINAL");
      Path profile = dir.resolve("kdf.properties");
      CalibrationProfileStore racing = new CalibrationProfileStore(
          new CalibrationProfileStore.FileSteps() {
            @Override
            public void afterCreate(Path temporary) throws IOException {
              // the race of another account that may write the directory
              Files.delete(temporary);
              Files.createSymbolicLink(temporary, sentinel);
            }
          });

      assertRefused(() -> racing.save(sampleProfile(), profile));

      assertEquals("ORIGINAL", Files.readString(sentinel));
      assertFalse(Files.exists(profile, LinkOption.NOFOLLOW_LINKS));
      try (Stream<Path> entries = Files.list(dir)) {
        assertEquals(List.of(sentinel.getFileName()),
            entries.map(Path::getFileName).toList(),
            "the swapped-in link is removed, the file it points to stays");
      }
    }

    @Test
    @DisplayName("a profile replaced right after the move is not reported as saved (RF06)")
    void profileReplacedAfterTheMoveIsRefused(@TempDir Path dir) throws Exception {
      Path sentinel = dir.resolve("sentinel.txt");
      Files.writeString(sentinel, "ORIGINAL");
      Path profile = dir.resolve("kdf.properties");
      CalibrationProfileStore racing = new CalibrationProfileStore(
          new CalibrationProfileStore.FileSteps() {
            @Override
            public void moveAtomically(Path source, Path target) throws IOException {
              CalibrationProfileStore.FileSteps.SYSTEM.moveAtomically(source, target);
              Files.delete(target);
              Files.createSymbolicLink(target, sentinel);
            }
          });

      assertRefused(() -> racing.save(sampleProfile(), profile));

      assertEquals("ORIGINAL", Files.readString(sentinel));
    }

    @Test
    @DisplayName("a successful save leaves no temporary file behind")
    void noTemporaryFilesRemain(@TempDir Path dir) throws Exception {
      Path profile = dir.resolve("kdf.properties");
      store.save(sampleProfile(), profile);
      store.save(sampleProfile(), profile);
      try (Stream<Path> entries = Files.list(dir)) {
        assertEquals(List.of(profile.getFileName()),
            entries.map(Path::getFileName).toList());
      }
    }

    @Test
    @DisplayName("missing parent directories are created owner-only")
    void parentDirectoriesAreOwnerOnly(@TempDir Path dir) throws Exception {
      assumeTrue(posix());
      Path profile = dir.resolve("a").resolve("b").resolve("kdf.properties");
      store.save(sampleProfile(), profile);
      assertEquals("rwx------", PosixFilePermissions.toString(
          Files.getPosixFilePermissions(dir.resolve("a"))));
      assertEquals("rwx------", PosixFilePermissions.toString(
          Files.getPosixFilePermissions(dir.resolve("a").resolve("b"))));
    }

    @Test
    @DisplayName("a profile writable by group or others is refused; a readable one is loaded")
    void foreignWritableProfileIsRefused(@TempDir Path dir) throws Exception {
      assumeTrue(posix());
      Path profile = dir.resolve("kdf.properties");
      store.save(sampleProfile(), profile);

      Files.setPosixFilePermissions(profile, PosixFilePermissions.fromString("rw-rw-rw-"));
      assertRefused(() -> store.load(profile));
      Files.setPosixFilePermissions(profile, PosixFilePermissions.fromString("rw-----w-"));
      assertRefused(() -> store.load(profile));

      Files.setPosixFilePermissions(profile, PosixFilePermissions.fromString("rw-r--r--"));
      assertEquals(sampleProfile(), store.load(profile));
    }

    @Test
    @DisplayName("load refuses a symbolic link to a valid profile")
    void linkIsRefusedByLoad(@TempDir Path dir) throws Exception {
      Path real = dir.resolve("real.properties");
      store.save(sampleProfile(), real);
      Path link = dir.resolve("kdf.properties");
      Files.createSymbolicLink(link, real);
      assertRefused(() -> store.load(link));
    }

    @Test
    @DisplayName("load refuses a profile with a second name (hard link)")
    void hardLinkIsRefused(@TempDir Path dir) throws Exception {
      assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"));
      Path real = dir.resolve("real.properties");
      store.save(sampleProfile(), real);
      Files.createLink(dir.resolve("second-name.properties"), real);
      assertRefused(() -> store.load(real));
    }

    @Test
    @DisplayName("load refuses a profile larger than 16 KiB")
    void oversizedProfileIsRefused(@TempDir Path dir) throws Exception {
      Path profile = dir.resolve("kdf.properties");
      Files.writeString(profile, validProfileText() + "#" + "x".repeat(64 * 1024) + "\n");
      ownerOnly(profile);
      assertRefused(() -> store.load(profile));
    }

    @Test
    @DisplayName("escaped keys and values survive the round trip; a line break injects nothing")
    void escapingSurvivesTheRoundTrip(@TempDir Path dir) {
      Map<String, String> params = new LinkedHashMap<>();
      params.put("x:y", "7");
      params.put("a=b", "8");
      params.put(Pbkdf2ParameterNames.ITERATIONS, "750000");
      CalibrationProfile tricky = new CalibrationProfile(
          "PBKDF2WithHmacSHA256\nparam.l=1", "pbkdf2-jdk\\x", params, 250L, 247L,
          Instant.parse("2026-06-01T12:34:56Z"));
      Path profile = dir.resolve("kdf.properties");

      store.save(tricky, profile);
      CalibrationProfile loaded = store.load(profile);

      assertEquals(tricky, loaded);
      assertFalse(loaded.parameters().containsKey(Pbkdf2ParameterNames.KEY_LENGTH),
          "a line break in a value must not inject a parameter");
    }

    @Test
    @DisplayName("a parameter value that is no integer is refused by save and by load")
    void nonIntegerParameterIsRefused(@TempDir Path dir) throws Exception {
      CalibrationProfile injected = new CalibrationProfile(
          Pbkdf2ParameterNames.ALGORITHM, Pbkdf2ParameterNames.PROVIDER_ID,
          Map.of("x", "1\nparam.i=1"), 250L, 247L, Instant.parse("2026-06-01T12:34:56Z"));
      assertThrows(IllegalArgumentException.class,
          () -> store.save(injected, dir.resolve("injected.properties")));

      Path profile = dir.resolve("kdf.properties");
      Files.writeString(profile, validProfileText().replace("param.i=750000", "param.i=abc"));
      ownerOnly(profile);
      assertThrows(IllegalArgumentException.class, () -> store.load(profile));
    }

    @Test
    @DisplayName("requireWithin refuses a loaded PBKDF2 profile below the provider minimum")
    void requireWithinRefusesWeakParameters(@TempDir Path dir) throws Exception {
      Path profile = dir.resolve("kdf.properties");
      Files.writeString(profile, validProfileText().replace("param.i=750000", "param.i=1"));
      ownerOnly(profile);
      CalibrationProfile weak = store.load(profile);

      Result<CalibrationProfile, String> checked = weak.requireWithin(
          Pbkdf2Defaults.minimumParameters(), Pbkdf2Defaults.maximumParameters());
      assertTrue(checked.isFailure());
      String reason = checked.fold(ok -> "", why -> why);
      assertTrue(reason.contains("i=1"), reason);
      assertTrue(reason.contains(Integer.toString(Pbkdf2Defaults.MIN_ITERATIONS)), reason);

      assertTrue(sampleProfile().requireWithin(
          Pbkdf2Defaults.minimumParameters(), Pbkdf2Defaults.maximumParameters()).isSuccess());

      // SB24 already refuses such defaults when the policy is built with the reference minimum
      IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
          () -> DefaultPasswordHashPolicy.builder()
              .policyVersion(1)
              .preferredAlgorithm(Pbkdf2ParameterNames.ALGORITHM)
              .preferredProviderId(Pbkdf2ParameterNames.PROVIDER_ID)
              .defaultParameters(Pbkdf2ParameterNames.ALGORITHM, weak.parameters())
              .minimumParameters(Pbkdf2ParameterNames.ALGORITHM,
                  Pbkdf2Defaults.minimumParameters())
              .maximumParameters(Pbkdf2ParameterNames.ALGORITHM,
                  Pbkdf2Defaults.maximumParameters())
              .build());
      assertTrue(refused.getMessage().contains("is below its own minimum " + Pbkdf2Defaults.MIN_ITERATIONS),
          refused.getMessage());
    }
  }
}
