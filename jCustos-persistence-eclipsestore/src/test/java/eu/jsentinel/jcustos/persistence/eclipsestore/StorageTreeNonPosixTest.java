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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SL202 (CWE-276, CWE-778): on a filesystem without POSIX attributes the hardening of the
 * storage tree no longer falls away without a word. The JDK zip filesystem is a real filesystem
 * that offers only the {@code basic} and {@code zip} attribute views; the warnings are read from
 * what the real test logging binding (slf4j-simple) prints to {@code System.err}. No mocks.
 */
@DisplayName("SL202 - storage hardening on a filesystem without POSIX attributes")
class StorageTreeNonPosixTest {

  private static final String CODE = "persistence/storage-permissions";
  private static final String UNENFORCED = CODE + StorageTreeHardening.UNENFORCED_SUFFIX;
  private static final String BACKUP_UNENFORCED =
      "persistence/backup-permissions" + StorageTreeHardening.UNENFORCED_SUFFIX;

  @TempDir
  Path base;

  private FileSystem zip;

  @BeforeEach
  void openZipFileSystem() throws IOException {
    Path archive = base.resolve("volume.zip");
    zip = FileSystems.newFileSystem(URI.create("jar:" + archive.toUri()),
        Map.of("create", "true"));
    assertFalse(zip.supportedFileAttributeViews().contains("posix"),
        "sanity: the zip filesystem has no POSIX attributes");
  }

  @AfterEach
  void closeZipFileSystem() throws IOException {
    zip.close();
    System.clearProperty(StorageTreeHardening.STRICT_PERMISSIONS_PROPERTY);
  }

  /** What the logging binding prints to {@code System.err} while {@code action} runs. */
  private static synchronized String stderrOf(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static List<String> linesWith(String output, String code) {
    return output.lines().filter(line -> line.contains(code + ":")).toList();
  }

  @Test
  @DisplayName("hardenOwnerOnly and requireOwnerOnlyDirectory report the missing protection once, with code and path")
  void unenforcedPermissionsAreReportedOnce() {
    Path store = zip.getPath("/store");

    String output = stderrOf(() -> {
      StorageTreeHardening.hardenOwnerOnly(store, CODE, "the framework store");
      Path real = StorageTreeHardening.requireOwnerOnlyDirectory(store, CODE,
          "the framework store");
      assertEquals(store, real, "the real path on the zip filesystem is the path itself");
    });

    List<String> warnings = linesWith(output, UNENFORCED);
    assertEquals(1, warnings.size(), "one warning for the directory: " + output);
    assertTrue(warnings.getFirst().contains("WARN"), warnings.getFirst());
    assertTrue(warnings.getFirst().contains("/store"), warnings.getFirst());
    assertTrue(warnings.getFirst().contains("the framework store"), warnings.getFirst());
    assertTrue(Files.isDirectory(store), "the directory is created all the same");
  }

  @Test
  @DisplayName("a path that is not a directory is refused there as well")
  void fileIsRefused() throws IOException {
    Path file = Files.writeString(zip.getPath("/a-file"), "x");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnlyDirectory(file, CODE, "the store"));
    assertTrue(refused.getMessage().startsWith(CODE + ": "), refused.getMessage());
    assertTrue(refused.getMessage().contains("is not a directory"), refused.getMessage());
  }

  @Test
  @DisplayName("a backup into a target without POSIX attributes reports the target")
  void backupTargetIsReported() {
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("posix"),
        "the live storage is opened on the default POSIX filesystem");
    Path target = zip.getPath("/backup");
    String output;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      storage.sessionStore();
      output = stderrOf(() -> {
        try {
          storage.backupTo(target);
        } catch (RuntimeException exportFailed) {
          // whether Eclipse Store can export into a zip filesystem is not what is tested here
        }
      });
    }
    List<String> warnings = linesWith(output, BACKUP_UNENFORCED);
    assertEquals(1, warnings.size(), "one warning for the backup target: " + output);
    assertTrue(warnings.getFirst().contains("/backup"), warnings.getFirst());
  }

  @Test
  @DisplayName("on POSIX nothing is reported as unenforced: an open directory is restricted, a written one refused, as before")
  void posixDirectoryIsStillRestricted() throws IOException {
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("posix"),
        "the counter-check needs a POSIX filesystem");
    Path open = Files.createDirectory(base.resolve("group-readable"));
    Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxr-x---"));

    String output = stderrOf(() -> StorageTreeHardening.hardenOwnerOnly(open, CODE, "the store"));

    assertTrue(linesWith(output, UNENFORCED).isEmpty(), output);
    assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(open));

    Path written = Files.createDirectory(base.resolve("group-writable"));
    Files.createDirectory(written.resolve("channel_0"));
    Files.setPosixFilePermissions(written, PosixFilePermissions.fromString("rwxrwx---"));
    String refusalOutput = stderrOf(() -> assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnlyDirectory(written, CODE, "the store")));
    assertTrue(linesWith(refusalOutput, UNENFORCED).isEmpty(), refusalOutput);
    assertEquals(PosixFilePermissions.fromString("rwxrwx---"),
        Files.getPosixFilePermissions(written), "a refused directory is not changed");
  }

  @Test
  @DisplayName("with the strict switch the strict check refuses a directory whose protection cannot be enforced")
  void strictSwitchRefuses() {
    System.setProperty(StorageTreeHardening.STRICT_PERMISSIONS_PROPERTY, "true");
    Path store = zip.getPath("/strict");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnlyDirectory(store, CODE, "the store"));
    assertTrue(refused.getMessage().startsWith(CODE + ": "), refused.getMessage());
    assertTrue(refused.getMessage().contains("cannot be enforced"), refused.getMessage());

    String output = stderrOf(() -> assertDoesNotThrow(
        () -> StorageTreeHardening.hardenOwnerOnly(zip.getPath("/lenient"), CODE, "the store"),
        "the best-effort variant reports and does not throw"));
    assertEquals(1, linesWith(output, CODE).size(), output);
  }
}
