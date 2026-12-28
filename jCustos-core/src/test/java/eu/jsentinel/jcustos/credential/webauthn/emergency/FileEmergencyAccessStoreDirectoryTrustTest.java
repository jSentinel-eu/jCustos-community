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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC041 (00.87.00, CWE-367, CWE-59, CWE-732): the emergency access store judges the directory of
 * its file, binds the read to the checked file and never follows or installs a link in place of
 * its temporary file. Real file system under {@code @TempDir}, the package-private
 * {@code FileSteps} seam for the steps a race would hit; no mocks.
 */
@DisplayName("SC041 - FileEmergencyAccessStore trusts its directory only under the rules")
class FileEmergencyAccessStoreDirectoryTrustTest {

  static final Instant T0 = Instant.parse("2026-12-22T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final String UNCHANGED = "UNCHANGED";

  @TempDir
  Path root;

  static EmergencyPukRecord first(String hash) {
    return EmergencyPukRecord.first(TENANT, hash, T0);
  }

  static boolean posix(Path path) {
    return path.getFileSystem().supportedFileAttributeViews().contains("posix");
  }

  static boolean unix(Path path) {
    return path.getFileSystem().supportedFileAttributeViews().contains("unix");
  }

  Path directoryWithMode(String name, String permissions) throws IOException {
    Path directory = Files.createDirectory(root.resolve(name));
    Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString(permissions));
    return directory;
  }

  static FileEmergencyAccessStore storeIn(Path directory) {
    return new FileEmergencyAccessStore(directory.resolve("emergency-access.properties"));
  }

  @Test
  @DisplayName("a world-writable directory without the sticky bit is refused")
  void worldWritableDirectory_isRefused() throws IOException {
    assumeTrue(posix(root));
    Path data = directoryWithMode("data", "rwxrwxrwx");
    FileEmergencyAccessStore store = storeIn(data);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> store.findPuk(TENANT));
    assertTrue(refused.getMessage().contains(data.toString()), refused.getMessage());
    assertTrue(refused.getMessage().contains("group or others"), refused.getMessage());
    assertThrows(IllegalStateException.class, () -> store.installPuk(first("hash-1")));
    assertFalse(Files.exists(data.resolve("emergency-access.properties.lock")),
        "refused before the lock file is opened");
  }

  @Test
  @DisplayName("a world-writable directory with the sticky bit is accepted")
  void stickyDirectory_isAccepted() throws IOException {
    assumeTrue(unix(root));
    Path data = Files.createDirectory(root.resolve("data"));
    Files.setAttribute(data, "unix:mode", 01777);
    assumeTrue(((Integer) Files.getAttribute(data, "unix:mode") & 01000) != 0,
        "the file system keeps the sticky bit");
    FileEmergencyAccessStore store = storeIn(data);

    assertTrue(store.installPuk(first("hash-1")));
    assertEquals("hash-1", store.findPuk(TENANT).orElseThrow().pukHash());
  }

  @Test
  @DisplayName("a group-writable directory (0770) is refused; 0750 and 0700 are accepted")
  void groupWritableDirectory_isRefused() throws IOException {
    assumeTrue(posix(root));
    assertThrows(IllegalStateException.class,
        () -> storeIn(directoryWithMode("group", "rwxrwx---")).findPuk(TENANT));
    assertTrue(storeIn(directoryWithMode("readable", "rwxr-x---")).installPuk(first("hash-1")));
    assertTrue(storeIn(directoryWithMode("private", "rwx------")).installPuk(first("hash-1")));
  }

  @Test
  @DisplayName("a directory that is a symbolic link is refused")
  void linkedDirectory_isRefused() throws IOException {
    assumeTrue(posix(root));
    Path real = directoryWithMode("real", "rwx------");
    Path data = Files.createSymbolicLink(root.resolve("data"), real);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> storeIn(data).findPuk(TENANT));
    assertTrue(refused.getMessage().contains("symbolic link"), refused.getMessage());
    assertTrue(storeIn(real).installPuk(first("hash-1")), "the real directory is accepted");
  }

  @Test
  @DisplayName("a link put in place of the temporary file at the move is reported, not taken for "
      + "a stored PUK")
  void temporaryReplacedBeforeMove_isNotInstalled() throws IOException {
    assumeTrue(posix(root));
    Path data = directoryWithMode("data", "rwx------");
    Path sentinel = Files.writeString(root.resolve("sentinel.txt"), UNCHANGED);
    FileEmergencyAccessStore.FileSteps swapping = new FileEmergencyAccessStore.FileSteps() {
      @Override
      public void moveAtomically(Path source, Path target) throws IOException {
        Files.delete(source);
        Files.createSymbolicLink(source, sentinel);
        FileEmergencyAccessStore.FileSteps.SYSTEM.moveAtomically(source, target);
      }

      @Override
      public void syncDirectory(Path directory) throws IOException {
        FileEmergencyAccessStore.FileSteps.SYSTEM.syncDirectory(directory);
      }
    };
    Path file = data.resolve("emergency-access.properties");
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(file,
        FileEmergencyAccessStore.MAX_COUNTERS, swapping);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> store.installPuk(first("hash-1")),
        "a PUK that was not stored is never reported as installed");
    assertTrue(refused.getMessage().contains("replaced while it was written"),
        refused.getMessage());
    assertEquals(UNCHANGED, Files.readString(sentinel));
    // the rename itself cannot be guarded without a pinned directory: the store fails closed
    // on the entry that took its place instead of reading through it or replacing it silently
    assertThrows(IllegalStateException.class,
        () -> new FileEmergencyAccessStore(file).findPuk(TENANT));
    assertEquals(UNCHANGED, Files.readString(sentinel));
  }

  @Test
  @DisplayName("an entry already at the chosen temporary name is not followed; a new name is "
      + "chosen")
  void plantedTemporaryLink_isNotFollowed() throws IOException {
    assumeTrue(posix(root));
    Path data = directoryWithMode("data", "rwx------");
    Path sentinel = Files.writeString(root.resolve("sentinel.txt"), UNCHANGED);
    String planted = "planted";
    Files.createSymbolicLink(data.resolve(".emergency-access-" + planted + ".tmp"), sentinel);
    AtomicBoolean first = new AtomicBoolean(true);
    FileEmergencyAccessStore.FileSteps naming = new FileEmergencyAccessStore.FileSteps() {
      @Override
      public void moveAtomically(Path source, Path target) throws IOException {
        FileEmergencyAccessStore.FileSteps.SYSTEM.moveAtomically(source, target);
      }

      @Override
      public void syncDirectory(Path directory) throws IOException {
        FileEmergencyAccessStore.FileSteps.SYSTEM.syncDirectory(directory);
      }

      @Override
      public String temporaryName() {
        return first.getAndSet(false) ? planted
            : FileEmergencyAccessStore.FileSteps.SYSTEM.temporaryName();
      }
    };
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(
        data.resolve("emergency-access.properties"), FileEmergencyAccessStore.MAX_COUNTERS,
        naming);

    assertTrue(store.installPuk(first("hash-1")));
    assertEquals(UNCHANGED, Files.readString(sentinel), "the link target is not truncated");
    assertEquals("hash-1", store.findPuk(TENANT).orElseThrow().pukHash());
  }

  @Test
  @DisplayName("the read is bound to the checked file: a file swapped in after the check is "
      + "refused")
  void swappedAfterCheck_isRefused() throws IOException {
    assumeTrue(posix(root));
    Path data = directoryWithMode("data", "rwx------");
    Path file = data.resolve("emergency-access.properties");
    assertTrue(new FileEmergencyAccessStore(file).installPuk(first("hash-1")));
    AtomicBoolean swap = new AtomicBoolean(true);
    FileEmergencyAccessStore.FileSteps swapping = new FileEmergencyAccessStore.FileSteps() {
      @Override
      public void moveAtomically(Path source, Path target) throws IOException {
        FileEmergencyAccessStore.FileSteps.SYSTEM.moveAtomically(source, target);
      }

      @Override
      public void syncDirectory(Path directory) throws IOException {
        FileEmergencyAccessStore.FileSteps.SYSTEM.syncDirectory(directory);
      }

      @Override
      public void afterCheck(Path checked) throws IOException {
        if (swap.getAndSet(false)) {
          Path foreign = Files.writeString(data.resolve("foreign.properties"),
              Files.readString(checked).replace("hash-1", "planted"));
          Files.setPosixFilePermissions(foreign, PosixFilePermissions.fromString("rw-r--r--"));
          Files.move(foreign, checked, StandardCopyOption.ATOMIC_MOVE,
              StandardCopyOption.REPLACE_EXISTING);
        }
      }
    };
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(file,
        FileEmergencyAccessStore.MAX_COUNTERS, swapping);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> store.findPuk(TENANT));
    assertTrue(refused.getMessage().contains("replaced while it was being checked"),
        refused.getMessage());
  }
}
