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

import eu.jsentinel.jcustos.authorization.api.roles.RoleAssignmentKey;
import eu.jsentinel.jcustos.authorization.api.roles.RoleName;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import org.eclipse.store.storage.exceptions.StorageExceptionBackupFullBackupTargetNotEmpty;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Backup and restore of the framework storage and of a storage pair (V00.85.00, clickup-86cbax3b3):
 * {@code backupTo} writes a hardened online backup, and restore is opening it - proven by restarts
 * against real storages, with the ownership and permission checks of every open (SB84) applied
 * to the backup.
 */
@DisplayName("Backup / restore of the Eclipse-Store storages")
class StorageBackupRestoreTest {

  private static final RoleName ADMIN = new RoleName("ADMIN");
  private static final RoleName EDITOR = new RoleName("EDITOR");
  private static final RoleAssignmentKey ALICE =
      new RoleAssignmentKey(TenantId.DEFAULT, new SubjectId("alice"));
  private static final Set<PosixFilePermission> OWNER_ONLY_DIRECTORY =
      PosixFilePermissions.fromString("rwx------");

  @TempDir
  Path base;

  // ── framework storage ──────────────────────────────────────────────

  @Test
  @DisplayName("a backup restores the state of its moment, opened while the live storage keeps running")
  void backupRestoresStateOfItsMoment() {
    Path live = base.resolve("live");
    Path backup = base.resolve("backups").resolve("nightly");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(live)) {
      storage.roleAssignmentStore().assignRole(ALICE, ADMIN);
      Path written = storage.backupTo(backup);
      assertEquals(StorageBackup.resolvedPath(backup), written, "the real path of the backup");
      storage.roleAssignmentStore().assignRole(ALICE, EDITOR); // after the backup

      // restore = open the backup; it takes a lock of its own next to the running storage
      try (EclipseStoreJCustosStorage restored = EclipseStoreJCustosStorage.openAt(written)) {
        assertEquals(Set.of(ADMIN), restored.roleAssignmentStore().findRoles(ALICE),
            "the backup holds the state of its moment, not the later write");
      }
    }
    try (EclipseStoreJCustosStorage restarted = EclipseStoreJCustosStorage.openAt(backup)) {
      assertEquals(Set.of(ADMIN), restarted.roleAssignmentStore().findRoles(ALICE),
          "the backup survives a restart of its own");
      restarted.roleAssignmentStore().assignRole(ALICE, EDITOR);
    }
    try (EclipseStoreJCustosStorage again = EclipseStoreJCustosStorage.openAt(backup)) {
      assertEquals(Set.of(ADMIN, EDITOR), again.roleAssignmentStore().findRoles(ALICE),
          "a restored storage is a normal storage that keeps what is written to it");
    }
  }

  @Test
  @DisplayName("SB84: the backup the process user wrote is owner-only and passes the checks of every open")
  void backupPassesTheOpenChecks() throws IOException {
    assumePosix();
    Path backup = base.resolve("backup");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      storage.roleAssignmentStore().assignRole(ALICE, ADMIN);
      storage.backupTo(backup);
    }
    assertEquals(OWNER_ONLY_DIRECTORY, Files.getPosixFilePermissions(backup));
    for (Path entry : everythingBelow(backup)) {
      assertTrue(Files.getPosixFilePermissions(entry).stream()
              .noneMatch(p -> p.name().startsWith("GROUP_") || p.name().startsWith("OTHERS_")),
          entry + " is accessible beyond its owner");
    }
    assertFalse(Files.exists(backup.resolve(StorageDirectoryLock.LOCK_FILE_NAME)),
        "the export writes no lock file - the backup is not open anywhere");
    try (EclipseStoreJCustosStorage restored = EclipseStoreJCustosStorage.openAt(backup)) {
      assertEquals(Set.of(ADMIN), restored.roleAssignmentStore().findRoles(ALICE));
    }
  }

  @Test
  @DisplayName("a target inside the storage directory is refused before anything is created there")
  void targetInsideStorageIsRefused() {
    Path live = base.resolve("live");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(live)) {
      Path inside = live.resolve("backups").resolve("nightly");
      IllegalStateException refused =
          assertThrows(IllegalStateException.class, () -> storage.backupTo(inside));
      assertTrue(refused.getMessage().startsWith(StorageBackup.BACKUP_TARGET_IN_STORAGE_CODE + ": "),
          refused.getMessage());
      assertFalse(Files.exists(live.resolve("backups")), "nothing was created in the storage");

      IllegalStateException legacyEntry =
          assertThrows(IllegalStateException.class, () -> storage.issueFullBackup(inside));
      assertTrue(legacyEntry.getMessage().startsWith(StorageBackup.BACKUP_TARGET_IN_STORAGE_CODE),
          "issueFullBackup refuses it the same way: " + legacyEntry.getMessage());

      IllegalStateException itself =
          assertThrows(IllegalStateException.class, () -> storage.backupTo(live));
      assertTrue(itself.getMessage().startsWith(StorageBackup.BACKUP_TARGET_IN_STORAGE_CODE),
          itself.getMessage());

      IllegalStateException around =
          assertThrows(IllegalStateException.class, () -> storage.backupTo(base));
      assertTrue(around.getMessage().contains("contains the storage directory"), around.getMessage());

      Path dotted = base.resolve("elsewhere").resolve("..").resolve("live").resolve("copy");
      IllegalStateException viaDots =
          assertThrows(IllegalStateException.class, () -> storage.backupTo(dotted));
      assertTrue(viaDots.getMessage().startsWith(StorageBackup.BACKUP_TARGET_IN_STORAGE_CODE),
          viaDots.getMessage());

      storage.roleAssignmentStore().assignRole(ALICE, ADMIN); // still usable
    }
  }

  @Test
  @DisplayName("a target reached through a symbolic link into the storage directory is refused")
  void targetLinkedIntoStorageIsRefused() throws IOException {
    assumePosix();
    Path live = base.resolve("live");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(live)) {
      Path link = Files.createSymbolicLink(base.resolve("looks-outside"), live);
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> storage.backupTo(link.resolve("backup")));
      assertTrue(refused.getMessage().startsWith(StorageBackup.BACKUP_TARGET_IN_STORAGE_CODE),
          refused.getMessage());
      assertFalse(Files.exists(live.resolve("backup")), "nothing was created in the storage");
    }
  }

  @Test
  @DisplayName("a target that already holds something is refused and left alone")
  void nonEmptyTargetIsRefused() throws IOException {
    Path target = Files.createDirectory(base.resolve("used"));
    Path resident = Files.writeString(target.resolve("resident.txt"), "x");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      assertThrows(StorageExceptionBackupFullBackupTargetNotEmpty.class, () -> storage.backupTo(target));
    }
    assertEquals("x", Files.readString(resident));
  }

  @Test
  @DisplayName("a closed storage refuses the backup")
  void closedStorageRefuses() {
    EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"));
    storage.close();
    assertThrows(IllegalStateException.class, () -> storage.backupTo(base.resolve("backup")));
    assertFalse(Files.exists(base.resolve("backup")));
  }

  // ── storage pair (framework + app storage with the user directory) ──

  @Test
  @DisplayName("a pair backup restores both halves - framework state and application data")
  void pairBackupRestoresBothHalves() {
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    Path written;
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      pair.framework().roleAssignmentStore().assignRole(ALICE, ADMIN);
      pair.app().setRoot(new ArrayList<>(List.of("alice")));
      pair.app().storeRoot();
      written = pair.backupTo(backup);
      pair.framework().roleAssignmentStore().assignRole(ALICE, EDITOR); // after the backup
    }
    assertTrue(Files.isDirectory(written.resolve(StorageLayout.DEFAULT.frameworkSubdir())));
    assertTrue(Files.isDirectory(written.resolve(StorageLayout.DEFAULT.appSubdir())));
    assertFalse(Files.exists(written.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER),
        LinkOption.NOFOLLOW_LINKS), "a finished backup no longer carries the marker (RF04)");
    try (JCustosStoragePair restored = JCustosStorageFactory.openAt(written)) {
      assertEquals(Set.of(ADMIN), restored.framework().roleAssignmentStore().findRoles(ALICE));
      assertEquals(List.of("alice"), restored.app().root(), "the app half - the user directory");
    }
  }

  @Test
  @DisplayName("a pair in the V00.70 layout (framework at the parent itself) is backed up in that layout")
  void pairBackupKeepsLegacyLayout() {
    StorageLayout legacy = new StorageLayout(".", "users");
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, legacy)) {
      pair.framework().roleAssignmentStore().assignRole(ALICE, ADMIN);
      pair.app().setRoot(new ArrayList<>(List.of("bob")));
      pair.app().storeRoot();
      pair.backupTo(backup);
    }
    assertFalse(Files.exists(backup.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER),
        LinkOption.NOFOLLOW_LINKS), "a finished backup no longer carries the marker (RF04)");
    try (JCustosStoragePair restored = JCustosStorageFactory.openAt(backup, legacy)) {
      assertEquals(Set.of(ADMIN), restored.framework().roleAssignmentStore().findRoles(ALICE));
      assertEquals(List.of("bob"), restored.app().root());
    }
  }

  @Test
  @DisplayName("a pair backup into the app directory is refused, as is one of a closed pair")
  void pairBackupTargetChecks() {
    Path parent = base.resolve("data");
    JCustosStoragePair pair = JCustosStorageFactory.openAt(parent);
    try {
      Path insideApp = parent.resolve(StorageLayout.DEFAULT.appSubdir()).resolve("backup");
      IllegalStateException refused =
          assertThrows(IllegalStateException.class, () -> pair.backupTo(insideApp));
      assertTrue(refused.getMessage().startsWith(StorageBackup.BACKUP_TARGET_IN_STORAGE_CODE),
          refused.getMessage());
      assertFalse(Files.exists(insideApp));

      IllegalStateException frameworkIntoApp = assertThrows(IllegalStateException.class,
          () -> pair.framework().backupTo(insideApp));
      assertTrue(frameworkIntoApp.getMessage().startsWith(StorageBackup.BACKUP_TARGET_IN_STORAGE_CODE),
          "the framework half knows the app directory as well: " + frameworkIntoApp.getMessage());
    } finally {
      pair.close();
    }
    assertThrows(IllegalStateException.class, () -> pair.backupTo(base.resolve("late")));
  }

  @Test
  @DisplayName("a pair closed between the two halves fails the backup as incomplete - first half kept, nothing restorable claimed")
  void pairClosedBetweenHalvesIsIncomplete() {
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    JCustosStoragePair pair = JCustosStorageFactory.openAt(parent);
    try {
      IllegalStateException incomplete = assertThrows(IllegalStateException.class,
          () -> pair.backupTo(backup, () -> { }, pair::close));
      assertTrue(incomplete.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
          incomplete.getMessage());
      assertTrue(Files.isDirectory(backup.resolve(StorageLayout.DEFAULT.frameworkSubdir())),
          "the first half stays where it was written - the caller discards the target");
      assertFalse(Files.exists(backup.resolve(StorageLayout.DEFAULT.appSubdir())),
          "the application half was never started on a closed pair");
      assertTrue(Files.exists(backup.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER)),
          "the incomplete backup keeps its marker (RF04)");
    } finally {
      pair.close(); // idempotent
    }
  }

  @Test
  @DisplayName("a failure of the second half is reported as an incomplete backup, with the refusal as cause")
  void pairSecondHalfRefusedIsIncomplete() throws IOException {
    assumePosix();
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      Runnable linkTheAppHalfAway = () -> {
        try {
          Files.createSymbolicLink(backup.resolve(StorageLayout.DEFAULT.appSubdir()), elsewhere);
        } catch (IOException e) {
          throw new IllegalStateException(e);
        }
      };
      IllegalStateException incomplete = assertThrows(IllegalStateException.class,
          () -> pair.backupTo(backup, () -> { }, linkTheAppHalfAway));
      assertTrue(incomplete.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
          incomplete.getMessage());
      assertTrue(incomplete.getCause().getMessage().startsWith("persistence/backup-permissions"),
          String.valueOf(incomplete.getCause()));
      assertEquals(List.of(), everythingBelow(elsewhere), "nothing was exported through the link");
      assertTrue(pair.app().isRunning(), "the pair itself is unharmed and stays open");
    }
  }

  @Test
  @DisplayName("RF04: a failure of the first half is reported as incomplete, the target is marked and refused by openAt")
  void pairFirstHalfFailureIsIncompleteAndMarked() throws IOException {
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    Path frameworkHalf = backup.resolve(StorageLayout.DEFAULT.frameworkSubdir());
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      pair.framework().roleAssignmentStore().assignRole(ALICE, ADMIN);
      // the framework half finds its directory occupied - a stand-in for a failure in the export
      Runnable occupyTheFrameworkHalf = () -> {
        try {
          Files.createDirectories(frameworkHalf);
          Files.writeString(frameworkHalf.resolve("partial.dat"), "x");
        } catch (IOException e) {
          throw new IllegalStateException(e);
        }
      };
      IllegalStateException incomplete = assertThrows(IllegalStateException.class,
          () -> pair.backupTo(backup, occupyTheFrameworkHalf, () -> { }));
      assertTrue(incomplete.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
          incomplete.getMessage());
      assertTrue(incomplete.getCause() instanceof StorageExceptionBackupFullBackupTargetNotEmpty,
          String.valueOf(incomplete.getCause()));
      assertTrue(pair.app().isRunning(), "the pair itself is unharmed and stays open");
    }
    Path marker = backup.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER);
    assertTrue(Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS),
        "the incomplete backup carries the marker");
    if (isPosix()) {
      assertEquals(PosixFilePermissions.fromString("rw-------"),
          Files.getPosixFilePermissions(marker, LinkOption.NOFOLLOW_LINKS), "owner-only marker");
    }
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosStorageFactory.openAt(backup, StorageLayout.DEFAULT));
    assertTrue(refused.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
        refused.getMessage());
    assertFalse(Files.exists(backup.resolve(StorageLayout.DEFAULT.appSubdir())),
        "the refused open created nothing - no fresh, empty half next to the partial one");
  }

  @Test
  @DisplayName("RF04: with the framework half at the target itself, a first half that wrote something and failed is marked afterwards")
  void legacyLayoutFirstHalfFailureIsMarkedAfterwards() {
    StorageLayout legacy = new StorageLayout(".", "users");
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, legacy)) {
      // a first half that has written part of the export when the disk runs full
      Runnable partialWriteThenFailure = () -> {
        try {
          Files.createDirectories(backup);
          Files.writeString(backup.resolve("partial.dat"), "x");
        } catch (IOException e) {
          throw new IllegalStateException(e);
        }
        throw new IllegalStateException("simulated I/O failure: no space left on device");
      };
      IllegalStateException incomplete = assertThrows(IllegalStateException.class,
          () -> pair.backupTo(backup, partialWriteThenFailure, () -> { }));
      assertTrue(incomplete.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
          incomplete.getMessage());
      assertTrue(incomplete.getCause().getMessage().startsWith("simulated I/O failure"),
          String.valueOf(incomplete.getCause()));
    }
    assertTrue(Files.exists(backup.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER)));
    IllegalStateException pairRefused = assertThrows(IllegalStateException.class,
        () -> JCustosStorageFactory.openAt(backup, legacy));
    assertTrue(pairRefused.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
        pairRefused.getMessage());
    IllegalStateException halfRefused = assertThrows(IllegalStateException.class,
        () -> EclipseStoreJCustosStorage.openAt(backup));
    assertTrue(halfRefused.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
        "the framework half opened on its own is refused as well: " + halfRefused.getMessage());
  }

  @Test
  @DisplayName("RF04: with the app half at the target itself, a failed second half leaves a marked target that openAt refuses")
  void appAtTargetSecondHalfFailureIsMarked() {
    StorageLayout appAtParent = new StorageLayout("fw", ".");
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, appAtParent);
    try {
      IllegalStateException incomplete = assertThrows(IllegalStateException.class,
          () -> pair.backupTo(backup, () -> { }, pair::close));
      assertTrue(incomplete.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
          incomplete.getMessage());
    } finally {
      pair.close(); // idempotent
    }
    assertTrue(Files.exists(backup.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER)));
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosStorageFactory.openAt(backup, appAtParent));
    assertTrue(refused.getMessage().startsWith(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE),
        refused.getMessage());
    assertFalse(Files.exists(backup.resolve("fw")), "no fresh, empty framework half was created");
  }

  @Test
  @DisplayName("RF04: a target refused before anything was written is not marked and keeps its content")
  void refusedTargetIsNotMarked() throws IOException {
    StorageLayout legacy = new StorageLayout(".", "users");
    Path target = Files.createDirectory(base.resolve("used"));
    Path resident = Files.writeString(target.resolve("resident.txt"), "x");
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(base.resolve("data"), legacy)) {
      assertThrows(StorageExceptionBackupFullBackupTargetNotEmpty.class, () -> pair.backupTo(target));
    }
    assertEquals("x", Files.readString(resident));
    assertFalse(Files.exists(target.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER)),
        "a target that held something of its own is left exactly as it was");
  }

  @Test
  @DisplayName("a pair whose application manager was shut down refuses the backup before writing anything")
  void pairWithStoppedAppManagerRefuses() {
    Path parent = base.resolve("data");
    Path backup = base.resolve("pair-backup");
    JCustosStoragePair opened = JCustosStorageFactory.openAt(parent);
    try {
      opened.app().shutdown();
      JCustosStoragePair stale = new JCustosStoragePair(opened.framework(), opened.app(),
          opened.parent(), opened.layout(), new AtomicBoolean(false));
      assertThrows(IllegalStateException.class, () -> stale.backupTo(backup));
      assertFalse(Files.exists(backup), "refused before the target was created");
    } finally {
      opened.close();
    }
  }

  // ── helpers ────────────────────────────────────────────────────────

  private boolean isPosix() {
    return base.getFileSystem().supportedFileAttributeViews().contains("posix");
  }

  private void assumePosix() {
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("posix"),
        "owner and permissions exist on POSIX filesystems only (JS-SEC-016)");
  }

  private static List<Path> everythingBelow(Path directory) throws IOException {
    try (Stream<Path> walk = Files.walk(directory)) {
      return walk.filter(path -> !path.equals(directory)).toList();
    }
  }
}
