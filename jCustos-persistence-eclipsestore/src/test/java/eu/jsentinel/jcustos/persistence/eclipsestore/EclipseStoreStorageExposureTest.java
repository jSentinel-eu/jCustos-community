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

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.eclipse.store.storage.embedded.types.EmbeddedStorage;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.eclipse.store.storage.exceptions.StorageExceptionBackupFullBackupTargetNotEmpty;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * JS-SEC-136 (CWE-276, CWE-530, CWE-732, CWE-665, CWE-754): the security store is not left
 * readable for other local users - not in a directory that existed before, not in a backup -
 * and a storage that belongs to something else is refused instead of replaced. SB57 (CWE-367): a
 * backup target is checked whatever it holds, and the backup is written into the real directory
 * that was checked.
 */
@DisplayName("Eclipse-Store storage - JS-SEC-136: existing directories, backups, foreign roots")
class EclipseStoreStorageExposureTest {

  private static final Set<PosixFilePermission> OPEN_DIRECTORY =
      PosixFilePermissions.fromString("rwxr-xr-x");

  @TempDir
  Path base;

  private void assumePosix() {
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("posix"),
        "owner and permissions exist on POSIX filesystems only (JS-SEC-016)");
  }

  private static boolean openBeyondOwner(Path path) throws IOException {
    return Files.getPosixFilePermissions(path).stream()
        .anyMatch(p -> p.name().startsWith("GROUP_") || p.name().startsWith("OTHERS_"));
  }

  private static List<Path> everythingBelow(Path directory) throws IOException {
    try (Stream<Path> walk = Files.walk(directory)) {
      return walk.toList();
    }
  }

  private static void assertOwnerOnlyTree(Path directory) throws IOException {
    List<Path> entries = everythingBelow(directory);
    assertTrue(entries.size() > 2, "sanity: the tree holds the storage files");
    for (Path entry : entries) {
      assertFalse(openBeyondOwner(entry), entry + " is accessible beyond its owner: "
          + PosixFilePermissions.toString(Files.getPosixFilePermissions(entry)));
    }
  }

  // ── existing storage directories ───────────────────────────────────

  @Test
  @DisplayName("a storage directory that already exists with 0755 is restricted to its owner when it is opened")
  void existingDirectoryIsRestricted() throws IOException {
    assumePosix();
    Path store = base.resolve("mounted-volume");
    Files.createDirectory(store, PosixFilePermissions.asFileAttribute(OPEN_DIRECTORY));
    Files.setPosixFilePermissions(store, OPEN_DIRECTORY); // independent of the umask
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
      assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(store));
      storage.auditEventStore();
    }
  }

  @Test
  @DisplayName("the channel directory, the data files and the type dictionary carry no rights for group or others")
  void storageFilesAreRestricted() throws IOException {
    assumePosix();
    Path store = base.resolve("store");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
      storage.auditEventStore();
      assertOwnerOnlyTree(store);
    }
    // a tree that was copied with open modes, or written by a release before 00.84.00
    for (Path entry : everythingBelow(store)) {
      Files.setPosixFilePermissions(entry, Files.isDirectory(entry)
          ? OPEN_DIRECTORY : PosixFilePermissions.fromString("rw-r--r--"));
    }
    Path unrelated = Files.writeString(store.resolve("notes.txt"), "not a storage file");
    Files.setPosixFilePermissions(unrelated, PosixFilePermissions.fromString("rw-r--r--"));
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(store)) {
      reopened.auditEventStore();
      for (Path entry : everythingBelow(store)) {
        if (!entry.equals(unrelated)) {
          assertFalse(openBeyondOwner(entry), entry + " stayed open");
        }
      }
      assertEquals(PosixFilePermissions.fromString("rw-r--r--"),
          Files.getPosixFilePermissions(unrelated),
          "only what Eclipse Store keeps is touched - not other files in the directory");
    }
  }

  @Test
  @DisplayName("the storage pair restricts an existing framework and an existing app directory")
  void pairRestrictsExistingDirectories() throws IOException {
    assumePosix();
    Path parent = base.resolve("pair");
    Path framework = parent.resolve(StorageLayout.DEFAULT.frameworkSubdir());
    Path app = parent.resolve(StorageLayout.DEFAULT.appSubdir());
    for (Path directory : List.of(parent, framework, app)) {
      Files.createDirectories(directory);
      Files.setPosixFilePermissions(directory, OPEN_DIRECTORY);
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      pair.framework().auditEventStore();
      for (Path directory : List.of(parent, framework, app)) {
        assertFalse(openBeyondOwner(directory), directory + " stayed open");
      }
      assertOwnerOnlyTree(app);
    }
  }

  @Test
  @DisplayName("a directory that belongs to another user is refused, with a message that says so, and is left as it is")
  void foreignOwnerIsRefused() throws IOException {
    assumePosix();
    Path store = base.resolve("someone-elses");
    Files.createDirectory(store);
    Files.setPosixFilePermissions(store, OPEN_DIRECTORY);
    UserPrincipal owner = Files.getOwner(store);
    UserPrincipal other;
    try {
      other = store.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("root");
    } catch (IOException noSuchUser) {
      assumeTrue(false, "no second principal to compare with");
      return;
    }
    assumeFalse(other.equals(owner), "the test runs as root");

    // the process "is" the other principal: the directory is somebody else's from its point of view
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnly(store, "persistence/storage-permissions",
            "the framework store holds session handles, roles and token hashes",
            directory -> Optional.of(other)));
    assertTrue(refused.getMessage().startsWith("persistence/storage-permissions: "), refused.getMessage());
    assertTrue(refused.getMessage().contains("belongs to '" + owner.getName() + "'"), refused.getMessage());
    assertEquals(OPEN_DIRECTORY, Files.getPosixFilePermissions(store), "a refused directory is not changed");

    assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnly(store, "persistence/storage-permissions",
            "the framework store holds session handles, roles and token hashes",
            directory -> Optional.empty()),
        "an owner that cannot be determined is not good enough either");
  }

  @Test
  @DisplayName("a path that is a file is refused; the lenient variant only reports")
  void notADirectory() throws IOException {
    assumePosix();
    Path file = Files.writeString(base.resolve("a-file"), "x");
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnly(file, "persistence/storage-permissions", "the store"));
    assertTrue(refused.getMessage().contains("is not a directory"), refused.getMessage());
    StorageTreeHardening.hardenOwnerOnly(file, "persistence/storage-permissions", "the store");
  }

  // ── backup ─────────────────────────────────────────────────────────

  @Test
  @DisplayName("a backup is written owner-only: the target directory, the channel directory and every file")
  void backupIsOwnerOnly() throws IOException {
    assumePosix();
    Path backup = base.resolve("backup");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      storage.auditEventStore();
      storage.issueFullBackup(backup);
    }
    assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(backup));
    assertOwnerOnlyTree(backup);
  }

  @Test
  @DisplayName("an existing empty backup target with 0755 is restricted before anything is written into it")
  void existingBackupTargetIsRestricted() throws IOException {
    assumePosix();
    Path backup = base.resolve("shared-backups");
    Files.createDirectory(backup);
    Files.setPosixFilePermissions(backup, OPEN_DIRECTORY);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      storage.issueFullBackup(backup);
    }
    assertOwnerOnlyTree(backup);
    try (EclipseStoreJCustosStorage restored = EclipseStoreJCustosStorage.openAt(backup)) {
      restored.auditEventStore();
    }
  }

  @Test
  @DisplayName("a target that already holds something is refused by the export and its permissions stay untouched")
  void nonEmptyBackupTargetIsLeftAlone() throws IOException {
    assumePosix();
    Path target = base.resolve("not-empty");
    Files.createDirectory(target);
    Files.setPosixFilePermissions(target, OPEN_DIRECTORY);
    Path resident = Files.writeString(target.resolve("resident.txt"), "x");
    Files.setPosixFilePermissions(resident, PosixFilePermissions.fromString("rw-r--r--"));
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      assertThrows(StorageExceptionBackupFullBackupTargetNotEmpty.class,
          () -> storage.issueFullBackup(target),
          "an own target that holds something keeps failing with the exception of the export");
    }
    assertEquals(OPEN_DIRECTORY, Files.getPosixFilePermissions(target));
    assertEquals(PosixFilePermissions.fromString("rw-r--r--"), Files.getPosixFilePermissions(resident));
  }

  // ── backup target checks (SB57, CWE-367, CWE-276, CWE-530) ──────────

  private static final Set<PosixFilePermission> OPEN_FOR_EVERYONE =
      PosixFilePermissions.fromString("rwxrwxrwx");
  private static final String BACKUP_REFUSAL = "persistence/backup-permissions: ";

  private Optional<UserPrincipal> someoneElse(Path directory) throws IOException {
    UserPrincipal owner = Files.getOwner(directory);
    try {
      UserPrincipal root =
          directory.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("root");
      return root.equals(owner) ? Optional.empty() : Optional.of(root);
    } catch (IOException noSuchUser) {
      return Optional.empty();
    }
  }

  @Test
  @DisplayName("SB57: a symbolic link as backup target is refused even when the directory behind it holds something")
  void linkedNonEmptyBackupTargetIsRefused() throws IOException {
    assumePosix();
    Path elsewhere = Files.createDirectory(base.resolve("elsewhere"));
    Files.setPosixFilePermissions(elsewhere, OPEN_FOR_EVERYONE);
    Files.writeString(elsewhere.resolve("resident"), "x");
    Path target = Files.createSymbolicLink(base.resolve("linked-target"), elsewhere);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      IllegalStateException refused =
          assertThrows(IllegalStateException.class, () -> storage.issueFullBackup(target));
      assertTrue(refused.getMessage().startsWith(BACKUP_REFUSAL), refused.getMessage());
      assertTrue(refused.getMessage().contains("is a symbolic link"), refused.getMessage());
    }
    assertEquals(OPEN_FOR_EVERYONE, Files.getPosixFilePermissions(elsewhere),
        "the directory behind a refused link is not changed");
    try (Stream<Path> entries = Files.list(elsewhere)) {
      assertEquals(1, entries.count(), "nothing was written behind the link");
    }
  }

  @Test
  @DisplayName("SB57: a backup target of another user is refused even when it holds something, and is left as it is")
  void foreignNonEmptyBackupTargetIsRefused() throws IOException {
    assumePosix();
    Path target = Files.createDirectory(base.resolve("their-backups"));
    Files.setPosixFilePermissions(target, OPEN_FOR_EVERYONE);
    Files.writeString(target.resolve("resident"), "x");
    Optional<UserPrincipal> other = someoneElse(target);
    assumeTrue(other.isPresent(), "no second principal to compare with, or the test runs as root");
    String owner = Files.getOwner(target).getName();
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      // the process "is" the other principal - a real, fixed principal, not a mock
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> storage.issueFullBackup(target, directory -> other, () -> { }));
      assertTrue(refused.getMessage().startsWith(BACKUP_REFUSAL), refused.getMessage());
      assertTrue(refused.getMessage().contains("belongs to '" + owner + "'"), refused.getMessage());
    }
    assertEquals(OPEN_FOR_EVERYONE, Files.getPosixFilePermissions(target),
        "a refused target is not changed");
    try (Stream<Path> entries = Files.list(target)) {
      assertEquals(1, entries.count(), "nothing was written into a refused target");
    }
  }

  @Test
  @DisplayName("SB57: an entry that comes and goes in the target cannot make a backup skip the check")
  void vanishingEntryCannotSkipTheCheck() throws Exception {
    assumePosix();
    AtomicReference<Path> current = new AtomicReference<>();
    AtomicReference<Path> flipping = new AtomicReference<>();
    AtomicBoolean running = new AtomicBoolean(true);
    // a real thread plays the other account: it keeps creating and deleting an entry
    Thread flipper = Thread.ofPlatform().daemon().start(() -> {
      while (running.get()) {
        Path target = current.get();
        flipping.set(target);
        if (target == null || current.get() != target) {
          flipping.set(null);
          Thread.onSpinWait();
          continue;
        }
        Path resident = target.resolve("resident");
        try {
          Files.createFile(resident);
          Files.deleteIfExists(resident);
        } catch (IOException | RuntimeException ignored) {
          // the entry is there already: try again
        }
      }
      flipping.set(null);
    });
    int written = 0;
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      storage.auditEventStore();
      for (int attempt = 0; attempt < 200; attempt++) {
        Path target = Files.createDirectory(base.resolve("race-" + attempt));
        Files.setPosixFilePermissions(target, OPEN_FOR_EVERYONE);
        current.set(target);
        try {
          storage.issueFullBackup(target);
        } catch (RuntimeException refused) {
          continue; // refused as not empty, or as not owner-only: no backup, nothing to judge
        } finally {
          current.set(null);
          while (flipping.get() == target) {
            Thread.onSpinWait(); // the flipper leaves the target alone before it is judged
          }
        }
        written++;
        assertFalse(openBeyondOwner(target), "backup " + attempt + " was written into "
            + PosixFilePermissions.toString(Files.getPosixFilePermissions(target)));
        for (Path entry : everythingBelow(target)) {
          if (!entry.getFileName().toString().equals("resident")) {
            assertFalse(openBeyondOwner(entry), entry + " is accessible beyond its owner");
          }
        }
      }
    } finally {
      running.set(false);
      flipper.join();
    }
    assertTrue(written > 0, "sanity: some of the backups went through");
  }

  @Test
  @DisplayName("SB57: the backup is written into the real directory that was checked, not into what a link above points to later")
  void backupGoesToTheCheckedRealDirectory() throws IOException {
    assumePosix();
    Path realParent = Files.createDirectory(base.resolve("real-parent"));
    Path otherParent = Files.createDirectory(base.resolve("other-parent"));
    Path linkParent = Files.createSymbolicLink(base.resolve("link-parent"), realParent);
    Path target = linkParent.resolve("backup");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      storage.auditEventStore();
      storage.issueFullBackup(target, StorageTreeHardening::processUser, () -> {
        try {
          // the link above the target is re-pointed between the check and the export
          Files.delete(linkParent);
          Files.createSymbolicLink(linkParent, otherParent);
        } catch (IOException swapFailed) {
          throw new UncheckedIOException(swapFailed);
        }
      });
    }
    Path checked = realParent.resolve("backup");
    assertOwnerOnlyTree(checked);
    assertFalse(Files.exists(otherParent.resolve("backup")),
        "nothing was written where the link points after the check");
    try (EclipseStoreJCustosStorage restored = EclipseStoreJCustosStorage.openAt(checked)) {
      restored.auditEventStore();
    }
  }

  @Test
  @DisplayName("SB57: a target that is opened up while the backup is written fails the check after the export")
  void targetOpenedDuringTheExportFails() throws IOException {
    assumePosix();
    Path target = base.resolve("opened-during-export");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(base.resolve("live"))) {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> storage.issueFullBackup(target, StorageTreeHardening::processUser, () -> {
            try {
              Files.setPosixFilePermissions(target, OPEN_FOR_EVERYONE);
            } catch (IOException chmodFailed) {
              throw new UncheckedIOException(chmodFailed);
            }
          }));
      assertTrue(refused.getMessage().startsWith(BACKUP_REFUSAL), refused.getMessage());
      assertTrue(refused.getMessage().contains("must not be trusted"), refused.getMessage());
    }
  }

  // ── foreign root ───────────────────────────────────────────────────

  private static void writeForeignStorage(Path directory, Object root) {
    EmbeddedStorageManager foreign = EmbeddedStorage.start(directory);
    try {
      foreign.setRoot(root);
      foreign.storeRoot();
    } finally {
      foreign.shutdown();
    }
  }

  private static Object rootOf(Path directory) {
    EmbeddedStorageManager manager = EmbeddedStorage.start(directory);
    try {
      return manager.root();
    } finally {
      manager.shutdown();
    }
  }

  @Test
  @DisplayName("a storage with another application's root is refused with persistence/foreign-root and stays as it was")
  void foreignRootIsNotReplaced() {
    Path directory = base.resolve("app-data");
    writeForeignStorage(directory, "the application's own root");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> EclipseStoreJCustosStorage.openAt(directory));
    assertTrue(refused.getMessage().startsWith("persistence/foreign-root: "), refused.getMessage());
    assertTrue(refused.getMessage().contains("java.lang.String"),
        "the message names what was found: " + refused.getMessage());

    // the refusal released the directory, and the other application's data is untouched
    assertEquals("the application's own root", rootOf(directory));
  }

  @Test
  @DisplayName("swapped directories of a storage pair fail the start; neither storage is changed or left locked")
  void swappedPairDirectoriesAreRefused() {
    Path parent = base.resolve("pair");
    StorageLayout layout = new StorageLayout("framework-data", "app-data");
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, layout)) {
      pair.app().setRoot("domain data");
      pair.app().storeRoot();
      pair.framework().bootstrapStateStore();
    }
    // the layout with the two names exchanged: the framework side now points at the app's data
    StorageLayout swapped = new StorageLayout("app-data", "framework-data");
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosStorageFactory.openAt(parent, swapped));
    assertTrue(refused.getMessage().startsWith("persistence/foreign-root: "), refused.getMessage());

    assertEquals("domain data", rootOf(parent.resolve("app-data")));
    try (JCustosStoragePair again = JCustosStorageFactory.openAt(parent, layout)) {
      assertEquals("domain data", again.app().root());
    }
  }

  @Test
  @DisplayName("a storage without a root - never used - is adopted as before")
  void storageWithoutRootIsAdopted() {
    Path directory = base.resolve("never-used");
    EmbeddedStorage.start(directory).shutdown();
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(directory)) {
      storage.sessionStore();
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(directory)) {
      assertTrue(reopened.sessionStore().findAll().isEmpty());
    }
  }

  // ── files created while the storage runs (SL201, CWE-276, CWE-732) ──

  /** A session id this long makes about 140 saves fill a data file of Eclipse Store (8 MB). */
  private static final String PADDING = "x".repeat(64 * 1024);
  /** Upper bound of the saves; far beyond what two data files need. */
  private static final int MAX_WRITES = 2_000;

  /**
   * Whether the umask of this process leaves rights for group or others on a new file: a probe
   * file is created without any mode and read back. The test does not set the umask itself.
   */
  private boolean umaskLeavesOpenModes() throws IOException {
    Path probe = Files.createFile(base.resolve("umask-probe"));
    try {
      return openBeyondOwner(probe);
    } finally {
      Files.delete(probe);
    }
  }

  private static long dataFiles(Path storageDirectory) throws IOException {
    try (Stream<Path> files = Files.list(storageDirectory.resolve("channel_0"))) {
      return files.filter(file -> {
        String name = file.getFileName().toString();
        return name.startsWith("channel_0_") && name.endsWith(".dat");
      }).count();
    }
  }

  /** Like {@link #assertOwnerOnlyTree}, but passes over an entry the housekeeping removes meanwhile. */
  private static void assertOwnerOnlyWhileRunning(Path directory) throws IOException {
    for (Path entry : everythingBelow(directory)) {
      Set<PosixFilePermission> permissions;
      try {
        permissions = Files.getPosixFilePermissions(entry);
      } catch (NoSuchFileException vanished) {
        continue;
      }
      assertFalse(permissions.stream().anyMatch(p -> p.name().startsWith("GROUP_")
              || p.name().startsWith("OTHERS_")),
          entry + " is accessible beyond its owner while the storage runs: "
              + PosixFilePermissions.toString(permissions));
    }
  }

  private static SessionRecord paddedSession(int index) {
    Instant now = Instant.parse("2026-12-27T10:00:00Z");
    return new SessionRecord(new SessionId("SYNTHETIC-" + index + "-" + PADDING),
        new SubjectId("alice"), TenantId.DEFAULT, now, now, JCustosVersion.INITIAL,
        SessionStatus.ACTIVE);
  }

  @Test
  @DisplayName("SL201: a data file Eclipse Store creates while the security store runs is owner-only, before and after close")
  void dataFilesCreatedWhileRunningAreOwnerOnly() throws IOException {
    assumePosix();
    assumeTrue(umaskLeavesOpenModes(),
        "the umask of this process already keeps group and others out of new files");
    Path store = base.resolve("growing");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
      int written = 0;
      while (dataFiles(store) < 2 && written < MAX_WRITES) {
        storage.sessionStore().save(paddedSession(written++));
      }
      assertTrue(dataFiles(store) >= 2, "sanity: Eclipse Store switched to a second data file");
      assertOwnerOnlyWhileRunning(store);
    }
    assertOwnerOnlyTree(store);
  }

  @Test
  @DisplayName("SL201: a data file of the app half of a storage pair is owner-only as well")
  void appHalfDataFilesAreOwnerOnly() throws IOException {
    assumePosix();
    assumeTrue(umaskLeavesOpenModes(),
        "the umask of this process already keeps group and others out of new files");
    Path parent = base.resolve("pair-growing");
    Path app = parent.resolve(StorageLayout.DEFAULT.appSubdir());
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      List<byte[]> domain = new ArrayList<>();
      pair.app().setRoot(domain);
      pair.app().storeRoot();
      for (int i = 0; dataFiles(app) < 2 && i < 40; i++) {
        domain.add(new byte[1024 * 1024]); // synthetic domain data, 1 MB a write
        pair.app().store(domain);
      }
      assertTrue(dataFiles(app) >= 2, "sanity: Eclipse Store switched to a second data file");
      assertOwnerOnlyWhileRunning(app);
      assertOwnerOnlyWhileRunning(parent.resolve(StorageLayout.DEFAULT.frameworkSubdir()));
    }
    assertOwnerOnlyTree(app);
  }

  @Test
  @DisplayName("SL201: a storage started by startOwnerOnly keeps every file it writes owner-only")
  void startOwnerOnlyRestrictsEveryWrittenFile() throws IOException {
    assumePosix();
    assumeTrue(umaskLeavesOpenModes(),
        "the umask of this process already keeps group and others out of new files");
    Path store = StorageTreeHardening.requireOwnerOnlyDirectory(base.resolve("plain"),
        "persistence/storage-permissions", "the store");
    EmbeddedStorageManager manager =
        StorageTreeHardening.startOwnerOnly(store, "persistence/storage-permissions");
    try {
      List<byte[]> data = new ArrayList<>();
      manager.setRoot(data);
      manager.storeRoot();
      for (int i = 0; dataFiles(store) < 2 && i < 40; i++) {
        data.add(new byte[1024 * 1024]);
        manager.store(data);
      }
      assertTrue(dataFiles(store) >= 2, "sanity: Eclipse Store switched to a second data file");
      assertOwnerOnlyWhileRunning(store);
    } finally {
      manager.shutdown();
    }
    assertOwnerOnlyTree(store);
  }
}
