/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.persistence.eclipsestore;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.logout.SubjectId;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.ChildJvm;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.ShutdownFailingStorageManager;
import eu.jsentinel.jcustos.persistence.eclipsestore.testsupport.StorageProcessMain;
import eu.jsentinel.jcustos.session.JCustosVersion;
import eu.jsentinel.jcustos.session.SessionId;
import eu.jsentinel.jcustos.session.SessionRecord;
import eu.jsentinel.jcustos.session.SessionStatus;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB58 (CWE-667, CWE-362): a storage directory is locked against a second operating-system
 * process. Every case runs a real second JVM ({@link ChildJvm}) on real Eclipse-Store storages;
 * nothing is mocked. Up to 00.84.20 the child opened the running storage, the two processes went
 * on with diverging copies, and the one that wrote second could store nothing any more.
 */
@DisplayName("SB58 - a storage directory is locked against a second process")
class StorageDirectoryLockTwoProcessTest {

  private static final Instant T0 = Instant.parse("2026-12-09T10:00:00Z");
  private static final SessionId STOLEN = new SessionId("SYNTHETIC-STOLEN");

  @TempDir
  Path tempDir;

  @Test
  @DisplayName("a second process is refused with persistence/storage-in-use and writes nothing;"
      + " the revocation of the first process is stored")
  void secondProcessIsRefused() throws Exception {
    Path dir = tempDir.resolve("store");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(dir)) {
      storage.sessionStore().save(session(SessionStatus.ACTIVE));
      Map<String, String> before = channelFiles(dir);

      try (ChildJvm child = ChildJvm.start(StorageProcessMain.class, "facade", dir.toString())) {
        String outcome = child.nextLine();
        assertTrue(outcome.startsWith("REFUSED " + StorageDirectoryLock.STORAGE_IN_USE_CODE),
            "the child must be refused, it reported: " + outcome + "\n" + child.transcript());
        assertEquals(0, child.awaitExit());
      }
      assertEquals(before, channelFiles(dir), "the refused child must not have written");

      storage.sessionStore().save(session(SessionStatus.REVOKED));
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(dir)) {
      assertEquals(SessionStatus.REVOKED,
          reopened.sessionStore().findById(STOLEN).orElseThrow().status());
    }
  }

  @Test
  @DisplayName("a killed holder leaves no stale lock behind")
  void killedHolderLeavesNoStaleLock() throws Exception {
    Path dir = tempDir.resolve("store");
    try (ChildJvm child = ChildJvm.start(StorageProcessMain.class, "facade", dir.toString(),
        "hold")) {
      assertEquals("OPENED", child.nextLine(), child.transcript());
      assertEquals("HOLDING", child.nextLine(), child.transcript());

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> EclipseStoreJCustosStorage.openAt(dir));
      assertTrue(refused.getMessage().startsWith(StorageDirectoryLock.STORAGE_IN_USE_CODE),
          refused.getMessage());

      child.kill();
    }
    EclipseStoreJCustosStorage.openAt(dir).close();
  }

  @Test
  @DisplayName("a pair held by another process is refused and leaves nothing open;"
      + " once the holder is gone both halves are written and read again")
  void pairHeldByAnotherProcessIsRefused() throws Exception {
    Path parent = tempDir.resolve("pair");
    try (ChildJvm child = ChildJvm.start(StorageProcessMain.class, "pair", parent.toString(),
        "hold")) {
      assertEquals("OPENED", child.nextLine(), child.transcript());
      assertEquals("HOLDING", child.nextLine(), child.transcript());

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> JCustosStorageFactory.openAt(parent));
      assertTrue(refused.getMessage().startsWith(StorageDirectoryLock.STORAGE_IN_USE_CODE),
          refused.getMessage());

      child.release();
      assertEquals("CLOSED", child.nextLine(), child.transcript());
      assertEquals(0, child.awaitExit());
    }

    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      pair.framework().sessionStore().save(session(SessionStatus.ACTIVE));
      pair.app().setRoot("domain data");
      pair.app().storeRoot();
    }
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      assertEquals(SessionStatus.ACTIVE,
          pair.framework().sessionStore().findById(STOLEN).orElseThrow().status());
      assertEquals("domain data", pair.app().root());
    }
  }

  @Test
  @DisplayName("when only the app half is held elsewhere, the factory rolls the framework half"
      + " back and releases its lock")
  void appHalfHeldElsewhereRollsTheFrameworkHalfBack() throws Exception {
    Path parent = tempDir.resolve("pair");
    JCustosStorageFactory.openAt(parent).close(); // lays the tree out
    Path appDir = parent.resolve(StorageLayout.DEFAULT.appSubdir());
    Path frameworkDir = parent.resolve(StorageLayout.DEFAULT.frameworkSubdir());

    try (ChildJvm child = ChildJvm.start(StorageProcessMain.class, "lock", appDir.toString(),
        "hold")) {
      assertEquals("OPENED", child.nextLine(), child.transcript());
      assertEquals("HOLDING", child.nextLine(), child.transcript());

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> JCustosStorageFactory.openAt(parent));
      assertTrue(refused.getMessage().startsWith(StorageDirectoryLock.STORAGE_IN_USE_CODE),
          refused.getMessage());
      assertTrue(refused.getMessage().contains(appDir.toRealPath().toString()),
          "the refusal names the app directory: " + refused.getMessage());

      // the framework half was started and has been rolled back: its directory is free
      EclipseStoreJCustosStorage.openAt(frameworkDir).close();
      child.kill();
    }
    JCustosStorageFactory.openAt(parent).close();
  }

  @Test
  @DisplayName("close() releases the lock, also when the shutdown of the manager throws")
  void closeReleasesTheLock() throws Exception {
    Path dir = tempDir.resolve("store");
    EclipseStoreJCustosStorage.openAt(dir).close();
    assertChildOpens(dir);

    EclipseStoreJCustosStorage.StartedStorage started =
        EclipseStoreJCustosStorage.initStorageManager(dir);
    RuntimeException boom = new RuntimeException("shutdown boom");
    EmbeddedStorageManager failing = ShutdownFailingStorageManager.wrap(started.manager(), boom);
    EclipseStoreJCustosStorage storage = new EclipseStoreJCustosStorage(failing,
        EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE, Clock.systemUTC(),
        List.of(started.lock()));
    assertSame(boom, assertThrows(RuntimeException.class, storage::close));
    assertFalse(started.lock().isHeld());
    started.manager().shutdown();
    assertChildOpens(dir);
  }

  @Test
  @DisplayName("the lock file is owner-only on POSIX")
  void lockFileIsOwnerOnly() throws IOException {
    Path dir = tempDir.resolve("store");
    try (EclipseStoreJCustosStorage ignored = EclipseStoreJCustosStorage.openAt(dir)) {
      Path lockFile = dir.resolve(StorageDirectoryLock.LOCK_FILE_NAME);
      assertTrue(Files.exists(lockFile));
      if (Files.getFileStore(lockFile).supportsFileAttributeView("posix")) {
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
            Files.getPosixFilePermissions(lockFile));
      }
    }
  }

  @Test
  @DisplayName("within one JVM a second lock is refused without dropping the first")
  void secondLockInTheSameJvmKeepsTheFirst() throws Exception {
    Path dir = tempDir.resolve("store");
    try (EclipseStoreJCustosStorage ignored = EclipseStoreJCustosStorage.openAt(dir)) {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> StorageDirectoryLock.acquire(dir));
      assertTrue(refused.getMessage().startsWith(StorageDirectoryLock.STORAGE_IN_USE_CODE));
      // on POSIX a refused attempt that had opened and closed a channel of the lock file
      // would have dropped the lock of the open storage: a child would get in now
      try (ChildJvm child = ChildJvm.start(StorageProcessMain.class, "lock", dir.toString())) {
        String outcome = child.nextLine();
        assertTrue(outcome.startsWith("REFUSED " + StorageDirectoryLock.STORAGE_IN_USE_CODE),
            "the lock of the open storage must still be held: " + outcome);
        assertEquals(0, child.awaitExit());
      }
    }
  }

  @Test
  @DisplayName("a symbolic link in place of the lock file is refused with"
      + " persistence/storage-lock-failed, not followed")
  void symbolicLinkAsLockFileIsRefused() throws IOException {
    Path dir = Files.createDirectories(tempDir.resolve("store"));
    Path elsewhere = Files.writeString(tempDir.resolve("elsewhere.txt"), "untouched");
    Files.createSymbolicLink(dir.resolve(StorageDirectoryLock.LOCK_FILE_NAME), elsewhere);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageDirectoryLock.acquire(dir));
    assertTrue(refused.getMessage().startsWith(StorageDirectoryLock.STORAGE_LOCK_FAILED_CODE),
        refused.getMessage());
    assertEquals("untouched", Files.readString(elsewhere));
  }

  @Test
  @DisplayName("a write that fails because the files changed underneath the storage is"
      + " recognised as persistence/storage-diverged")
  void foreignWriteIsRecognised() throws IOException {
    Path dir = tempDir.resolve("store");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(dir)) {
      storage.sessionStore().save(session(SessionStatus.ACTIVE));
      // what a second writer around the lock leaves behind: a longer head file
      try (Stream<Path> files = Files.list(dir.resolve("channel_0"))) {
        for (Path data : files.filter(f -> f.getFileName().toString().endsWith(".dat")).toList()) {
          Files.write(data, new byte[64], StandardOpenOption.APPEND);
        }
      }
      RuntimeException failure = assertThrows(RuntimeException.class,
          () -> storage.sessionStore().save(session(SessionStatus.REVOKED)));
      assertTrue(EclipseStoreJCustosStorage.causedByForeignWrite(failure),
          "the failure is reported as " + EclipseStoreJCustosStorage.STORAGE_DIVERGED_CODE
              + ": " + failure);
    }
  }

  private static void assertChildOpens(Path dir) throws Exception {
    try (ChildJvm child = ChildJvm.start(StorageProcessMain.class, "facade", dir.toString())) {
      assertEquals("OPENED", child.nextLine(), child.transcript());
      assertEquals("CLOSED", child.nextLine(), child.transcript());
      assertEquals(0, child.awaitExit());
    }
  }

  private static SessionRecord session(SessionStatus status) {
    return new SessionRecord(STOLEN, new SubjectId("mallory"), TenantId.DEFAULT, T0, T0,
        JCustosVersion.INITIAL, status);
  }

  /** Size and modification time of every file below {@code channel_0}. */
  private static Map<String, String> channelFiles(Path dir) throws IOException {
    Map<String, String> files = new TreeMap<>();
    try (Stream<Path> walk = Files.walk(dir.resolve("channel_0"))) {
      for (Path file : walk.filter(Files::isRegularFile).toList()) {
        files.put(file.getFileName().toString(),
            Files.size(file) + "@" + Files.getLastModifiedTime(file).toMillis());
      }
    }
    return files;
  }
}
