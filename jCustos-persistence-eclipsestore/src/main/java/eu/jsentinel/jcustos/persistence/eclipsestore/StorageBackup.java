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

import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import org.eclipse.serializer.afs.types.ADirectory;
import org.eclipse.store.afs.nio.types.NioFileSystem;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.eclipse.store.storage.exceptions.StorageExceptionBackupFullBackupTargetNotEmpty;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Stream;

import static java.util.Objects.requireNonNull;

/**
 * The hardened online backup of an Eclipse-Store storage, shared by every jCustos storage
 * facade ({@link EclipseStoreJCustosStorage#backupTo(Path)}, {@link JCustosStoragePair#backupTo(Path)}
 * and the {@code backupTo(Path)} of the enterprise event and audit-chain storages).
 *
 * <p>The export is Eclipse Store's full backup ({@code StorageConnection.issueFullBackup}):
 * a consistent copy of every channel data file, the transaction logs and the type dictionary,
 * taken while the storage keeps serving. The result is a complete storage directory. Restoring
 * it means opening that directory - with the same {@code openAt(Path)} the live storage was
 * opened with, either in place of the live directory or after copying it there while the
 * application is stopped. There is no separate restore operation.</p>
 *
 * <h2>The target</h2>
 * <p>A backup holds what the live store holds, so the target is treated like a storage
 * directory (JS-SEC-136, SB57):</p>
 * <ul>
 *   <li>it must not lie inside a storage directory of the running storage, nor contain one -
 *       refused with {@value #BACKUP_TARGET_IN_STORAGE_CODE} before anything is created. A copy
 *       inside the directory it copies is lost together with that directory, and every later
 *       backup of the directory would copy the earlier ones into itself;</li>
 *   <li>it must be absent or empty; a missing target is created owner-only ({@code 0700}), a
 *       target that already holds an entry fails with Eclipse Store's
 *       {@link StorageExceptionBackupFullBackupTargetNotEmpty} and is left exactly as it is;</li>
 *   <li>on POSIX it must be a directory of the process user and not a symbolic link; it is
 *       resolved once to its real path, restricted to {@code 0700} before the export, its
 *       exported files lose every right of group and others, and it is verified to be still
 *       owner-only afterwards. A failed check throws {@link IllegalStateException} with the
 *       permissions code of the calling storage.</li>
 * </ul>
 * <p>The export writes no lock file: the backup is not open anywhere, and a storage opened on
 * it takes a lock of its own. A backup written by the process user passes the checks of the
 * storage files that every {@code openAt} runs (SB84): the directory is {@code 0700}, the files
 * belong to the process user, carry no rights for group or others and have one link each.</p>
 *
 * <p>The callers hold the lock of their storage while the export runs (a read lock: reads go
 * on, writes wait until the export has finished) and have verified that the storage is open.</p>
 *
 * @since 00.85.00
 */
@ExperimentalJCustosApi
public final class StorageBackup {

  /**
   * Stable code of the refusal of a backup target that lies inside a storage directory of the
   * running storage, is that directory, or contains it.
   */
  public static final String BACKUP_TARGET_IN_STORAGE_CODE = "persistence/backup-target-in-storage";

  private StorageBackup() {
    // utility class — never instantiated
  }

  /**
   * Exports a consistent full backup of {@code manager} into {@code targetDirectory}, with the
   * checks described on this class.
   *
   * @param manager             the running storage manager; the caller holds the lock of its
   *                            storage and has verified that it is open
   * @param storageDirectories  the directories of the running storage (and of any storage
   *                            opened together with it); the target must neither lie inside
   *                            one of them nor contain one
   * @param targetDirectory     directory the backup is written into; absent or empty
   * @param permissionsCode     stable code that starts the message of a refused target, for
   *                            instance {@code persistence/backup-permissions}
   * @param storeDescription    short phrase naming what the backup holds, for the messages
   * @return the real path of the directory the backup was written into - the path to open the
   *     backup at
   * @throws IllegalStateException {@value #BACKUP_TARGET_IN_STORAGE_CODE} when the target lies
   *     inside a storage directory or contains one; {@code permissionsCode} when the target is a
   *     symbolic link, not a directory, belongs to another user, cannot be restricted to its
   *     owner, or is no longer owner-only after the export - the backup must not be trusted then
   * @throws StorageExceptionBackupFullBackupTargetNotEmpty when the target already holds an
   *     entry; it is left as it is
   */
  public static Path fullBackup(EmbeddedStorageManager manager, Collection<Path> storageDirectories,
                                Path targetDirectory, String permissionsCode,
                                String storeDescription) {
    return fullBackup(manager, storageDirectories, targetDirectory, permissionsCode,
        storeDescription, StorageTreeHardening::processUser, () -> { });
  }

  /**
   * Test seam of {@link #fullBackup(EmbeddedStorageManager, Collection, Path, String, String)}:
   * {@code whoAmI} names the principal the target has to belong to, and {@code afterCheck}
   * runs between the check of the target and the export.
   */
  static Path fullBackup(EmbeddedStorageManager manager, Collection<Path> storageDirectories,
                         Path targetDirectory, String permissionsCode, String storeDescription,
                         Function<Path, Optional<UserPrincipal>> whoAmI, Runnable afterCheck) {
    requireNonNull(manager, "manager must not be null");
    requireNonNull(targetDirectory, "targetDirectory must not be null");
    requireNonNull(permissionsCode, "permissionsCode must not be null");
    requireNonNull(storeDescription, "storeDescription must not be null");
    List<Path> storages = storageDirectories.stream().map(StorageBackup::resolvedPath).toList();
    // judged before the target is created: a refused target leaves nothing behind in the storage
    requireOutsideStorage(resolvedPath(targetDirectory), storages);
    // SB57 (CWE-367): judge link, type and owner first, whatever the target holds, and work on
    // the real directory the check resolved from here on. Nothing existing is changed yet.
    Path checked = StorageTreeHardening.requireOwnedDirectory(targetDirectory, permissionsCode,
        storeDescription, whoAmI);
    // again on the real path, in case a link above the target pointed into the storage
    requireOutsideStorage(resolvedPath(checked), storages);
    ADirectory target = NioFileSystem.New().ensureDirectory(checked);
    if (holdsEntries(checked)) {
      // the process user's own directory that already holds something: refused as the export
      // would refuse it, without asking the export - and left exactly as it is
      throw new StorageExceptionBackupFullBackupTargetNotEmpty(target);
    }
    // empty: restrict it before anything is written, so that nobody else can add or remove
    // entries any more between this look and the look the export takes
    StorageTreeHardening.restrictOwnedDirectory(checked, permissionsCode, storeDescription, whoAmI);
    afterCheck.run();
    manager.issueFullBackup(target);
    StorageTreeHardening.restrictStorageFiles(checked, permissionsCode);
    StorageTreeHardening.requireStillOwnerOnly(checked, permissionsCode,
        "the backup that was just written into it must not be trusted", whoAmI);
    return checked;
  }

  /**
   * @throws IllegalStateException {@value #BACKUP_TARGET_IN_STORAGE_CODE} when {@code target}
   *     is one of {@code storages}, lies inside one, or contains one
   */
  static void requireOutsideStorage(Path target, List<Path> storages) {
    for (Path storage : storages) {
      if (target.startsWith(storage)) {
        throw new IllegalStateException(BACKUP_TARGET_IN_STORAGE_CODE + ": the backup target "
            + target + " lies inside the storage directory " + storage + ". A backup there is"
            + " lost together with the storage, and the next backup would copy it again."
            + " Choose a directory outside the storage. Nothing was written.");
      }
      if (storage.startsWith(target)) {
        throw new IllegalStateException(BACKUP_TARGET_IN_STORAGE_CODE + ": the backup target "
            + target + " contains the storage directory " + storage + ". Choose an empty"
            + " directory outside the storage. Nothing was written.");
      }
    }
  }

  /**
   * The path {@code path} stands for, with every link in its existing part resolved: the real
   * path of the deepest existing ancestor, followed by the names that do not exist yet (they
   * cannot be links). Lexical {@code ..} in the missing part is folded.
   */
  static Path resolvedPath(Path path) {
    Path absolute = path.toAbsolutePath();
    Deque<Path> missing = new ArrayDeque<>();
    Path existing = absolute;
    while (existing != null && !Files.exists(existing)) {
      Path name = existing.getFileName();
      if (name != null) {
        missing.push(name);
      }
      existing = existing.getParent();
    }
    if (existing == null) {
      return absolute.normalize();
    }
    Path resolved;
    try {
      resolved = existing.toRealPath();
    } catch (IOException unresolvable) {
      resolved = existing.normalize();
    }
    for (Path name : missing) {
      resolved = resolved.resolve(name);
    }
    return resolved.normalize();
  }

  /**
   * @return whether {@code directory} holds an entry; an unreadable directory counts as empty -
   *     the restriction and the export judge it next
   */
  static boolean holdsEntries(Path directory) {
    if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
      return false;
    }
    try (Stream<Path> entries = Files.list(directory)) {
      return entries.findAny().isPresent();
    } catch (IOException unreadable) {
      return false;
    }
  }
}
