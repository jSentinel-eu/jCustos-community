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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import org.eclipse.store.afs.nio.types.NioFileSystem;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.eclipse.store.storage.exceptions.StorageExceptionBackupFullBackupTargetNotEmpty;

import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Linked-lifecycle handle around two Eclipse-Store storages opened at
 * the same parent directory: the framework storage (Phase-2 jCustos
 * stores: audit, sessions, login attempts, role assignments,
 * remember-me / password-reset / email-verification tokens, API keys,
 * refresh tokens, rate limits, security version) and an application
 * storage that holds domain data the consuming app owns end-to-end.
 *
 * <p>The pair is opened together via {@link JCustosStorageFactory}
 * and closed together via {@link #close()}, which runs a two-phase
 * shutdown:
 *
 * <ol>
 *   <li><strong>Phase 1</strong> — shuts the app storage down. A
 *       failure here is captured but does not abort Phase 2.</li>
 *   <li><strong>Phase 2</strong> — closes the framework storage. This
 *       phase <em>always</em> runs, even if Phase 1 failed. If
 *       Phase 2 also fails while Phase 1 already had, the Phase-2
 *       exception is added as a suppressed exception to the Phase-1
 *       throwable.</li>
 * </ol>
 *
 * <p>The invariant — "Phase 2 always runs" — exists so the directory
 * locks are released even when the app's shutdown logic misbehaves.
 * Since 00.84.30 (SB58) both directories of a pair carry an
 * operating-system lock ({@link StorageDirectoryLock}, file
 * {@value StorageDirectoryLock#LOCK_FILE_NAME}), and a second process that
 * opens the same parent is refused with
 * {@value StorageDirectoryLock#STORAGE_IN_USE_CODE}. The framework storage
 * releases both locks in Phase 2, after its own shutdown — the app
 * directory therefore stays locked until the pair, not only
 * {@link #app()}, is closed. Without the invariant a buggy app could leave
 * both directories locked until the process exits.
 *
 * <p>{@code close()} is <strong>idempotent</strong>: a second call is
 * a no-op (Konzept §6 code {@code persistence/storage-pair-double-close},
 * INFO log). The flag-guard exists because consumers may install
 * close-hooks from multiple lifecycle sources (Vaadin
 * destroy-listener + JVM shutdown hook) and we cannot assume only one
 * fires.
 *
 * <p>Konzept §6 codes emitted by this class:
 * <ul>
 *   <li>{@code persistence/storage-pair-app-shutdown-failed} —
 *       Phase 1 threw (WARN log + re-throw at end).</li>
 *   <li>{@code persistence/storage-pair-framework-close-failed} —
 *       Phase 2 threw (WARN log + addSuppressed if Phase 1 also
 *       threw, otherwise re-throw).</li>
 *   <li>{@code persistence/storage-pair-double-close} —
 *       repeated close() call (INFO log, no-op).</li>
 * </ul>
 *
 * <p><strong>Backup (00.85.00).</strong> {@link #backupTo(Path)} writes an
 * online backup of both halves into one target directory, laid out as the
 * pair itself: the framework storage below {@link StorageLayout#frameworkSubdir()},
 * the application storage - and with it a user directory kept there - below
 * {@link StorageLayout#appSubdir()}. Restore is
 * {@link JCustosStorageFactory#openAt(Path, StorageLayout)} on the backup.
 *
 * <p>The {@code closedFlag} component is an implementation detail —
 * the {@link JCustosStorageFactory} always passes
 * {@code new AtomicBoolean(false)}. Consumers should not construct
 * instances by hand.
 *
 * @param framework   Eclipse-Store-backed framework storage facade
 *                    carrying the 13 Phase-2 stores
 * @param app         Eclipse-Store storage manager holding the
 *                    application's domain data — the consumer
 *                    accesses it directly via {@code app.root()}
 * @param parent      parent directory the pair was opened under
 * @param layout      {@link StorageLayout} that determined the
 *                    on-disk sub-directory names
 * @param closedFlag  internal idempotency guard; do not construct
 *                    manually — use {@link JCustosStorageFactory}
 * @since 00.74.20
 */
@ExperimentalJCustosApi
public record JCustosStoragePair(
    EclipseStoreJCustosStorage framework,
    EmbeddedStorageManager       app,
    Path                         parent,
    StorageLayout                layout,
    AtomicBoolean                closedFlag)
    implements AutoCloseable, HasLogger {

  public JCustosStoragePair {
    Objects.requireNonNull(framework, "framework");
    Objects.requireNonNull(app, "app");
    Objects.requireNonNull(parent, "parent");
    Objects.requireNonNull(layout, "layout");
    Objects.requireNonNull(closedFlag, "closedFlag");
  }

  /** Stable code of the log line that reports a finished backup of the pair. */
  static final String PAIR_BACKUP_WRITTEN_CODE = "persistence/storage-pair-backup-written";

  /** Stable code of the failure of a pair backup that left only one half in its target. */
  static final String PAIR_BACKUP_INCOMPLETE_CODE = "persistence/storage-pair-backup-incomplete";

  private static final String BACKUP_PERMISSIONS_CODE = "persistence/backup-permissions";
  private static final String APP_BACKUP_DESCRIPTION =
      "the backup holds the application data of the storage pair, its user directory included";
  private static final String CURRENT_DIRECTORY = ".";
  private static final String PARENT_DIRECTORY = "..";

  /**
   * Writes an online backup of both storages of the pair into {@code targetDirectory}, in the
   * layout of the pair: the framework storage into
   * {@code targetDirectory/}{@link StorageLayout#frameworkSubdir()}, the application storage
   * into {@code targetDirectory/}{@link StorageLayout#appSubdir()}. Each half is exported with
   * the checks of {@link EclipseStoreJCustosStorage#backupTo(Path)}; the target itself has to
   * be absent (it is created owner-only) or empty, belong to the process user, and lie outside
   * both storage directories ({@value StorageBackup#BACKUP_TARGET_IN_STORAGE_CODE}).
   *
   * <p>Each half is consistent in itself. The two halves are taken one after the other, not in
   * one transaction: a change that touches both - a user created in the app storage and given
   * a role in the framework storage at the same moment - may be in the one backup and not yet in
   * the other. Take the backup at a quiet time, or stop the application and copy the parent
   * directory, when the two halves have to agree to the last write.</p>
   *
   * <p><strong>A failed backup is incomplete.</strong> When the second half fails after the
   * first was written, the target keeps the first half: it is no longer empty, and it would open
   * as a pair with one half missing - for instance a framework storage without its users. The
   * call then throws {@code persistence/storage-pair-backup-incomplete} with the cause; discard
   * that target and repeat the backup into a new directory. Nothing is deleted on the caller's
   * behalf.</p>
   *
   * <p><strong>Closing during a backup.</strong> The pair is checked to be open - its flag and
   * the application manager - before the first half and again before the second. Only the
   * framework half runs under a jCustos lock; the application half is exported by Eclipse Store
   * directly. A {@link #close()} that races with the export of the application half therefore
   * makes Eclipse Store refuse the export of a shut-down manager: the backup fails as above, the
   * storages are not damaged. Do not close the pair while a backup runs.</p>
   *
   * <p><strong>Restore</strong> is opening the backup:
   * {@code JCustosStorageFactory.openAt(backup, layout())} on the returned path, or on the
   * parent directory after the backup was copied there while the application was stopped.</p>
   *
   * @param targetDirectory directory the backup of the pair is written into
   * @return the real path of the backup - the parent to open it at
   * @throws IllegalStateException when the pair is closed,
   *     {@code persistence/storage-pair-backup-incomplete} when the second half failed after
   *     the first was written (the target holds an incomplete backup and has to be discarded),
   *     {@value StorageBackup#BACKUP_TARGET_IN_STORAGE_CODE} when the target lies inside a
   *     storage directory of the pair or contains one, {@code persistence/backup-permissions}
   *     when the target or a half of the backup is not the process user's own owner-only
   *     directory, or when a sub-directory name of the layout is {@code ..}
   * @throws StorageExceptionBackupFullBackupTargetNotEmpty when the target already holds an
   *     entry; it is left as it is
   * @since 00.85.00
   */
  public Path backupTo(Path targetDirectory) {
    return backupTo(targetDirectory, () -> { });
  }

  /**
   * Test seam of {@link #backupTo(Path)}: {@code betweenHalves} runs after the first half was
   * written and before the second is started.
   */
  Path backupTo(Path targetDirectory, Runnable betweenHalves) {
    Objects.requireNonNull(targetDirectory, "targetDirectory must not be null");
    Objects.requireNonNull(betweenHalves, "betweenHalves must not be null");
    requireOpen();
    requireNameInsideTarget(layout.frameworkSubdir());
    requireNameInsideTarget(layout.appSubdir());
    List<Path> storages = framework.storageDirectories();
    StorageBackup.requireOutsideStorage(StorageBackup.resolvedPath(targetDirectory), storages);
    Path written;
    if (CURRENT_DIRECTORY.equals(layout.frameworkSubdir())) {
      // the framework storage is the target itself and needs it empty: it goes first
      written = framework.backupTo(targetDirectory);
      completeBackup(written, betweenHalves,
          () -> backUpApp(storages, inside(written, layout.appSubdir())));
    } else if (CURRENT_DIRECTORY.equals(layout.appSubdir())) {
      written = backUpApp(storages, targetDirectory);
      completeBackup(written, betweenHalves,
          () -> framework.backupTo(inside(written, layout.frameworkSubdir())));
    } else {
      written = prepareTarget(targetDirectory, storages);
      framework.backupTo(inside(written, layout.frameworkSubdir()));
      completeBackup(written, betweenHalves,
          () -> backUpApp(storages, inside(written, layout.appSubdir())));
    }
    logger().info("{}: the storage pair at {} was backed up to {}", PAIR_BACKUP_WRITTEN_CODE,
        parent, written);
    return written;
  }

  /**
   * Writes the second half into {@code written}, which already holds the first. A failure leaves
   * an incomplete backup behind: it is reported as such and left for the caller to discard -
   * nothing is deleted here.
   */
  private void completeBackup(Path written, Runnable betweenHalves, Runnable secondHalf) {
    try {
      betweenHalves.run();
      requireOpen();
      secondHalf.run();
    } catch (RuntimeException failure) {
      logger().error("{}: the backup of the storage pair at {} failed after its first half was"
          + " written; discard {} and repeat the backup into a new directory",
          PAIR_BACKUP_INCOMPLETE_CODE, parent, written, failure);
      throw new IllegalStateException(PAIR_BACKUP_INCOMPLETE_CODE + ": the backup in " + written
          + " holds only one half of the storage pair and must not be restored. Discard it and"
          + " repeat the backup into a new directory.", failure);
    }
  }

  /** Both halves must still be open: the pair's flag and the application manager. */
  private void requireOpen() {
    if (closedFlag.get() || !app.isRunning()) {
      throw new IllegalStateException("the storage pair is closed — no backup possible");
    }
  }

  private Path backUpApp(List<Path> storages, Path target) {
    return StorageBackup.fullBackup(app, storages, target, BACKUP_PERMISSIONS_CODE,
        APP_BACKUP_DESCRIPTION);
  }

  /**
   * The container of the two halves: checked, empty and owner-only like a backup target
   * (SB57), before either half is written into it.
   */
  private static Path prepareTarget(Path targetDirectory, List<Path> storages) {
    Path checked = StorageTreeHardening.requireOwnedDirectory(targetDirectory,
        BACKUP_PERMISSIONS_CODE, APP_BACKUP_DESCRIPTION, StorageTreeHardening::processUser);
    StorageBackup.requireOutsideStorage(StorageBackup.resolvedPath(checked), storages);
    if (StorageBackup.holdsEntries(checked)) {
      throw new StorageExceptionBackupFullBackupTargetNotEmpty(
          NioFileSystem.New().ensureDirectory(checked));
    }
    StorageTreeHardening.restrictOwnedDirectory(checked, BACKUP_PERMISSIONS_CODE,
        APP_BACKUP_DESCRIPTION, StorageTreeHardening::processUser);
    return checked;
  }

  /**
   * The layout names cannot hold a separator ({@link StorageLayout}); {@code ..} is the one name
   * that would lead out of the backup target. Refused before anything is written.
   */
  private static void requireNameInsideTarget(String name) {
    if (PARENT_DIRECTORY.equals(name)) {
      throw new IllegalStateException(BACKUP_PERMISSIONS_CODE + ": the layout name '" + name
          + "' leads out of the backup target, so the pair cannot be backed up in its own"
          + " layout. Back the two halves up one by one instead. Nothing was written.");
    }
  }

  /** @return {@code container/name}; the name was checked by {@link #requireNameInsideTarget} */
  private static Path inside(Path container, String name) {
    return container.resolve(name);
  }

  /**
   * Two-phase close: app storage first, framework storage second.
   * Phase 2 always runs even if Phase 1 throws; secondary failures
   * are added as suppressed exceptions to the primary. Second and
   * subsequent calls are no-ops (Konzept §6
   * {@code persistence/storage-pair-double-close}, INFO).
   */
  @Override
  public void close() {
    if (!closedFlag.compareAndSet(false, true)) {
      logger().info(
          "persistence/storage-pair-double-close: ignoring repeated close on {}",
          parent);
      return;
    }
    RuntimeException phase1Failure = null;
    try {
      app.shutdown();
    } catch (RuntimeException e) {
      logger().warn("persistence/storage-pair-app-shutdown-failed at {}",
          parent, e);
      phase1Failure = e;
    }
    try {
      framework.close();
    } catch (RuntimeException e) {
      logger().warn("persistence/storage-pair-framework-close-failed at {}",
          parent, e);
      if (phase1Failure != null) {
        phase1Failure.addSuppressed(e);
      } else {
        throw e;
      }
    }
    if (phase1Failure != null) {
      throw phase1Failure;
    }
  }
}
