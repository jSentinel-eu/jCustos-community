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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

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

  /**
   * Stable code of the failure of a pair backup that left an incomplete backup in its target, and
   * of the refusal to open a directory that still carries {@link #BACKUP_IN_PROGRESS_MARKER}.
   */
  static final String PAIR_BACKUP_INCOMPLETE_CODE = "persistence/storage-pair-backup-incomplete";

  /**
   * RF04: name of the owner-only file a pair backup keeps in its target while it runs. A
   * directory that holds it is the target of a backup that did not finish and is refused by
   * every open ({@link StorageTreeHardening#requireNoUnfinishedPairBackup(Path)}).
   */
  static final String BACKUP_IN_PROGRESS_MARKER = ".jcustos-backup-in-progress";

  private static final String BACKUP_PERMISSIONS_CODE = "persistence/backup-permissions";
  private static final String APP_BACKUP_DESCRIPTION =
      "the backup holds the application data of the storage pair, its user directory included";
  private static final String CURRENT_DIRECTORY = ".";
  private static final String PARENT_DIRECTORY = "..";
  private static final Set<PosixFilePermission> OWNER_ONLY_FILE =
      PosixFilePermissions.fromString("rw-------");
  private static final String MARKER_TEXT = "A jCustos storage-pair backup is being written into"
      + " this directory. If this file remains, the backup did not finish: it is incomplete and"
      + " must not be restored. Discard the directory.\n";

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
   * <p><strong>A failed backup is incomplete.</strong> Once the target holds anything of the
   * backup, every failure - of the first half as of the second, an I/O error, a refused
   * sub-directory, the pair closed meanwhile - throws {@code persistence/storage-pair-backup-incomplete}
   * with the cause and logs the same code at ERROR. The target keeps what was written: it is no
   * longer empty, and opened as a pair it could show one half missing - for instance a fresh,
   * empty framework storage next to the users. Discard that target and repeat the backup into a
   * new directory; nothing is deleted on the caller's behalf. A failure before anything was
   * written - a refused or non-empty target, a closed pair - is thrown as it is.</p>
   *
   * <p><strong>The marker of a backup in progress (RF04).</strong> The target carries the
   * owner-only file {@code .jcustos-backup-in-progress} while the backup runs; it is removed only
   * after both halves were written and the target was verified to be still owner-only.
   * {@link JCustosStorageFactory#openAt(Path, StorageLayout)} - and every jCustos storage opened
   * at a directory holding the marker - refuses such a target with
   * {@code persistence/storage-pair-backup-incomplete}, so that a scheduled job that logs the
   * failure and carries on does not leave a directory behind that a later restore would open.
   * With the default layout the marker is written before the first half. With a layout that
   * places one half at the target itself ({@code "."}) Eclipse Store needs the target empty for
   * that half, so the marker follows it - right after it, or after its failure once it has
   * written something. Only a process that ends abruptly during that first half leaves a target
   * without the marker; the rule above - restore only a target whose backup call returned
   * normally - still applies.</p>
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
   *     {@code persistence/storage-pair-backup-incomplete} when a half failed after the target
   *     received anything of the backup (the target holds an incomplete backup, carries the
   *     marker {@code .jcustos-backup-in-progress} and has to be discarded),
   *     {@value StorageBackup#BACKUP_TARGET_IN_STORAGE_CODE} when the target lies inside a
   *     storage directory of the pair or contains one, {@code persistence/backup-permissions}
   *     when the target or a half of the backup is not the process user's own owner-only
   *     directory, or when a sub-directory name of the layout is {@code ..}
   * @throws StorageExceptionBackupFullBackupTargetNotEmpty when the target already holds an
   *     entry; it is left as it is
   * @since 00.85.00
   */
  public Path backupTo(Path targetDirectory) {
    return backupTo(targetDirectory, () -> { }, () -> { });
  }

  /**
   * Test seam of {@link #backupTo(Path)}: {@code beforeFirstHalf} runs right before the first
   * half is written - after the marker with the default layout - and its failure counts as one
   * of the first half; {@code betweenHalves} runs after the first half was written and before
   * the second is started.
   */
  Path backupTo(Path targetDirectory, Runnable beforeFirstHalf, Runnable betweenHalves) {
    Objects.requireNonNull(targetDirectory, "targetDirectory must not be null");
    Objects.requireNonNull(beforeFirstHalf, "beforeFirstHalf must not be null");
    Objects.requireNonNull(betweenHalves, "betweenHalves must not be null");
    requireOpen();
    requireNameInsideTarget(layout.frameworkSubdir());
    requireNameInsideTarget(layout.appSubdir());
    List<Path> storages = framework.storageDirectories();
    Path resolvedTarget = StorageBackup.resolvedPath(targetDirectory);
    StorageBackup.requireOutsideStorage(resolvedTarget, storages);
    Path written;
    if (CURRENT_DIRECTORY.equals(layout.frameworkSubdir())) {
      // the framework storage is the target itself and needs it empty: it goes first, the
      // marker follows it
      written = firstHalfAtTarget(resolvedTarget, beforeFirstHalf,
          () -> framework.backupTo(targetDirectory));
      completeBackup(written, () -> markInProgress(written), betweenHalves,
          () -> backUpApp(storages, inside(written, layout.appSubdir())));
    } else if (CURRENT_DIRECTORY.equals(layout.appSubdir())) {
      written = firstHalfAtTarget(resolvedTarget, beforeFirstHalf,
          () -> backUpApp(storages, targetDirectory));
      completeBackup(written, () -> markInProgress(written), betweenHalves,
          () -> framework.backupTo(inside(written, layout.frameworkSubdir())));
    } else {
      // checked, empty and owner-only: from here on the target is the backup's
      written = prepareTarget(targetDirectory, storages);
      completeBackup(written,
          () -> {
            markInProgress(written);
            beforeFirstHalf.run();
            framework.backupTo(inside(written, layout.frameworkSubdir()));
          },
          betweenHalves,
          () -> backUpApp(storages, inside(written, layout.appSubdir())));
    }
    logger().info("{}: the storage pair at {} was backed up to {}", PAIR_BACKUP_WRITTEN_CODE,
        parent, written);
    return written;
  }

  /**
   * RF04: the first half of a layout that places it at the target itself. Eclipse Store needs
   * the target empty for it, so no marker can precede it. A failure that left something in a
   * target that was empty before is an incomplete backup: the marker is written after the fact
   * and the failure reported as such. A target Eclipse Store refused as not empty, and one that
   * held entries before or is still empty, is passed on as it is - nothing of the backup is in
   * it.
   */
  private Path firstHalfAtTarget(Path resolvedTarget, Runnable beforeFirstHalf,
                                 Supplier<Path> firstHalf) {
    boolean emptyBefore = !StorageBackup.holdsEntries(resolvedTarget);
    try {
      beforeFirstHalf.run();
      return firstHalf.get();
    } catch (StorageExceptionBackupFullBackupTargetNotEmpty notEmpty) {
      throw notEmpty;
    } catch (RuntimeException failure) {
      if (!emptyBefore || !StorageBackup.holdsEntries(resolvedTarget)) {
        throw failure;
      }
      try {
        markInProgress(resolvedTarget);
      } catch (RuntimeException markFailure) {
        failure.addSuppressed(markFailure);
      }
      throw incomplete(resolvedTarget, failure);
    }
  }

  /**
   * Writes the rest of the backup into {@code written}, which is the backup's from here on:
   * {@code firstStep} (the marker, and with the default layout the first half), the second
   * half, the check that the target is still owner-only, and the removal of the marker. A
   * failure leaves an incomplete backup behind: it is reported as such and left for the caller
   * to discard - nothing is deleted here, the marker stays.
   */
  private void completeBackup(Path written, Runnable firstStep, Runnable betweenHalves,
                              Runnable secondHalf) {
    try {
      firstStep.run();
      betweenHalves.run();
      requireOpen();
      secondHalf.run();
      StorageTreeHardening.requireStillOwnerOnly(written, BACKUP_PERMISSIONS_CODE,
          "the backup of the storage pair that was just written into it must not be trusted",
          StorageTreeHardening::processUser);
      clearInProgress(written);
    } catch (RuntimeException failure) {
      throw incomplete(written, failure);
    }
  }

  private IllegalStateException incomplete(Path written, RuntimeException failure) {
    logger().error("{}: the backup of the storage pair at {} failed after it had started writing"
        + " into {}; discard that directory and repeat the backup into a new one",
        PAIR_BACKUP_INCOMPLETE_CODE, parent, written, failure);
    return new IllegalStateException(PAIR_BACKUP_INCOMPLETE_CODE + ": the backup in " + written
        + " is incomplete and must not be restored; it carries the marker "
        + BACKUP_IN_PROGRESS_MARKER + " unless writing it failed as well. Discard it and repeat"
        + " the backup into a new directory.", failure);
  }

  /** RF04: the owner-only marker of a backup in progress, created in the target. */
  private static void markInProgress(Path target) {
    Path marker = target.resolve(BACKUP_IN_PROGRESS_MARKER);
    try {
      if (target.getFileSystem().supportedFileAttributeViews().contains("posix")) {
        Files.createFile(marker, PosixFilePermissions.asFileAttribute(OWNER_ONLY_FILE));
      } else {
        Files.createFile(marker);
      }
      Files.writeString(marker, MARKER_TEXT, StandardCharsets.UTF_8);
    } catch (IOException | RuntimeException markFailure) {
      throw new IllegalStateException(BACKUP_PERMISSIONS_CODE + ": could not write the marker "
          + marker + " of the backup in progress: " + markFailure, markFailure);
    }
  }

  /** RF04: removes the marker once the backup is complete and verified. */
  private static void clearInProgress(Path target) {
    Path marker = target.resolve(BACKUP_IN_PROGRESS_MARKER);
    try {
      Files.delete(marker);
    } catch (IOException removeFailure) {
      throw new IllegalStateException(BACKUP_PERMISSIONS_CODE + ": could not remove the marker "
          + marker + " of the finished backup: " + removeFailure, removeFailure);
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
