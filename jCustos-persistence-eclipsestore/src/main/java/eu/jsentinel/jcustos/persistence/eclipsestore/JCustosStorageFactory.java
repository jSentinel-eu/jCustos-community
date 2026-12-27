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
import eu.jsentinel.jcustos.util.CapacityBound;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Entry point for opening a {@link JCustosStoragePair} — the
 * Phase-1-Public-API of the V00.74.20 Storage-Pair architecture.
 *
 * <p>Consumers open a pair once at process startup and close it once
 * at shutdown:
 *
 * <pre>{@code
 * try (var pair = JCustosStorageFactory.openAt(Path.of("/var/data/myapp"))) {
 *   VaadinSecurity.bootstrap()
 *       .audit(a -> a.storeBacked(pair.framework().auditEventStore()))
 *       .sessions(s -> s.storeBacked(pair.framework().sessionStore()))
 *       .install();
 *   // Use pair.app() for domain data via app.root()
 * }
 * }</pre>
 *
 * <p>The {@code openAt(Path)} overload defaults to
 * {@link StorageLayout#DEFAULT}. Consumers who need a non-default
 * sub-directory layout (e.g. {@code new StorageLayout(".", "users")}
 * to retain the V00.70 single-storage layout) pass the explicit
 * overload. With such a layout the parent itself is a storage directory and
 * is checked strictly, like the storage directories below it: since 00.85.00
 * (RF01) an open parent that already holds a storage is refused rather than
 * restricted, and a parent that is a symbolic link is refused.
 *
 * <p>This Phase-1 skeleton throws {@link UnsupportedOperationException}
 * from the two-arg overload; the real implementation lands in
 * Prompt 005 of the V00.74.20 plan.
 *
 * @since 00.74.20
 */
@ExperimentalJCustosApi
public final class JCustosStorageFactory {

  /** The sub-directory name that places one half of the pair at the parent itself. */
  private static final String CURRENT_DIRECTORY = ".";
  /** What the framework store holds, for the messages of the permission checks. */
  private static final String FRAMEWORK_STORE_DESCRIPTION =
      "the framework store holds session handles, roles and token hashes";

  private JCustosStorageFactory() {
    // utility class — never instantiated
  }

  /**
   * Opens a storage pair under {@code parent} using
   * {@link StorageLayout#DEFAULT}.
   *
   * @param parent parent directory under which the framework and app
   *               sub-directories will be created or read
   * @return a freshly opened {@link JCustosStoragePair}
   * @throws NullPointerException     if {@code parent} is {@code null}
   * @throws IllegalArgumentException with one of the Konzept §6
   *                                  validation codes if {@code parent}
   *                                  exists and is not a writable
   *                                  directory
   */
  public static JCustosStoragePair openAt(Path parent) {
    return openAt(parent, StorageLayout.DEFAULT);
  }

  /**
   * Opens a storage pair under {@code parent} using the supplied
   * {@code layout}.
   *
   * @param parent parent directory under which the framework and app
   *               sub-directories will be created or read
   * @param layout sub-directory layout to use
   * @return a freshly opened {@link JCustosStoragePair}
   * @throws NullPointerException     if either argument is {@code null}
   * @throws IllegalArgumentException with one of the Konzept §6
   *                                  validation codes if {@code parent}
   *                                  exists and is not a writable
   *                                  directory
   * @throws IllegalStateException    {@code persistence/storage-permissions},
   *                                  {@code persistence/foreign-root} or
   *                                  {@code persistence/storage-pair-backup-incomplete}, see
   *                                  {@link #openAt(Path, StorageLayout, int)}
   */
  public static JCustosStoragePair openAt(Path parent, StorageLayout layout) {
    return openAt(parent, layout, EclipseStoreJCustosStorage.DEFAULT_MAX_ENTRIES_PER_STORE);
  }

  /**
   * Opens a storage pair under {@code parent} with an explicit bound for the
   * framework stores that are filled with keys arriving in requests
   * (JS-SEC-125, CWE-770) — see
   * {@link EclipseStoreJCustosStorage#openAt(Path, int)}.
   *
   * @param parent             parent directory under which the framework and
   *                           app sub-directories will be created or read
   * @param layout             sub-directory layout to use
   * @param maxEntriesPerStore upper bound on the entries of each
   *                           request-keyed framework store; at least 1
   * @return a freshly opened {@link JCustosStoragePair}
   * @throws NullPointerException     if {@code parent} or {@code layout} is {@code null}
   * @throws IllegalArgumentException as for {@link #openAt(Path, StorageLayout)},
   *                                  or when {@code maxEntriesPerStore < 1}
   * @throws IllegalStateException    {@code persistence/storage-permissions} when a storage
   *                                  directory cannot be restricted to its owner on POSIX,
   *                                  {@code persistence/foreign-root} when the framework
   *                                  directory holds another application's storage (JS-SEC-136),
   *                                  {@code persistence/storage-in-use} when another process — or
   *                                  another storage of this JVM — holds the framework or the app
   *                                  directory open, {@code persistence/storage-lock-failed} when
   *                                  a directory lock cannot be taken (SB58); nothing is left
   *                                  open then; {@code persistence/storage-pair-backup-incomplete}
   *                                  when {@code parent} is the target of a pair backup that did
   *                                  not finish - it still holds the marker
   *                                  {@code .jcustos-backup-in-progress} (RF04, since 00.85.00)
   * @since 00.84.00
   */
  public static JCustosStoragePair openAt(Path parent, StorageLayout layout,
                                          int maxEntriesPerStore) {
    Objects.requireNonNull(parent, "parent");
    Objects.requireNonNull(layout, "layout");
    CapacityBound.requirePositiveCapacity(maxEntriesPerStore);
    ensureParentIsWritableDirectory(parent);
    // RF04: the target of a pair backup that did not finish is refused before anything is
    // created or restricted - with the default layout its marker sits in the parent only
    StorageTreeHardening.requireNoUnfinishedPairBackup(parent);
    // JS-SEC-136 (CWE-367): the app storage starts at the directory the check resolved
    Path appDir = hardenStorageTree(parent, layout);

    Path frameworkDir = storageDirectory(parent, layout.frameworkSubdir());

    EclipseStoreJCustosStorage.StartedStorage framework = null;
    StorageDirectoryLock appLock = null;
    EmbeddedStorageManager appMgr = null;
    try {
      framework = EclipseStoreJCustosStorage.initStorageManager(frameworkDir);
      // SB58 (CWE-667, CWE-362): the app half is locked against other processes as well
      appLock = StorageDirectoryLock.acquire(appDir);
      // SL201: the app half writes its files owner-only from the first byte as well
      appMgr  = StorageTreeHardening.startOwnerOnly(appDir, "persistence/storage-permissions");
      // The framework facade releases both locks in its close(), after the shutdown - Phase 2
      // of JCustosStoragePair.close() always runs, after the app storage has shut down.
      return new JCustosStoragePair(
          new EclipseStoreJCustosStorage(framework.manager(), maxEntriesPerStore,
              Clock.systemUTC(), List.of(framework.lock(), appLock)),
          appMgr,
          parent,
          layout,
          new AtomicBoolean(false));
    } catch (RuntimeException openFailure) {
      // Roll back any half-opened manager and release the locks taken so far. The original
      // failure is the one consumers care about; secondary shutdown failures get swallowed by
      // safelyShutdown so they cannot mask the primary.
      safelyShutdown(appMgr);
      if (appLock != null) {
        appLock.close();
      }
      if (framework != null) {
        safelyShutdown(framework.manager());
        framework.lock().close();
      }
      throw openFailure;
    }
  }

  /**
   * Validates that {@code parent} either does not yet exist (then the
   * Eclipse-Store {@code start(dir)} call will create it) or, if it
   * exists, is a writable directory. Carries the Konzept §6 codes
   * {@code persistence/storage-pair-parent-not-directory} and
   * {@code persistence/storage-pair-parent-not-writable} in the
   * IllegalArgumentException message.
   */
  private static void ensureParentIsWritableDirectory(Path parent) {
    if (!Files.exists(parent)) {
      return; // EmbeddedStorage.start will create it
    }
    if (!Files.isDirectory(parent)) {
      throw new IllegalArgumentException(
          "persistence/storage-pair-parent-not-directory: " + parent);
    }
    if (!Files.isWritable(parent)) {
      throw new IllegalArgumentException(
          "persistence/storage-pair-parent-not-writable: " + parent);
    }
  }

  /**
   * JS-SEC-017 (CWE-276): pre-create the storage tree owner-only ({@code 0700})
   * on POSIX before {@code EmbeddedStorage.start}, so the framework store — which holds
   * session handles, role assignments, login-attempt records and token hashes — is never
   * group/other-readable under a default umask.
   *
   * <p>RF (exit-review): hardening runs through the single {@link StorageTreeHardening}
   * helper (was a private copy that duplicated the facade + events-module logic). The
   * framework sub-directory is intentionally <em>not</em> hardened here — it is hardened
   * downstream by {@link EclipseStoreJCustosStorage#initStorageManager(Path)}, so hardening
   * it here too would harden it twice. Only the parent and the app sub-directory (opened via
   * {@link StorageTreeHardening#startOwnerOnly}, which keeps every file Eclipse Store writes
   * owner-only from its first byte, SL201) need hardening at this level.
   *
   * <p>JS-SEC-136 (CWE-276, CWE-732): existing directories are restricted too. The parent is
   * restricted when it belongs to the process user and reported otherwise; the two storage
   * directories must be owner-only, and one that cannot be made so stops the open.
   *
   * <p>RF01 (SB84, CWE-345, CWE-732): with a layout that names {@value #CURRENT_DIRECTORY} for
   * one half — the V00.70 layout {@code new StorageLayout(".", "users")}, or
   * {@code new StorageLayout("fw", ".")} — the parent <em>is</em> a storage directory. The
   * lenient restriction of the parent would then take group and other rights away before the
   * strict checks of SB84 have looked at what the parent holds, and those checks would find an
   * owner-only directory with nothing to object to: a storage that a group member could
   * rewrite while the application was stopped would be adopted as the security state. Such a
   * parent therefore goes through the strict {@link StorageTreeHardening#requireOwnerOnlyDirectory}
   * first, which refuses untrusted content without changing anything and restricts the
   * directory only afterwards. It is checked under its own name, not as {@code parent/.}, so
   * that a symbolic link as parent is refused like any other storage directory that is a link
   * (JS-SEC-136, CWE-59).
   *
   * @return the real path of the checked app directory, where the app storage is started
   */
  private static Path hardenStorageTree(Path parent, StorageLayout layout) {
    if (CURRENT_DIRECTORY.equals(layout.frameworkSubdir())) {
      StorageTreeHardening.requireOwnerOnlyDirectory(parent, "persistence/storage-permissions",
          FRAMEWORK_STORE_DESCRIPTION);
    } else if (!CURRENT_DIRECTORY.equals(layout.appSubdir())) {
      StorageTreeHardening.hardenOwnerOnly(parent, "persistence/storage-permissions",
          FRAMEWORK_STORE_DESCRIPTION);
    }
    // an app half at "." is the parent itself: the strict check below is its only hardening
    return StorageTreeHardening.requireOwnerOnlyDirectory(
        storageDirectory(parent, layout.appSubdir()),
        "persistence/storage-permissions",
        "the app store shares the framework's owner-only tree");
  }

  /**
   * RF01 (JS-SEC-136, CWE-59): the directory of one half of the pair. A half at
   * {@value #CURRENT_DIRECTORY} is the parent itself, named as such — {@code parent/.} would
   * let a check that reads the entry without following a link follow a link as parent all the
   * same.
   */
  private static Path storageDirectory(Path parent, String subdir) {
    return CURRENT_DIRECTORY.equals(subdir) ? parent : parent.resolve(subdir);
  }

  /**
   * Best-effort shutdown of a possibly-null storage manager during
   * roll-back. Secondary failures are swallowed because the original
   * open-failure is what the caller needs to see.
   */
  private static void safelyShutdown(EmbeddedStorageManager mgr) {
    if (mgr == null) return;
    try {
      mgr.shutdown();
    } catch (RuntimeException secondary) {
      // Swallow — primary openFailure is rethrown by the caller.
    }
  }
}
