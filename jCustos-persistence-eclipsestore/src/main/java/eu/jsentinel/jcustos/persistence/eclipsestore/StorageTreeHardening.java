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
import org.eclipse.store.storage.embedded.types.EmbeddedStorage;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageFoundation;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * Single home for the POSIX owner-only ({@code 0700}) hardening of an Eclipse-Store
 * storage directory (JS-SEC-017 / JS-SEC-037 / JS-SEC-038, CWE-276).
 *
 * <p>RF (exit-review, reuse): three byte-identical copies of this hardening previously
 * lived in {@link JCustosStorageFactory} (as {@code hardenStorageTree} /
 * {@code createOwnerOnly} / {@code warnIfGroupOrOtherAccessible}),
 * {@link EclipseStoreJCustosStorage} and the events module's
 * {@code EclipseStoreEventStorage}. Duplicated security-critical code drifts — the next
 * permission-policy change would land in one copy and silently miss the others (exactly the
 * JS-SEC-017 → JS-SEC-038 regression class this line already had to patch twice). All three
 * now call this helper. Because the events persistence module depends on this one, the type is
 * {@code public} so it can be shared across package boundaries.
 *
 * <h2>Existing directories (JS-SEC-136, CWE-276, CWE-732)</h2>
 * <p>Until 00.84.00 the hardening applied to a directory it created; a directory that was
 * already there — a volume mount, a directory laid out by a deployment tool, a backup target —
 * only earned a warning and stayed as open as it was. Now an existing directory that belongs
 * to the user the process runs as is restricted to {@code 0700}. {@link #hardenOwnerOnly}
 * still never fails; {@link #requireOwnerOnly} refuses a directory it cannot make owner-only.
 * Below the directory Eclipse Store creates its files with the process umask, usually readable
 * for everyone; they are protected by the directory above them, and
 * {@link #restrictStorageFiles} takes the same rights away from them, so that a tree that is
 * copied or archived does not carry open modes with it.</p>
 *
 * <h2>Files created while the storage runs (SL201, CWE-276, CWE-732)</h2>
 * <p>Up to 00.86.00 the storage files were restricted once, right after the start. Eclipse Store
 * switches to a new data file at about 8 MB and creates files during housekeeping as well; those
 * kept the process umask until the next start, so that most of the data of a process that ran
 * for a while lay in files that group and others could read. Since 00.87.00 a storage started
 * with {@link #startOwnerOnly} restricts every data and transaction file to its owner before the
 * first byte is written into it, and the jCustos storages restrict their files once more after
 * the shutdown. A file that cannot be restricted is not written into: the write fails and
 * Eclipse Store stops the storage.</p>
 *
 * <h2>What an existing directory holds (SB84, CWE-283, CWE-345, CWE-732)</h2>
 * <p>Restricting a directory says nothing about who wrote what it already holds. Up to 00.84.30
 * a storage directory that group or others could write until the start was restricted and its
 * content adopted as the security state, and the files in it were restricted without looking
 * at their owner; one that could not be restricted only earned a warning. Since 00.85.00
 * {@link #requireOwnerOnly} refuses, without changing anything:</p>
 * <ul>
 *   <li>a directory that group or others may write and that already holds a storage - a type
 *       dictionary or a channel directory. Nobody can tell who wrote it; an empty one is
 *       restricted and used as before;</li>
 *   <li>a storage entry - the type dictionary, the lock file, a channel directory or a file in
 *       it - that is a symbolic link, belongs to another user, is a regular file with more than
 *       one hard link, or, inside a channel directory, is not a regular file;</li>
 *   <li>a type dictionary, a channel directory or a file in a channel that group or others may
 *       write and reach - every directory from the storage directory down to it lets them pass.
 *       Such an entry could have been rewritten in place while the application was stopped,
 *       even though the storage directory itself was not writable for them (a {@code 0755}
 *       directory holding {@code 0664} files, as a umask of {@code 0002} leaves them).</li>
 * </ul>
 * <p>A storage jCustos created or opened itself is never refused for its modes: its directory
 * is {@code 0700}, so nothing below it can be reached by anybody else. A storage file that
 * cannot be restricted to its owner afterwards stops the open as well. The checks of the
 * entries are repeated once the directory is owner-only, so that nothing can be slipped in
 * between the check and the restriction. An entry that disappears while it is checked - a
 * running instance cleaning up its files - is passed over: what no longer exists is not
 * opened, and the lock of the storage directory refuses the second process afterwards.</p>
 *
 * <h2>Symbolic links and the path above (JS-SEC-136, CWE-367, CWE-59)</h2>
 * <p>The check and the storage each resolved the configured path on their own, and a symbolic
 * link at that path was followed. Whoever could replace the link between the check and
 * {@code EmbeddedStorage.start} - or at any later time - chose the directory the store opened,
 * past every check above. Since 00.84.00 a storage directory that is itself a symbolic link is
 * refused ({@link #requireOwnerOnly}) or reported ({@link #hardenOwnerOnly}); configure the
 * directory the link points to. {@link #requireOwnerOnlyDirectory} resolves the path once and
 * returns the real directory it checked, so that the caller opens exactly that one. The
 * directories above it are verified as well: one that another user owns, or that group or
 * others may write without the sticky bit, lets that user swap the storage directory for one of
 * their own at any time - such an ancestor is reported with a warning, as only the deployment
 * can fix it.</p>
 *
 * <p>SL203 (CWE-367, CWE-59): up to 00.86.00 owner, type and permissions were judged at the
 * configured path, which was resolved only afterwards; a link above the storage directory that
 * was swapped in between let the storage start in a directory nobody had checked. Since
 * 00.87.00 the configured path is only checked for a link at its last element and for its
 * owner, then resolved once, and owner, type, permissions and content are judged on the real
 * directory - the one that is returned and opened. The configured path is resolved once more
 * the way the operating system resolves it, link by link and without normalising it, and every
 * directory a name is looked up in on the way - the holder of a link, also of one reached inside
 * the target of another link - is verified like the ancestors of the real path: a link in a
 * directory that someone else can write lets that user point the storage elsewhere before a
 * restart. With
 * the system property {@value #STRICT_PERMISSIONS_PROPERTY} set to {@code true} such a directory
 * refuses the open instead of being reported.</p>
 *
 * <h2>Backup targets (SB57, CWE-367)</h2>
 * <p>A backup target that already holds something must be refused without being changed, yet
 * be checked all the same: up to 00.84.20 such a target skipped every check, and an entry that
 * vanished before the export let it write into a directory of another user. The package-private
 * steps {@code requireOwnedDirectory} (link, type and owner, no change, real path),
 * {@code restrictOwnedDirectory} ({@code 0700} on the checked real path) and
 * {@code requireStillOwnerOnly} (the check after the export) let {@link StorageBackup} - the
 * backup of every jCustos storage since 00.85.00, {@link EclipseStoreJCustosStorage#backupTo}
 * among them - check first and decide on the content afterwards.</p>
 *
 * <h2>Filesystems without POSIX attributes (SL202, CWE-276, CWE-778)</h2>
 * <p>Owner-only permission bits cannot be set where the filesystem has no {@code posix}
 * attribute view - Windows/NTFS, exFAT and FAT media, some CIFS and container mounts (JS-SEC-016).
 * Up to 00.86.00 every check of this class was skipped there without a word. Since 00.87.00 a
 * storage directory or backup target on such a filesystem is still resolved to its real path,
 * refused when it is a symbolic link or not a directory, and - where the filesystem offers the
 * {@code owner} view - refused when it belongs to another user; a directory jCustos creates gets
 * an ACL that allows its owner only, where the filesystem offers the {@code acl} view. When
 * owner-only access cannot be established - no ACL view, or an ACL that grants access to other
 * principals - a warning with the code {@code <code>-unenforced} (for example
 * {@code persistence/storage-permissions-unenforced}) names the directory, once per directory and
 * process; restrict its ACL to the service account. With the system property
 * {@value #STRICT_PERMISSIONS_PROPERTY} set to {@code true} the strict checks refuse such a
 * directory instead. The checks of the storage entries (SB84) need the POSIX attributes and are
 * not made there.</p>
 *
 * @since 00.79.40
 */
@ExperimentalJCustosApi
public final class StorageTreeHardening {

  /**
   * System property that turns the warnings about protection that cannot be established into
   * refusals of the strict checks (SL202, SL203): owner-only access that cannot be enforced on a
   * filesystem without POSIX attributes, and a directory on the path of the storage that another
   * user can replace. Off unless set to {@code true}.
   *
   * @since 00.87.00
   */
  public static final String STRICT_PERMISSIONS_PROPERTY =
      "jcustos.persistence.storage.strictPermissions";
  /**
   * Appended to the code of a check for the warning that owner-only access cannot be enforced on
   * the filesystem of a directory (SL202), for example
   * {@code persistence/storage-permissions-unenforced}.
   *
   * @since 00.87.00
   */
  public static final String UNENFORCED_SUFFIX = "-unenforced";

  private static final Set<PosixFilePermission> OWNER_ONLY_DIRECTORY =
      PosixFilePermissions.fromString("rwx------");
  /** The mode a storage file is created with (SL201). */
  private static final Set<PosixFilePermission> OWNER_ONLY_FILE =
      PosixFilePermissions.fromString("rw-------");
  /**
   * SL202: the directories whose missing owner-only protection was reported already, so that one
   * open, and every later one in the process, reports a directory once.
   */
  private static final Set<String> REPORTED_UNENFORCED = ConcurrentHashMap.newKeySet();
  /** Everything beyond the owner's bits. */
  private static final Set<PosixFilePermission> GROUP_OR_OTHERS = EnumSet.of(
      PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
      PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
      PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE);

  /** Write permission for group or others in a Unix mode. */
  private static final int GROUP_OR_OTHERS_WRITE = 0022;
  /** The sticky bit: only an entry's owner may rename or delete it. */
  private static final int STICKY_BIT = 01000;
  /** The permission and special bits of a Unix mode. */
  private static final int MODE_BITS = 07777;
  /** The superuser, who can replace anything anyway. */
  private static final int SUPERUSER_UID = 0;

  /** Directories Eclipse Store creates below a storage directory: one per channel. */
  private static final String CHANNEL_DIRECTORY_GLOB = "channel_*";
  /** The type dictionary Eclipse Store keeps next to the channel directories. */
  private static final String TYPE_DICTIONARY_GLOB = "*.ptd";
  /**
   * The lock file of the storage directory (SB58). The Eclipse Store setup jCustos uses
   * ({@code EmbeddedStorage.start(Path)}) creates no lock file of its own; the only lock file
   * in the directory is the one of {@link StorageDirectoryLock}.
   */
  private static final String LOCK_FILE_NAME = StorageDirectoryLock.LOCK_FILE_NAME;
  /** The attribute of the {@code unix} view that counts the hard links of a file. */
  private static final String LINK_COUNT_ATTRIBUTE = "unix:nlink";
  /**
   * SL203: the most symbolic links the resolution of a configured path follows - the limit of
   * Linux; the path itself was resolved by the operating system before, so a loop fails there.
   */
  static final int MAX_LINK_HOPS = 40;
  /** A path element that names the directory it is in. */
  private static final String CURRENT_DIRECTORY = ".";
  /** A path element that names the parent of the directory it is in. */
  private static final String PARENT_DIRECTORY = "..";
  /** SL203: the role of a directory the configured path is looked up in, for the message. */
  private static final String RESOLVED_THROUGH_ROLE =
      "a directory the configured path of the storage directory is resolved through";

  /** What to do about a directory that is not owner-only or does not belong to the process. */
  private static final String DIRECTORY_REMEDY = "Hand the directory to the user the process"
      + " runs as and restrict it to 0700, or choose another directory.";
  /** What to do about a directory on the path that another user can replace (SL203). */
  private static final String PATH_REMEDY = "Keep the storage below directories that only the"
      + " user the process runs as or root can change, and configure its real path.";
  /** What to do about a directory whose owner-only access cannot be enforced (SL202). */
  private static final String UNENFORCED_REMEDY = "Restrict the ACL of the directory to the"
      + " service account, or choose a directory on a filesystem with POSIX permissions.";
  /** What to do about a storage whose content cannot be trusted (SB84). */
  private static final String CONTENT_REMEDY = "Verify the content, hand it to the user the"
      + " process runs as, restrict the directory and its storage files to their owner yourself"
      + " and start again, or choose another directory.";

  /**
   * A reason to refuse a directory, as a phrase for a message, with what the operator can do
   * about it.
   */
  private record Problem(String text, String remedy) {

    static Problem ofDirectory(String text) {
      return new Problem(text, DIRECTORY_REMEDY);
    }

    static Problem ofContent(String text) {
      return new Problem(text, CONTENT_REMEDY);
    }

    static Problem ofPath(String text) {
      return new Problem(text, PATH_REMEDY);
    }

    static Problem ofUnenforced(String text) {
      return new Problem(text, UNENFORCED_REMEDY);
    }
  }

  private StorageTreeHardening() {
    // utility class — never instantiated
  }

  /**
   * Makes {@code dir} owner-only ({@code 0700}) on POSIX before Eclipse-Store opens it, so the
   * store is never group/other-readable under a default umask: a missing directory is created
   * owner-only, and an existing one that belongs to the process user is restricted
   * (JS-SEC-136). Best-effort: a directory that cannot be restricted — it belongs to another
   * user, or the filesystem refuses — is reported with a warning and never blocks the open;
   * callers that must not open such a directory use {@link #requireOwnerOnly}. On a filesystem
   * without POSIX attributes (SL202, since 00.87.00) a directory it creates gets an owner-only
   * ACL where the filesystem has ACLs, and a directory whose owner-only access cannot be
   * established is reported with the code {@code logPrefix}{@value #UNENFORCED_SUFFIX}.
   *
   * @param dir             storage directory to harden; created if missing
   * @param logPrefix       stable log/audit code prefix for the warning
   *                        (e.g. {@code "persistence/storage-permissions"})
   * @param storeDescription short human phrase naming what the store holds, appended to the
   *                        exposure warning (e.g. "the framework store holds session handles,
   *                        roles and token hashes")
   */
  public static void hardenOwnerOnly(Path dir, String logPrefix, String storeDescription) {
    Optional<Problem> problem =
        restrict(dir, logPrefix, storeDescription, StorageTreeHardening::processUser, false);
    if (problem.isPresent()) {
      HasLogger.staticLogger().warn("{}: {}; {}", logPrefix, problem.get().text(),
          storeDescription);
    }
  }

  /**
   * Like {@link #hardenOwnerOnly}, but fails when {@code dir} is not owner-only afterwards
   * (JS-SEC-136, CWE-276, CWE-732): it belongs to another user, it is not a directory, or its
   * permissions could not be restricted. It also refuses a directory whose content cannot be
   * trusted (SB84, CWE-283, CWE-345): one that group or others may write and that already holds
   * a storage, one with a storage entry that is a symbolic link, belongs to another user or
   * is a regular file with more than one hard link, and one with a storage entry that group or
   * others may write and reach through the directories above it. Such a directory is refused
   * before its permissions are changed. The files Eclipse Store already keeps in the directory are
   * restricted as well ({@link #restrictStorageFiles}); one that cannot be restricted stops the
   * open. On a filesystem without POSIX attributes (JS-SEC-016) permissions cannot be set; there
   * a symbolic link, a path that is not a directory and, where the owner can be read, a
   * directory of another user are refused, and a directory whose owner-only access cannot be
   * established is reported - or refused, with {@value #STRICT_PERMISSIONS_PROPERTY} set
   * (SL202, since 00.87.00).
   *
   * @param dir              storage directory; created owner-only if missing
   * @param logPrefix        stable code that starts the exception message and the log lines
   * @param storeDescription short human phrase naming what the store holds
   * @throws IllegalStateException when the directory cannot be made owner-only, or when its
   *                               content cannot be trusted (SB84); since 00.85.00 (RF04)
   *                               {@code persistence/storage-pair-backup-incomplete} when it
   *                               holds the marker of an unfinished storage-pair backup
   *                               ({@code .jcustos-backup-in-progress}), before anything is changed
   * @since 00.84.00
   */
  public static void requireOwnerOnly(Path dir, String logPrefix, String storeDescription) {
    requireOwnerOnlyDirectory(dir, logPrefix, storeDescription);
  }

  /**
   * {@link #requireOwnerOnly}, returning the real path of the directory it checked
   * (JS-SEC-136, CWE-367). The configured path is checked for a symbolic link at its last
   * element and for its owner, then resolved once; owner, type, permissions and content are
   * judged on the real directory, and every change is made there (SL203, since 00.87.00). A
   * caller that opens the storage at the returned path opens the directory that was checked,
   * even if a link above it is changed afterwards. Refuses a {@code dir} that is a symbolic
   * link; reports a directory above the real directory, or one the configured path is resolved
   * through - the holder of a symbolic link, also of a link inside the target of another link -
   * that another user can replace, and refuses it with
   * {@value #STRICT_PERMISSIONS_PROPERTY} set. Refuses, like {@link #requireOwnerOnly}, a
   * directory whose content cannot be trusted (SB84): group or others could write it and it
   * already holds a storage, or a storage entry in it is a symbolic link, belongs to another
   * user, has more than one hard link, can be written and reached by group or others, or
   * cannot be restricted to its owner. On a filesystem without POSIX attributes the checks of
   * {@link #requireOwnerOnly} for such a filesystem apply, and the real path is returned
   * (SL202).
   *
   * @param dir              storage directory; created owner-only if missing
   * @param logPrefix        stable code that starts the exception message and the log lines
   * @param storeDescription short human phrase naming what the store holds
   * @return the real path of the checked directory
   * @throws IllegalStateException when the directory cannot be made owner-only, is a
   *                               symbolic link, belongs to another user once resolved, or its
   *                               content cannot be trusted (SB84); since
   *                               00.85.00 (RF04) {@code persistence/storage-pair-backup-incomplete}
   *                               when it holds the marker of an unfinished storage-pair backup
   *                               ({@code .jcustos-backup-in-progress}), before anything is changed
   * @since 00.84.00
   */
  public static Path requireOwnerOnlyDirectory(Path dir, String logPrefix,
                                               String storeDescription) {
    return requireOwnerOnly(dir, logPrefix, storeDescription, StorageTreeHardening::processUser);
  }

  /** Test seam: {@code whoAmI} names the principal the directory has to belong to. */
  static Path requireOwnerOnly(Path dir, String logPrefix, String storeDescription,
                               Function<Path, Optional<UserPrincipal>> whoAmI) {
    requireNoUnfinishedPairBackup(dir);
    // SL203 (CWE-367): the configured path is checked for a link and its owner without changing
    // anything that exists, then resolved once; everything below judges and changes the real
    // directory, so that a link swapped in between cannot hand over a directory nobody checked
    Path real = requireOwnedDirectory(dir, logPrefix, storeDescription, whoAmI);
    requireNoUnfinishedPairBackup(real);
    Optional<Problem> problem = restrict(real, logPrefix, storeDescription, whoAmI, true);
    if (problem.isPresent()) {
      throw refusal(logPrefix, problem.get(), storeDescription);
    }
    if (isPosix(real)) {
      // SB84 (CWE-283): once more, now that only the owner can add anything - an entry slipped
      // in before the directory was restricted is caught here
      Optional<UserPrincipal> self = whoAmI.apply(real);
      Optional<String> entries = self.isEmpty()
          ? Optional.of("the user this process runs as could not be determined for " + real)
          : storageEntriesProblem(real, self.get());
      if (entries.isPresent()) {
        throw refusal(logPrefix, Problem.ofContent(entries.get()), storeDescription);
      }
    }
    restrictStorageFiles(real, logPrefix, true);
    return real;
  }

  /**
   * RF04: refuses a directory that still carries the marker of a storage-pair backup that did not
   * finish ({@code .jcustos-backup-in-progress}, see {@link JCustosStoragePair#backupTo(Path)}).
   * Such a directory holds an incomplete backup - one half may be missing, or only partly written
   * - and must not be opened as a storage. Nothing is created or changed. A marker that is a
   * symbolic link counts as well.
   *
   * @throws IllegalStateException {@code persistence/storage-pair-backup-incomplete} when the
   *                               marker is present
   */
  static void requireNoUnfinishedPairBackup(Path dir) {
    Path marker = dir.resolve(JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER);
    if (Files.exists(marker, LinkOption.NOFOLLOW_LINKS)) {
      throw new IllegalStateException(JCustosStoragePair.PAIR_BACKUP_INCOMPLETE_CODE + ": " + dir
          + " holds the marker " + JCustosStoragePair.BACKUP_IN_PROGRESS_MARKER + " of a"
          + " storage-pair backup that did not finish. Its content is incomplete and must not be"
          + " opened or restored. Discard it and restore a complete backup instead. Nothing was"
          + " opened.");
    }
  }

  /**
   * Resolves {@code dir} once and verifies the directories above the result and the directories
   * the configured path is resolved through, link by link (SL203). A directory that another user
   * can replace is reported, or refused with {@value #STRICT_PERMISSIONS_PROPERTY} set. On a
   * filesystem without POSIX attributes the path is resolved all the same (SL202).
   */
  private static Path realPath(Path dir, String logPrefix, String storeDescription,
                               Function<Path, Optional<UserPrincipal>> whoAmI) {
    Path real;
    try {
      real = dir.toRealPath();
    } catch (IOException | RuntimeException unresolvable) {
      throw new IllegalStateException(logPrefix + ": could not resolve " + dir + ": "
          + unresolvable + "; " + storeDescription, unresolvable);
    }
    if (!isPosix(real)) {
      return real;
    }
    // SL203: the seam names the principal for the ancestor checks as well
    Optional<UserPrincipal> self = whoAmI.apply(real);
    if (self.isEmpty()) {
      return real; // the owner checks of the caller refuse the directory
    }
    List<String> problems = new ArrayList<>();
    ancestorProblem(real, self.get()).ifPresent(problems::add);
    configuredChainProblem(dir, self.get()).ifPresent(problems::add);
    for (String problem : problems) {
      if (strictPermissions()) {
        throw refusal(logPrefix, Problem.ofPath(problem), storeDescription);
      }
      HasLogger.staticLogger().warn("{}: {}; {}", logPrefix, problem, storeDescription);
    }
    return real;
  }

  /**
   * JS-SEC-136 (CWE-367): the first directory above {@code real} that someone else than
   * {@code self} or the superuser can rename or replace entries in - it is owned by another
   * user, or group or others may write it without the sticky bit. A filesystem without the
   * {@code unix} attribute view is not checked.
   *
   * @return what is wrong, as a phrase for a message; empty when the chain is safe
   */
  static Optional<String> ancestorProblem(Path real, UserPrincipal self) {
    if (!real.getFileSystem().supportedFileAttributeViews().contains("unix")) {
      return Optional.empty();
    }
    for (Path ancestor = real.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
      Optional<String> problem = replaceableDirectoryProblem(ancestor, self,
          "a directory above the storage directory", "replace the storage directory",
          LinkOption.NOFOLLOW_LINKS);
      if (problem.isPresent()) {
        return problem;
      }
    }
    return Optional.empty();
  }

  /**
   * SL203 (CWE-367, CWE-59): the first directory that the configured path {@code dir} is
   * resolved through, off the real path, and that someone else than {@code self} or the
   * superuser can rename or replace entries in - the rule of {@link #ancestorProblem}. Such a
   * directory escapes {@link #ancestorProblem}: whoever can write it replaces the entry the
   * resolution looks up in it - a symbolic link, or a directory that a later {@code ".."} leaves
   * again - and points the storage elsewhere before the next start.
   *
   * <p>The configured path is resolved the way the operating system resolves it, one element at
   * a time and without normalising it first: a symbolic link is read
   * ({@link Files#readSymbolicLink}) and its target - relative to the directory that holds the
   * link, or absolute - takes its place, so that a link reached inside the target of another
   * link is followed and its holder verified as well, and a {@code ".."} leaves the directory the
   * resolution has reached, not the lexical parent. Every directory a name is looked up in is
   * verified, unless it lies on the real path, which {@link #ancestorProblem} verifies. At most
   * {@value #MAX_LINK_HOPS} links are followed. A filesystem without the {@code unix} attribute
   * view is not checked. Nothing is changed.
   *
   * @param dir  the configured storage directory
   * @param self the principal the directories may belong to besides the superuser
   * @return what is wrong, as a phrase for a message; empty when nobody else can re-point the
   *     path
   * @since 00.87.00
   */
  static Optional<String> configuredChainProblem(Path dir, UserPrincipal self) {
    if (!dir.getFileSystem().supportedFileAttributeViews().contains("unix")) {
      return Optional.empty();
    }
    Path absolute = dir.toAbsolutePath();
    Deque<Path> pending = new ArrayDeque<>();
    absolute.forEach(pending::addLast);
    Path current = absolute.getRoot();
    // the directories a name is looked up in, in the order of the resolution, with their role
    Map<Path, String> lookedUpIn = new LinkedHashMap<>();
    int hops = 0;
    try {
      while (!pending.isEmpty()) {
        String name = pending.removeFirst().toString();
        if (name.isEmpty() || CURRENT_DIRECTORY.equals(name)) {
          continue;
        }
        if (PARENT_DIRECTORY.equals(name)) {
          // current holds no link (each one is replaced by its target), so its parent is the
          // directory the operating system reaches
          Path parent = current.getParent();
          current = parent == null ? current : parent;
          continue;
        }
        Path element = current.resolve(name);
        if (!Files.isSymbolicLink(element)) {
          lookedUpIn.putIfAbsent(current, RESOLVED_THROUGH_ROLE);
          current = element;
          continue;
        }
        if (++hops > MAX_LINK_HOPS) {
          return Optional.of("the configured path " + dir + " of the storage directory passes"
              + " more than " + MAX_LINK_HOPS + " symbolic links");
        }
        String holderRole = "the directory that holds the symbolic link " + element
            + " on the configured path of the storage directory";
        lookedUpIn.merge(current, holderRole,
            (known, link) -> RESOLVED_THROUGH_ROLE.equals(known) ? link : known);
        Path target = Files.readSymbolicLink(element);
        List<Path> names = new ArrayList<>();
        target.forEach(names::add);
        for (int index = names.size() - 1; index >= 0; index--) {
          pending.addFirst(names.get(index));
        }
        if (target.isAbsolute()) {
          current = target.getRoot();
        }
      }
    } catch (IOException | RuntimeException unresolvable) {
      return Optional.of("could not resolve the configured path " + dir + " of the storage"
          + " directory: " + unresolvable);
    }
    Path resolved = current;
    for (Map.Entry<Path, String> directory : lookedUpIn.entrySet()) {
      if (resolved.startsWith(directory.getKey())) {
        continue; // on the real path: the rule of ancestorProblem
      }
      Optional<String> problem = replaceableDirectoryProblem(directory.getKey(), self,
          directory.getValue(), "point the storage elsewhere", LinkOption.NOFOLLOW_LINKS);
      if (problem.isPresent()) {
        return problem;
      }
    }
    return Optional.empty();
  }

  /**
   * JS-SEC-136, SL203: whether someone else than {@code self} or the superuser can rename or
   * replace entries in {@code directory} - it belongs to another user, or group or others may
   * write it without the sticky bit.
   *
   * @param role    what the directory is, for the message
   * @param threat  what the other user can do, for the message
   * @param options how the directory is read
   * @return what is wrong, as a phrase for a message; empty when only {@code self} or the
   *     superuser can change it
   */
  private static Optional<String> replaceableDirectoryProblem(Path directory, UserPrincipal self,
                                                              String role, String threat,
                                                              LinkOption... options) {
    try {
      Map<String, Object> unix = Files.readAttributes(directory, "unix:mode,uid", options);
      int mode = (Integer) unix.get("mode");
      int uid = (Integer) unix.get("uid");
      boolean sticky = (mode & STICKY_BIT) != 0;
      if ((mode & GROUP_OR_OTHERS_WRITE) != 0 && !sticky) {
        return Optional.of(directory + ", " + role + ", can be written by group or others (mode "
            + Integer.toOctalString(mode & MODE_BITS) + "), who can " + threat);
      }
      UserPrincipal owner = Files.getOwner(directory, options);
      if (uid != SUPERUSER_UID && !owner.equals(self)) {
        return Optional.of(directory + ", " + role + ", belongs to '" + owner.getName()
            + "', who can " + threat);
      }
      return Optional.empty();
    } catch (IOException | RuntimeException unreadable) {
      return Optional.of("could not verify " + directory + ", " + role + ": " + unreadable);
    }
  }

  /**
   * Takes group and other access away from what Eclipse Store keeps in {@code dir}: the
   * channel directories, the files in them and the type dictionary (JS-SEC-136), and the lock
   * file {@value StorageDirectoryLock#LOCK_FILE_NAME} of the directory (SB58). Nothing else
   * in the directory is touched, so pointing a storage at a directory that also holds other
   * files does not change those. Lenient: an entry that cannot be restricted - it belongs to
   * another user, or its channel directory cannot be read - is reported with a warning, and
   * the remaining entries are restricted all the same (SB84). Owners are not checked here; a
   * storage directory is opened only after {@link #requireOwnerOnlyDirectory} has verified
   * them and refused any entry that could not be restricted. A no-op on non-POSIX filesystems.
   *
   * @param dir       storage directory or the target of a backup
   * @param logPrefix stable log code prefix for the warning
   * @since 00.84.00
   */
  public static void restrictStorageFiles(Path dir, String logPrefix) {
    restrictStorageFiles(dir, logPrefix, false);
  }

  /**
   * SB84: restricts every storage entry of {@code dir} on its own, so that one entry that
   * cannot be restricted does not leave the others open.
   *
   * An entry that disappears in the meantime needs no restriction and is passed over.
   *
   * @param strict {@code true} to refuse the directory when an entry could not be restricted,
   *               {@code false} to report each such entry with a warning
   * @throws IllegalStateException in strict mode, when an entry could not be restricted
   */
  static void restrictStorageFiles(Path dir, String logPrefix, boolean strict) {
    if (!isPosix(dir) || !Files.isDirectory(dir)) {
      return;
    }
    List<String> failures = new ArrayList<>();
    for (Path dictionary : listOrReport(dir, TYPE_DICTIONARY_GLOB, failures)) {
      dropGroupAndOthers(dictionary, failures);
    }
    // SB58: created owner-only, but a lock file of a copied tree keeps the mode it was given
    Path lockFile = dir.resolve(LOCK_FILE_NAME);
    if (Files.isRegularFile(lockFile, LinkOption.NOFOLLOW_LINKS)) {
      dropGroupAndOthers(lockFile, failures);
    }
    for (Path channel : listOrReport(dir, CHANNEL_DIRECTORY_GLOB, failures)) {
      if (!Files.isDirectory(channel, LinkOption.NOFOLLOW_LINKS)) {
        continue;
      }
      dropGroupAndOthers(channel, failures);
      for (Path file : listOrReport(channel, null, failures)) {
        dropGroupAndOthers(file, failures);
      }
    }
    if (failures.isEmpty()) {
      return;
    }
    if (strict) {
      throw new IllegalStateException(logPrefix + ": " + String.join("; ", failures)
          + ". Hand the storage files to the user the process runs as and restrict them to"
          + " their owner, or choose another directory.");
    }
    for (String failure : failures) {
      HasLogger.staticLogger().warn("{}: {}", logPrefix, failure);
    }
  }

  /**
   * The entries of {@code dir} that match {@code glob} (all entries for {@code null}); a
   * directory that cannot be listed is recorded in {@code failures} and yields no entries.
   */
  private static List<Path> listOrReport(Path dir, String glob, List<String> failures) {
    List<Path> entries = new ArrayList<>();
    try (DirectoryStream<Path> stream = glob == null
        ? Files.newDirectoryStream(dir)
        : Files.newDirectoryStream(dir, glob)) {
      stream.forEach(entries::add);
    } catch (NoSuchFileException vanished) {
      // removed in the meantime (a running instance cleaning up): nothing left to restrict
    } catch (IOException | RuntimeException listFailure) {
      failures.add("could not restrict the files in " + dir + " to their owner: " + listFailure);
    }
    return entries;
  }

  /**
   * @param refuseOpenWithContent {@code true} to refuse, before anything is changed, a
   *                              directory whose content cannot be trusted (SB84): group or
   *                              others could write it and it already holds a storage, or a
   *                              storage entry in it fails {@link #storageEntriesProblem}
   * @return empty when {@code dir} is owner-only now - or, on a filesystem without POSIX
   *     attributes, when it passed the checks made there and its missing owner-only protection
   *     was at most reported (SL202); otherwise what is wrong with it
   */
  private static Optional<Problem> restrict(Path dir, String logPrefix, String storeDescription,
                                           Function<Path, Optional<UserPrincipal>> whoAmI,
                                           boolean refuseOpenWithContent) {
    if (!isPosix(dir)) {
      return restrictWithoutPosix(dir, logPrefix, storeDescription, whoAmI);
    }
    try {
      if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
        createOwnerOnlyDirectory(dir);
      }
      PosixFileAttributes attributes =
          Files.readAttributes(dir, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      Optional<String> notOwned = ownershipProblem(dir, attributes, whoAmI);
      if (notOwned.isPresent()) {
        return notOwned.map(Problem::ofDirectory);
      }
      if (refuseOpenWithContent) {
        Optional<String> untrusted = untrustedContentProblem(dir, attributes, whoAmI);
        if (untrusted.isPresent()) {
          return untrusted.map(Problem::ofContent);
        }
      }
      EnumSet<PosixFilePermission> ownerBits = EnumSet.noneOf(PosixFilePermission.class);
      ownerBits.addAll(attributes.permissions());
      if (ownerBits.removeAll(GROUP_OR_OTHERS)) {
        // rights are taken away, never added: the owner's own bits stay as they are
        Files.setPosixFilePermissions(dir, ownerBits);
        // SB84: only an empty directory, or one whose content nobody else could write, gets
        // this far
        HasLogger.staticLogger().warn(
            "{}: {} was accessible beyond its owner ({}) and has been restricted to {}",
            logPrefix, dir, PosixFilePermissions.toString(attributes.permissions()),
            PosixFilePermissions.toString(ownerBits));
        // some mounts accept the call and keep their fixed mode: believe what is there now
        Set<PosixFilePermission> effective = Files.getPosixFilePermissions(dir);
        if (effective.stream().anyMatch(GROUP_OR_OTHERS::contains)) {
          return Optional.of(Problem.ofDirectory(dir + " is still accessible beyond its owner ("
              + PosixFilePermissions.toString(effective) + "); the filesystem ignored the change"));
        }
      }
      return Optional.empty();
    } catch (IOException | RuntimeException hardenFailure) {
      return Optional.of(Problem.ofDirectory(
          "could not restrict " + dir + " to its owner: " + hardenFailure));
    }
  }

  /**
   * SB84 (CWE-283, CWE-345): what an existing directory of the process user already holds is
   * adopted as the security state only when nobody else can have written it. A directory that
   * group or others may write and that holds a storage is refused; so is one with a storage
   * entry that fails {@link #storageEntriesProblem} or {@link #reachableWritableEntryProblem}.
   * Nothing is changed for the check.
   */
  private static Optional<String> untrustedContentProblem(Path dir,
      PosixFileAttributes attributes, Function<Path, Optional<UserPrincipal>> whoAmI)
      throws IOException {
    Set<PosixFilePermission> permissions = attributes.permissions();
    boolean writableByOthers = permissions.contains(PosixFilePermission.GROUP_WRITE)
        || permissions.contains(PosixFilePermission.OTHERS_WRITE);
    if (writableByOthers && holdsStorage(dir)) {
      return Optional.of(dir + " could be written by group or others ("
          + PosixFilePermissions.toString(permissions) + ") and already holds a storage; this"
          + " process cannot tell who wrote it");
    }
    Optional<UserPrincipal> self = whoAmI.apply(dir);
    if (self.isEmpty()) {
      return Optional.of("the user this process runs as could not be determined for " + dir);
    }
    Optional<String> entries = storageEntriesProblem(dir, self.get());
    if (entries.isPresent()) {
      return entries;
    }
    return reachableWritableEntryProblem(dir, permissions);
  }

  /**
   * SB84 (CWE-345, CWE-732): a type dictionary, a channel directory or a file in a channel that
   * group or others may write, and that they can reach because the storage directory - and, for
   * a file, its channel directory - lets them pass. Such an entry could have been rewritten in
   * place while the application was stopped, although the storage directory itself was not
   * writable for them. The lock file holds no state that is adopted and is not judged here.
   *
   * <p>The classes are not matched against the groups of the entries: whether a group member
   * passes a directory through its group bits or its other bits depends on the group the
   * directory belongs to. An entry is refused as soon as group or others may write it and every
   * directory on its way grants execute to group or others; this refuses a few modes nobody
   * else could in fact use, and never misses one they could. Runs after
   * {@link #storageEntriesProblem}, so links and entries of other users are already refused.
   * An entry that disappears in the meantime is passed over. Nothing is changed.</p>
   *
   * @param dir            the storage directory
   * @param dirPermissions the permissions of {@code dir}, as read for the ownership check
   * @return what is wrong, as a phrase for a message; empty when nobody else can write an entry
   */
  private static Optional<String> reachableWritableEntryProblem(Path dir,
      Set<PosixFilePermission> dirPermissions) throws IOException {
    if (!passableByOthers(dirPermissions)) {
      return Optional.empty(); // nobody else reaches anything below an owner-only directory
    }
    try (DirectoryStream<Path> dictionaries = Files.newDirectoryStream(dir, TYPE_DICTIONARY_GLOB)) {
      for (Path dictionary : dictionaries) {
        Optional<String> problem = writableEntry(dictionary, dir, dirPermissions);
        if (problem.isPresent()) {
          return problem;
        }
      }
    }
    try (DirectoryStream<Path> channels = Files.newDirectoryStream(dir, CHANNEL_DIRECTORY_GLOB)) {
      for (Path channel : channels) {
        Optional<PosixFileAttributes> channelAttributes = existingAttributes(channel);
        if (channelAttributes.isEmpty() || !channelAttributes.get().isDirectory()) {
          continue; // vanished, or nothing Eclipse Store reads as a channel
        }
        Optional<String> problem = writableEntry(channel, dir, dirPermissions);
        if (problem.isPresent()) {
          return problem;
        }
        if (!passableByOthers(channelAttributes.get().permissions())) {
          continue;
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(channel)) {
          for (Path file : files) {
            Optional<String> fileProblem = writableEntry(file, dir, dirPermissions);
            if (fileProblem.isPresent()) {
              return fileProblem;
            }
          }
        } catch (NoSuchFileException vanished) {
          // the channel was removed in the meantime: nothing of it is opened
        }
      }
    }
    return Optional.empty();
  }

  /** SB84: {@code entry}, reached through {@code dir}, if group or others may write it. */
  private static Optional<String> writableEntry(Path entry, Path dir,
                                                Set<PosixFilePermission> dirPermissions)
      throws IOException {
    Optional<PosixFileAttributes> attributes = existingAttributes(entry);
    if (attributes.isEmpty()) {
      return Optional.empty();
    }
    Set<PosixFilePermission> permissions = attributes.get().permissions();
    if (!permissions.contains(PosixFilePermission.GROUP_WRITE)
        && !permissions.contains(PosixFilePermission.OTHERS_WRITE)) {
      return Optional.empty();
    }
    return Optional.of(entry + " could be written by group or others ("
        + PosixFilePermissions.toString(permissions) + "), who reach it through " + dir + " ("
        + PosixFilePermissions.toString(dirPermissions) + "); this process cannot tell who"
        + " wrote it");
  }

  /** Whether group or others may pass through a directory with these permissions. */
  private static boolean passableByOthers(Set<PosixFilePermission> permissions) {
    return permissions.contains(PosixFilePermission.GROUP_EXECUTE)
        || permissions.contains(PosixFilePermission.OTHERS_EXECUTE);
  }

  /**
   * The attributes of {@code entry}, read without following a link; empty when it no longer
   * exists.
   */
  private static Optional<PosixFileAttributes> existingAttributes(Path entry) throws IOException {
    try {
      return Optional.of(
          Files.readAttributes(entry, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS));
    } catch (NoSuchFileException vanished) {
      return Optional.empty();
    }
  }

  /** Whether {@code dir} holds a type dictionary or a channel directory of Eclipse Store. */
  private static boolean holdsStorage(Path dir) throws IOException {
    for (String glob : List.of(TYPE_DICTIONARY_GLOB, CHANNEL_DIRECTORY_GLOB)) {
      try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir, glob)) {
        if (entries.iterator().hasNext()) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * SB84 (CWE-283, CWE-345, CWE-59): judges every entry Eclipse Store reads from {@code real} -
   * the type dictionaries, the lock file {@value StorageDirectoryLock#LOCK_FILE_NAME}, the
   * channel directories and every entry in them - read without following a link. Another
   * account cannot create a file that belongs to the process user, so an entry of another
   * owner is the trace of a storage that was laid out by someone else. An entry is refused
   * when it is a symbolic link (Eclipse Store would follow it), belongs to another user than
   * {@code self} (who could open its permissions again at any time), is a regular file with
   * more than one hard link (a second name outside the directory keeps it readable and
   * writable) or, inside a channel directory, is not a regular file. The link count is read
   * only where the filesystem offers the {@code unix} attribute view. An entry that disappears
   * while it is checked - a running instance cleaning up its files - is passed over: nothing
   * opens it, and the lock of the storage directory refuses a second process afterwards with
   * its own code. Nothing is changed.
   *
   * @param real the storage directory
   * @param self the principal the entries have to belong to
   * @return what is wrong, as a phrase for a message; empty when every entry is sound or the
   *     filesystem has no POSIX attributes
   */
  static Optional<String> storageEntriesProblem(Path real, UserPrincipal self) {
    if (!isPosix(real)) {
      return Optional.empty();
    }
    boolean countLinks = real.getFileSystem().supportedFileAttributeViews().contains("unix");
    try {
      List<Path> topLevel = new ArrayList<>();
      try (DirectoryStream<Path> dictionaries = Files.newDirectoryStream(real, TYPE_DICTIONARY_GLOB)) {
        dictionaries.forEach(topLevel::add);
      }
      Path lockFile = real.resolve(LOCK_FILE_NAME);
      if (Files.exists(lockFile, LinkOption.NOFOLLOW_LINKS)) {
        topLevel.add(lockFile);
      }
      for (Path entry : topLevel) {
        Optional<String> problem = entryProblem(entry, self, countLinks, false);
        if (problem.isPresent()) {
          return problem;
        }
      }
      try (DirectoryStream<Path> channels = Files.newDirectoryStream(real, CHANNEL_DIRECTORY_GLOB)) {
        for (Path channel : channels) {
          Optional<String> problem = entryProblem(channel, self, countLinks, false);
          if (problem.isPresent()) {
            return problem;
          }
          if (!Files.isDirectory(channel, LinkOption.NOFOLLOW_LINKS)) {
            continue; // not a channel Eclipse Store would read
          }
          try (DirectoryStream<Path> files = Files.newDirectoryStream(channel)) {
            for (Path file : files) {
              Optional<String> fileProblem = entryProblem(file, self, countLinks, true);
              if (fileProblem.isPresent()) {
                return fileProblem;
              }
            }
          } catch (NoSuchFileException vanished) {
            // the channel was removed in the meantime: nothing of it is opened
          }
        }
      }
      return Optional.empty();
    } catch (IOException | RuntimeException unreadable) {
      return Optional.of("could not verify the storage files in " + real + ": " + unreadable);
    }
  }

  /**
   * SB84: one storage entry, read without following a link; see {@link #storageEntriesProblem}.
   * An entry that no longer exists is no problem: nothing opens it.
   */
  static Optional<String> entryProblem(Path entry, UserPrincipal self, boolean countLinks,
                                       boolean regularFileOnly) throws IOException {
    Optional<PosixFileAttributes> existing = existingAttributes(entry);
    if (existing.isEmpty()) {
      return Optional.empty();
    }
    PosixFileAttributes attributes = existing.get();
    if (attributes.isSymbolicLink()) {
      return Optional.of(entry + " is a symbolic link; the storage would follow it to whatever it"
          + " points to");
    }
    if (!self.equals(attributes.owner())) {
      return Optional.of(entry + " belongs to '" + attributes.owner().getName()
          + "', not to the user this process runs as; the storage was not written by this"
          + " application");
    }
    if (regularFileOnly && !attributes.isRegularFile()) {
      return Optional.of(entry + " is not a regular file; a channel directory holds nothing else");
    }
    if (countLinks && attributes.isRegularFile()) {
      int links;
      try {
        links = (Integer) Files.getAttribute(entry, LINK_COUNT_ATTRIBUTE, LinkOption.NOFOLLOW_LINKS);
      } catch (NoSuchFileException vanished) {
        return Optional.empty();
      }
      if (links > 1) {
        return Optional.of(entry + " has " + links + " hard links; another name for a storage"
            + " file keeps it readable and writable outside the storage directory");
      }
    }
    return Optional.empty();
  }

  /**
   * JS-SEC-136 (CWE-59, CWE-367): judges the entry at the configured path itself, read without
   * following a link. A symbolic link there would be resolved again by the storage, after the
   * check.
   *
   * @return empty when {@code dir} is a directory that belongs to the principal {@code whoAmI}
   *     names; otherwise what is wrong with it, as a phrase for a message
   */
  private static Optional<String> ownershipProblem(Path dir, PosixFileAttributes attributes,
                                                   Function<Path, Optional<UserPrincipal>> whoAmI) {
    if (attributes.isSymbolicLink()) {
      return Optional.of(dir + " is a symbolic link; the storage would open whatever it points"
          + " to when it starts, not what was checked - configure the directory it points to");
    }
    if (!attributes.isDirectory()) {
      return Optional.of(dir + " is not a directory");
    }
    Optional<UserPrincipal> self = whoAmI.apply(dir);
    if (self.isEmpty() || !self.get().equals(attributes.owner())) {
      return Optional.of(dir + " belongs to '" + attributes.owner().getName()
          + "', not to the user this process runs as, and has the permissions "
          + PosixFilePermissions.toString(attributes.permissions()));
    }
    return Optional.empty();
  }

  /**
   * SB57 (CWE-367, CWE-276, CWE-530): the checks of {@link #requireOwnerOnlyDirectory} without
   * changing anything that exists - {@code dir} must be a directory, not a symbolic link, and
   * belong to the principal {@code whoAmI} names; a missing one is created owner-only. Its
   * permissions and its entries are left as they are, so that a backup target that already
   * holds something can be refused untouched. The result is the real path, resolved once after
   * the checks; everything that follows works on it, never on the configured path again. The
   * directories above the real path and those the configured path is resolved through, link by
   * link, are verified ({@link #ancestorProblem}, {@link #configuredChainProblem}). On a filesystem
   * without POSIX attributes the link, type and owner checks of such a filesystem apply and the
   * real path is returned (SL202).
   *
   * @param dir              directory to check; created owner-only if missing
   * @param logPrefix        stable code that starts the exception message and the log lines
   * @param storeDescription short human phrase naming what the directory is to hold
   * @param whoAmI           names the principal the directory has to belong to
   * @return the real path of the checked directory
   * @throws IllegalStateException when the directory is a symbolic link, not a directory,
   *                               belongs to another user or cannot be inspected
   */
  static Path requireOwnedDirectory(Path dir, String logPrefix, String storeDescription,
                                    Function<Path, Optional<UserPrincipal>> whoAmI) {
    Optional<String> problem;
    try {
      if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
        createOwnerOnlyDirectory(dir);
      }
      problem = isPosix(dir)
          ? ownershipProblem(dir,
              Files.readAttributes(dir, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS),
              whoAmI)
          : ownershipProblemWithoutPosix(dir, whoAmI);
    } catch (IOException | RuntimeException inspectFailure) {
      problem = Optional.of("could not inspect " + dir + ": " + inspectFailure);
    }
    if (problem.isPresent()) {
      throw refusal(logPrefix, Problem.ofDirectory(problem.get()), storeDescription);
    }
    return realPath(dir, logPrefix, storeDescription, whoAmI);
  }

  /**
   * SB57: restricts an already checked real directory ({@link #requireOwnedDirectory}) to its
   * owner ({@code 0700}), with the checks of {@link #requireOwnerOnly} repeated on it.
   *
   * @throws IllegalStateException when the directory cannot be made owner-only
   */
  static void restrictOwnedDirectory(Path real, String logPrefix, String storeDescription,
                                     Function<Path, Optional<UserPrincipal>> whoAmI) {
    Optional<Problem> problem = restrict(real, logPrefix, storeDescription, whoAmI, false);
    if (problem.isPresent()) {
      throw refusal(logPrefix, problem.get(), storeDescription);
    }
  }

  /**
   * SB57 (CWE-367): verifies, without changing anything, that {@code real} is still a directory
   * of the principal {@code whoAmI} names, not a symbolic link, and without rights for group or
   * others - the check after something was written into it. On a filesystem without POSIX
   * attributes only link, type and owner are verified (SL202).
   *
   * @throws IllegalStateException when the directory is no longer owner-only
   */
  static void requireStillOwnerOnly(Path real, String logPrefix, String storeDescription,
                                    Function<Path, Optional<UserPrincipal>> whoAmI) {
    Optional<String> problem;
    if (!isPosix(real)) {
      problem = ownershipProblemWithoutPosix(real, whoAmI);
      if (problem.isPresent()) {
        throw refusal(logPrefix, Problem.ofDirectory(problem.get()), storeDescription);
      }
      return;
    }
    try {
      PosixFileAttributes attributes =
          Files.readAttributes(real, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      problem = ownershipProblem(real, attributes, whoAmI);
      if (problem.isEmpty()
          && attributes.permissions().stream().anyMatch(GROUP_OR_OTHERS::contains)) {
        problem = Optional.of(real + " is accessible beyond its owner ("
            + PosixFilePermissions.toString(attributes.permissions()) + ")");
      }
    } catch (IOException | RuntimeException inspectFailure) {
      problem = Optional.of("could not inspect " + real + ": " + inspectFailure);
    }
    if (problem.isPresent()) {
      throw refusal(logPrefix, Problem.ofDirectory(problem.get()), storeDescription);
    }
  }

  private static IllegalStateException refusal(String logPrefix, Problem problem,
                                               String storeDescription) {
    return new IllegalStateException(logPrefix + ": " + problem.text() + "; " + storeDescription
        + ". " + problem.remedy());
  }

  private static boolean isPosix(Path path) {
    return path.getFileSystem().supportedFileAttributeViews().contains("posix");
  }

  /** SL202, SL203: whether {@value #STRICT_PERMISSIONS_PROPERTY} is set to {@code true}. */
  static boolean strictPermissions() {
    return Boolean.getBoolean(STRICT_PERMISSIONS_PROPERTY);
  }

  /**
   * Creates {@code dir} and any missing parent: owner-only ({@code 0700}) on POSIX; elsewhere
   * the new directory gets an ACL that allows its owner only, where the filesystem has ACLs
   * (SL202). The ACL entry is inherited by the files and directories created in it.
   */
  private static void createOwnerOnlyDirectory(Path dir) throws IOException {
    if (isPosix(dir)) {
      Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(OWNER_ONLY_DIRECTORY));
      return;
    }
    Files.createDirectories(dir);
    AclFileAttributeView acl =
        Files.getFileAttributeView(dir, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
    if (acl == null) {
      return; // reported by the caller: owner-only access cannot be enforced here
    }
    UserPrincipal owner = acl.getOwner();
    acl.setAcl(List.of(AclEntry.newBuilder()
        .setType(AclEntryType.ALLOW)
        .setPrincipal(owner)
        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
        .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT)
        .build()));
  }

  /**
   * SL202 (CWE-276, CWE-778): the hardening of {@code dir} on a filesystem without POSIX
   * attributes. A missing directory is created ({@link #createOwnerOnlyDirectory}); a symbolic
   * link, a path that is not a directory and a directory of another user are refused
   * ({@link #ownershipProblemWithoutPosix}). Whether the directory is owner-only is judged by
   * its ACL ({@link #aclProblem}); when it is not, or there is no ACL, the missing protection
   * is reported with {@code logPrefix}{@value #UNENFORCED_SUFFIX} once per directory, or
   * refused with {@value #STRICT_PERMISSIONS_PROPERTY} set.
   */
  private static Optional<Problem> restrictWithoutPosix(Path dir, String logPrefix,
      String storeDescription, Function<Path, Optional<UserPrincipal>> whoAmI) {
    try {
      if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
        createOwnerOnlyDirectory(dir);
      }
      Optional<String> notOwned = ownershipProblemWithoutPosix(dir, whoAmI);
      if (notOwned.isPresent()) {
        return notOwned.map(Problem::ofDirectory);
      }
      Optional<String> unenforced = aclProblem(dir);
      if (unenforced.isEmpty()) {
        return Optional.empty();
      }
      String text = "owner-only permissions cannot be enforced for " + dir + " on this"
          + " filesystem: " + unenforced.get();
      if (strictPermissions()) {
        return Optional.of(Problem.ofUnenforced(text));
      }
      reportUnenforced(dir, logPrefix, text, storeDescription);
      return Optional.empty();
    } catch (IOException | RuntimeException hardenFailure) {
      return Optional.of(Problem.ofDirectory(
          "could not restrict " + dir + " to its owner: " + hardenFailure));
    }
  }

  /**
   * SL202: warns once per directory and process that owner-only access cannot be enforced for
   * {@code dir}.
   */
  private static void reportUnenforced(Path dir, String logPrefix, String text,
                                       String storeDescription) {
    if (REPORTED_UNENFORCED.add(dir.toAbsolutePath().normalize().toUri().toString())) {
      HasLogger.staticLogger().warn("{}{}: {}; restrict its ACL to the service account; {}",
          logPrefix, UNENFORCED_SUFFIX, text, storeDescription);
    }
  }

  /**
   * SL202 (CWE-59, CWE-283): link, type and owner of {@code dir} on a filesystem without POSIX
   * attributes, read without following a link. The owner is compared only where the filesystem
   * offers the {@code owner} view. It has to be the principal {@code whoAmI} names, or the owner
   * that a file created by this process gets ({@link #probeOwner}): on Windows, what an
   * administrator creates often belongs to the group of the administrators rather than to the
   * account. Nothing is created in {@code dir}, so that a backup target of another account is
   * refused untouched (SB57).
   *
   * @return what is wrong, as a phrase for a message; empty when the directory may be used
   */
  static Optional<String> ownershipProblemWithoutPosix(Path dir,
      Function<Path, Optional<UserPrincipal>> whoAmI) {
    try {
      BasicFileAttributes attributes =
          Files.readAttributes(dir, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      if (attributes.isSymbolicLink()) {
        return Optional.of(dir + " is a symbolic link; the storage would open whatever it points"
            + " to when it starts, not what was checked - configure the directory it points to");
      }
      if (!attributes.isDirectory()) {
        return Optional.of(dir + " is not a directory");
      }
      if (!dir.getFileSystem().supportedFileAttributeViews().contains("owner")) {
        return Optional.empty();
      }
      UserPrincipal owner = Files.getOwner(dir, LinkOption.NOFOLLOW_LINKS);
      if (whoAmI.apply(dir).filter(owner::equals).isPresent()
          || probeOwner(dir).filter(owner::equals).isPresent()) {
        return Optional.empty();
      }
      return Optional.of(dir + " belongs to '" + owner.getName() + "', not to the user this"
          + " process runs as");
    } catch (IOException | RuntimeException inspectFailure) {
      return Optional.of("could not inspect " + dir + ": " + inspectFailure);
    }
  }

  /**
   * SL202: why {@code dir} is not owner-only by its ACL - the filesystem has no ACLs, or an
   * entry allows access to another principal than the owner.
   *
   * @return the reason, as a phrase for a message; empty when only the owner is allowed access
   */
  private static Optional<String> aclProblem(Path dir) throws IOException {
    AclFileAttributeView view =
        Files.getFileAttributeView(dir, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
    if (view == null) {
      return Optional.of("it has neither POSIX permissions nor an ACL");
    }
    UserPrincipal owner = view.getOwner();
    List<String> others = view.getAcl().stream()
        .filter(entry -> entry.type() == AclEntryType.ALLOW)
        .map(AclEntry::principal)
        .filter(principal -> !principal.equals(owner))
        .map(UserPrincipal::getName)
        .distinct()
        .toList();
    return others.isEmpty()
        ? Optional.empty()
        : Optional.of("its ACL allows access to " + String.join(", ", others));
  }

  /**
   * SL202: the owner of a file this process creates, probed in the temporary directory of the
   * process ({@code java.io.tmpdir}) - never in {@code dir}, whose owner is in question and which
   * may belong to another account. The owner of a new file follows the process, not the
   * directory, so the probe there answers for {@code dir} as well. Empty when {@code dir} is not
   * on the default filesystem, whose principals the probe could not be compared with, or when no
   * probe can be created; the caller then refuses the directory.
   */
  private static Optional<UserPrincipal> probeOwner(Path dir) {
    if (dir.getFileSystem() != FileSystems.getDefault()) {
      return Optional.empty();
    }
    Path probe = null;
    try {
      probe = Files.createTempFile(".storage-owner-", ".probe");
      return Optional.of(Files.getOwner(probe, LinkOption.NOFOLLOW_LINKS));
    } catch (IOException | RuntimeException probeFailed) {
      return Optional.empty();
    } finally {
      if (probe != null) {
        try {
          Files.deleteIfExists(probe);
        } catch (IOException ignored) {
          // best effort — an empty probe file carries nothing
        }
      }
    }
  }

  /**
   * SL201 (CWE-276, CWE-732): starts Eclipse Store at {@code checkedDirectory} - the real path
   * {@link #requireOwnerOnlyDirectory} returned - so that every data and transaction file is
   * restricted to its owner before the first byte is written into it, including the files
   * Eclipse Store creates while it runs: a new data file at about 8 MB, the target of a
   * housekeeping transfer. A file that does not exist yet is created owner-only. A file that
   * cannot be restricted is not written into; the write fails and Eclipse Store stops the
   * storage. Right after the start, what the start created - the channel directories, the
   * transaction log, the type dictionary - is restricted as well ({@link #restrictStorageFiles});
   * when that fails, the storage is shut down again and the start is refused. Apart from the
   * writer the storage is started exactly as {@code EmbeddedStorage.start(checkedDirectory)}
   * starts it. On a filesystem without POSIX attributes the files are written unchanged: they
   * inherit the ACL of the directory (SL202).
   *
   * @param checkedDirectory the checked real storage directory
   * @param logPrefix        stable code that starts the message of a refused write or start
   * @return the started storage manager
   * @throws IllegalStateException when what the start created cannot be restricted to its
   *                               owner; the storage is shut down then
   * @since 00.87.00
   */
  public static EmbeddedStorageManager startOwnerOnly(Path checkedDirectory, String logPrefix) {
    EmbeddedStorageFoundation<?> foundation = EmbeddedStorage.Foundation(checkedDirectory);
    if (isPosix(checkedDirectory)) {
      foundation.setWriterProvider(
          OwnerOnlyStorageFileWriter.provider(foundation.getWriterProvider(), logPrefix));
    }
    EmbeddedStorageManager manager = foundation.start();
    try {
      // what the start has just created carries the process umask; take the open rights away
      restrictStorageFiles(checkedDirectory, logPrefix, true);
    } catch (RuntimeException restrictFailure) {
      try {
        manager.shutdown();
      } catch (RuntimeException secondary) {
        restrictFailure.addSuppressed(secondary);
      }
      throw restrictFailure;
    }
    return manager;
  }

  /**
   * SL201: restricts one storage file to its owner before Eclipse Store writes into it; a file
   * that does not exist yet is created owner-only. A no-op on a filesystem without POSIX
   * attributes.
   *
   * @throws IllegalStateException when the file is a symbolic link or cannot be restricted
   */
  static void restrictStorageFile(Path file, String logPrefix) {
    if (!isPosix(file)) {
      return;
    }
    List<String> failures = new ArrayList<>();
    try {
      try {
        Files.createFile(file, PosixFilePermissions.asFileAttribute(OWNER_ONLY_FILE));
      } catch (FileAlreadyExistsException exists) {
        // the usual case: Eclipse Store has just created it with the process umask
      }
      if (Files.isSymbolicLink(file)) {
        failures.add(file + " is a symbolic link");
      } else {
        dropGroupAndOthers(file, failures);
      }
    } catch (IOException | RuntimeException restrictFailure) {
      failures.add("could not restrict " + file + " to its owner: " + restrictFailure);
    }
    if (!failures.isEmpty()) {
      throw new IllegalStateException(logPrefix + ": " + String.join("; ", failures)
          + "; nothing was written into it. Hand the storage files to the user the process runs"
          + " as and restrict them to their owner, or choose another directory.");
    }
  }

  /**
   * Removes group and other access from one entry; a symbolic link is left alone. The owner is
   * not compared here: for an entry of another user the change fails, and the failure is
   * recorded in {@code failures} instead of ending the pass (SB84). A storage directory has
   * had the owners of its entries verified before ({@link #storageEntriesProblem}). An entry
   * that no longer exists needs no restriction.
   */
  private static void dropGroupAndOthers(Path entry, List<String> failures) {
    try {
      Optional<PosixFileAttributes> existing = existingAttributes(entry);
      if (existing.isEmpty()) {
        return;
      }
      PosixFileAttributes attributes = existing.get();
      if (attributes.isSymbolicLink()) {
        return;
      }
      EnumSet<PosixFilePermission> ownerBits = EnumSet.noneOf(PosixFilePermission.class);
      ownerBits.addAll(attributes.permissions());
      if (ownerBits.removeAll(GROUP_OR_OTHERS)) {
        Files.setPosixFilePermissions(entry, ownerBits);
      }
    } catch (NoSuchFileException vanished) {
      // removed between reading and restricting: nothing left to restrict
    } catch (IOException | RuntimeException restrictFailure) {
      failures.add("could not restrict " + entry + " to its owner: " + restrictFailure);
    }
  }

  /**
   * The principal that files created by this process belong to — the approach of
   * {@code FileBootstrapTokenStore} (JS-SEC-130): resolved from {@code user.name}; where that
   * name has no entry in the user database (a container running under an arbitrary uid), the
   * owner of a probe file created in the directory is used instead.
   *
   * @return the principal, or empty when it cannot be determined
   */
  static Optional<UserPrincipal> processUser(Path dir) {
    try {
      return Optional.of(dir.getFileSystem().getUserPrincipalLookupService()
          .lookupPrincipalByName(System.getProperty("user.name")));
    } catch (IOException | RuntimeException lookupFailed) {
      // fall through to the probe
    }
    Path probe = null;
    try {
      probe = Files.createTempFile(dir, ".storage-owner-", ".probe",
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
      return Optional.of(Files.getOwner(probe, LinkOption.NOFOLLOW_LINKS));
    } catch (IOException | RuntimeException probeFailed) {
      return Optional.empty();
    } finally {
      if (probe != null) {
        try {
          Files.deleteIfExists(probe);
        } catch (IOException ignored) {
          // best effort — an empty probe file carries nothing
        }
      }
    }
  }
}
