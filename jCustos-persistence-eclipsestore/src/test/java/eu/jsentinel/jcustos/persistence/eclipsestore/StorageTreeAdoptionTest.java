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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SB84 (CWE-283, CWE-345, CWE-732): a storage directory that others could write until the
 * start, or whose entries are not plainly the application's own, is refused instead of being
 * restricted and adopted as the security state. Real directories and real Eclipse-Store
 * storages throughout; another account is stood in for by a real, fixed principal.
 */
@DisplayName("Eclipse-Store storage - SB84: what an existing directory holds is adopted only when nobody else can have written it")
class StorageTreeAdoptionTest {

  private static final String CODE = "persistence/storage-permissions";
  private static final String REFUSAL = CODE + ": ";
  private static final Set<PosixFilePermission> GROUP_WRITABLE =
      PosixFilePermissions.fromString("rwxrwxr-x");
  private static final Set<PosixFilePermission> OWNER_ONLY =
      PosixFilePermissions.fromString("rwx------");
  /** A directory others may pass and read, but not write: mkdir under a umask of 0022. */
  private static final Set<PosixFilePermission> PASSABLE =
      PosixFilePermissions.fromString("rwxr-xr-x");
  private static final Set<PosixFilePermission> GROUP_WRITABLE_FILE =
      PosixFilePermissions.fromString("rw-rw-r--");
  private static final Set<PosixFilePermission> READABLE_FILE =
      PosixFilePermissions.fromString("rw-r--r--");
  /** The remedy of a directory that is not the application's own. */
  private static final String DIRECTORY_REMEDY = "Hand the directory to the user the process";
  /** The remedy of a storage whose content cannot be trusted. */
  private static final String CONTENT_REMEDY = "Verify the content";
  private static final RoleName ADMIN = new RoleName("ADMIN");
  private static final RoleAssignmentKey MALLORY =
      new RoleAssignmentKey(TenantId.DEFAULT, new SubjectId("mallory"));

  @TempDir
  Path base;

  private void assumePosix() {
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("posix"),
        "owner and permissions exist on POSIX filesystems only (JS-SEC-016)");
  }

  private void assumeNotRoot() throws IOException {
    assumeFalse("root".equals(Files.getOwner(base).getName()),
        "the superuser reads and changes everything; permission failures cannot be provoked");
  }

  /** A storage written by the application itself, holding one role assignment. */
  private Path storageWithRole(String name) {
    Path store = base.resolve(name);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
      storage.roleAssignmentStore().assignRole(MALLORY, ADMIN);
    }
    return store;
  }

  /** Mode and content hash of every entry below {@code directory}, the directory included. */
  private static Map<Path, String> fingerprint(Path directory) throws IOException {
    Map<Path, String> fingerprint = new TreeMap<>();
    try (Stream<Path> walk = Files.walk(directory)) {
      for (Path entry : walk.toList()) {
        String mode = PosixFilePermissions.toString(
            Files.getPosixFilePermissions(entry, LinkOption.NOFOLLOW_LINKS));
        String content = Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)
            ? sha256(Files.readAllBytes(entry)) : "";
        fingerprint.put(entry, mode + " " + content);
      }
    }
    return fingerprint;
  }

  private static String sha256(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (NoSuchAlgorithmException impossible) {
      throw new IllegalStateException(impossible);
    }
  }

  private static Path firstDataFile(Path store) throws IOException {
    try (Stream<Path> files = Files.list(store.resolve("channel_0"))) {
      return files.filter(file -> file.getFileName().toString().endsWith(".dat"))
          .findFirst().orElseThrow();
    }
  }

  private static IllegalStateException refusedOpen(Path store) {
    return assertThrows(IllegalStateException.class,
        () -> EclipseStoreJCustosStorage.openAt(store).close());
  }

  private static Path typeDictionary(Path store) throws IOException {
    try (Stream<Path> entries = Files.list(store)) {
      return entries.filter(entry -> entry.getFileName().toString().endsWith(".ptd"))
          .findFirst().orElseThrow();
    }
  }

  /** The entries below {@code directory}, the directory included, that keep group or other rights. */
  private static List<Path> openEntries(Path directory) throws IOException {
    try (Stream<Path> walk = Files.walk(directory)) {
      return walk.filter(entry -> {
        try {
          return Files.getPosixFilePermissions(entry, LinkOption.NOFOLLOW_LINKS).stream()
              .anyMatch(p -> p.name().startsWith("GROUP_") || p.name().startsWith("OTHERS_"));
        } catch (IOException unreadable) {
          throw new IllegalStateException(unreadable);
        }
      }).toList();
    }
  }

  /** A refusal of the content names that remedy, once, and not the one for a foreign directory. */
  private static void assertContentRemedy(IllegalStateException refused) {
    String message = refused.getMessage();
    assertEquals(message.indexOf(CONTENT_REMEDY), message.lastIndexOf(CONTENT_REMEDY), message);
    assertTrue(message.contains(CONTENT_REMEDY), message);
    assertFalse(message.contains(DIRECTORY_REMEDY), message);
  }

  /**
   * A tree laid out like a copied storage: a type dictionary and eight channels with one file
   * each, all open; every other channel cannot be listed by its owner.
   */
  private record CopiedTree(Path dir, List<Path> unreadable, List<Path> restrictable) {

    static final Set<PosixFilePermission> OPEN_FILE = PosixFilePermissions.fromString("rw-r--r--");
    static final Set<PosixFilePermission> OPEN_DIRECTORY =
        PosixFilePermissions.fromString("rwxr-xr-x");

    static CopiedTree in(Path dir) throws IOException {
      Files.createDirectory(dir);
      // unreadable and readable channels alternate, so that whatever order the directory is
      // listed in, an unreadable channel comes before a readable one
      List<Path> unreadable = new ArrayList<>();
      List<Path> restrictable = new ArrayList<>();
      restrictable.add(Files.writeString(dir.resolve("PersistenceTypeDictionary.ptd"), "types"));
      for (int index = 0; index < 8; index++) {
        Path channel = Files.createDirectory(dir.resolve("channel_" + index));
        Path file = Files.writeString(channel.resolve("channel_" + index + "_1.dat"), "data");
        Files.setPosixFilePermissions(file, OPEN_FILE);
        if (index % 2 == 0) {
          unreadable.add(channel);
        } else {
          restrictable.add(channel);
          restrictable.add(file);
        }
      }
      CopiedTree tree = new CopiedTree(dir, unreadable, restrictable);
      tree.open();
      for (Path channel : unreadable) {
        Files.setPosixFilePermissions(channel, PosixFilePermissions.fromString("-wx-wx-wx"));
      }
      return tree;
    }

    void open() throws IOException {
      for (Path entry : restrictable) {
        Files.setPosixFilePermissions(entry, Files.isDirectory(entry) ? OPEN_DIRECTORY : OPEN_FILE);
      }
    }

    void assertRestricted() throws IOException {
      for (Path entry : restrictable) {
        assertFalse(Files.getPosixFilePermissions(entry).stream()
                .anyMatch(p -> p.name().startsWith("GROUP_") || p.name().startsWith("OTHERS_")),
            entry + " stayed open: " + PosixFilePermissions.toString(Files.getPosixFilePermissions(entry)));
      }
    }

    /** Lets the temporary directory go. */
    void release() throws IOException {
      for (Path channel : unreadable) {
        Files.setPosixFilePermissions(channel, PosixFilePermissions.fromString("rwx------"));
      }
    }
  }

  // ── an open directory that already holds a storage ─────────────────

  @Test
  @DisplayName("a group-writable directory that holds a storage is refused, and nothing in it is changed")
  void openDirectoryWithStorageIsRefusedUnchanged() throws IOException {
    assumePosix();
    Path store = storageWithRole("laid-out-by-deployment");
    Files.setPosixFilePermissions(store, GROUP_WRITABLE);
    Map<Path, String> before = fingerprint(store);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains("could be written by group or others (rwxrwxr-x)"
        + " and already holds a storage"), refused.getMessage());
    assertContentRemedy(refused);
    assertEquals(before, fingerprint(store),
        "a refused directory keeps its modes and its content - the directory itself included");

    // the operator has verified the content and restricted the directory: it opens
    Files.setPosixFilePermissions(store, OWNER_ONLY);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
      assertEquals(Set.of(ADMIN), storage.roleAssignmentStore().findRoles(MALLORY));
    }
  }

  @Test
  @DisplayName("a group-writable directory that is empty is restricted to its owner and used, as before")
  void openEmptyDirectoryIsRestrictedAndUsed() throws IOException {
    assumePosix();
    Path store = Files.createDirectory(base.resolve("prepared-by-deployment"));
    Files.setPosixFilePermissions(store, GROUP_WRITABLE);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
      assertTrue(storage.roleAssignmentStore().findRoles(MALLORY).isEmpty());
    }
    assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(store));
  }

  @Test
  @DisplayName("the storage pair refuses a group-writable app directory that holds a storage")
  void pairRefusesOpenAppDirectoryWithStorage() throws IOException {
    assumePosix();
    Path parent = base.resolve("pair");
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
      pair.framework().auditEventStore();
    }
    Path app = parent.resolve(StorageLayout.DEFAULT.appSubdir());
    Files.setPosixFilePermissions(app, GROUP_WRITABLE);
    Map<Path, String> before = fingerprint(app);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosStorageFactory.openAt(parent).close());

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains("already holds a storage"), refused.getMessage());
    assertEquals(before, fingerprint(app));
  }

  // ── entries others could write through a directory they may pass ───

  @Test
  @DisplayName("a group-writable data file below a directory others may pass is refused, and nothing is changed")
  void writableDataFileBelowPassableDirectoryIsRefused() throws IOException {
    assumePosix();
    Path store = storageWithRole("copied-with-umask-0002");
    Path dataFile = firstDataFile(store);
    Files.setPosixFilePermissions(store, PASSABLE);
    Files.setPosixFilePermissions(store.resolve("channel_0"), PASSABLE);
    Files.setPosixFilePermissions(dataFile, GROUP_WRITABLE_FILE);
    Map<Path, String> before = fingerprint(store);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains(dataFile.getFileName()
        + " could be written by group or others (rw-rw-r--), who reach it through "),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("(rwxr-xr-x); this process cannot tell who wrote it"),
        refused.getMessage());
    assertContentRemedy(refused);
    assertEquals(before, fingerprint(store),
        "a refused directory keeps its modes and its content - the directory itself included");

    // the operator has verified the content and restricted the directory: it opens, and the
    // files below it lose their open rights
    Files.setPosixFilePermissions(store, OWNER_ONLY);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
      assertEquals(Set.of(ADMIN), storage.roleAssignmentStore().findRoles(MALLORY));
    }
    assertEquals(List.of(), openEntries(store));
  }

  @Test
  @DisplayName("a group-writable channel directory below a directory others may pass is refused")
  void writableChannelBelowPassableDirectoryIsRefused() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    Files.setPosixFilePermissions(store, PASSABLE);
    Files.setPosixFilePermissions(store.resolve("channel_0"), GROUP_WRITABLE);
    Map<Path, String> before = fingerprint(store);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains(
        "channel_0 could be written by group or others (rwxrwxr-x)"), refused.getMessage());
    assertEquals(before, fingerprint(store));
  }

  @Test
  @DisplayName("a world-writable type dictionary below a directory others may pass is refused")
  void writableTypeDictionaryBelowPassableDirectoryIsRefused() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    Path dictionary = typeDictionary(store);
    Files.setPosixFilePermissions(store, PosixFilePermissions.fromString("rwx--x--x"));
    Files.setPosixFilePermissions(dictionary, PosixFilePermissions.fromString("rw-r--rw-"));
    Map<Path, String> before = fingerprint(store);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().contains(dictionary.getFileName()
        + " could be written by group or others (rw-r--rw-)"), refused.getMessage());
    assertEquals(before, fingerprint(store));
  }

  @Test
  @DisplayName("a readable tree that nobody else could write, or a writable file nobody else can reach, is restricted and used")
  void treeNobodyElseCouldWriteIsRestrictedAndUsed() throws IOException {
    assumePosix();
    // a storage of an earlier version under a umask of 0022: everything readable, nothing writable
    Path readable = storageWithRole("readable");
    Files.setPosixFilePermissions(readable, PASSABLE);
    Files.setPosixFilePermissions(readable.resolve("channel_0"), PASSABLE);
    Files.setPosixFilePermissions(firstDataFile(readable), READABLE_FILE);
    Files.setPosixFilePermissions(typeDictionary(readable), READABLE_FILE);
    // a writable file behind a channel directory that lets nobody else pass
    Path closedChannel = storageWithRole("closed-channel");
    Files.setPosixFilePermissions(closedChannel, PASSABLE);
    Files.setPosixFilePermissions(firstDataFile(closedChannel),
        PosixFilePermissions.fromString("rw-rw-rw-"));
    // a writable file below the directory jCustos left owner-only
    Path ownerOnly = storageWithRole("owner-only");
    Files.setPosixFilePermissions(firstDataFile(ownerOnly),
        PosixFilePermissions.fromString("rw-rw-rw-"));

    for (Path store : List.of(readable, closedChannel, ownerOnly)) {
      try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
        assertEquals(Set.of(ADMIN), storage.roleAssignmentStore().findRoles(MALLORY), store.toString());
      }
      assertEquals(List.of(), openEntries(store), store.toString());
    }
  }

  // ── the entries of the directory ───────────────────────────────────

  @Test
  @DisplayName("an entry of another user is reported with its owner; with the own principal there is nothing to report")
  void entryOfAnotherUserIsReported() throws IOException {
    assumePosix();
    Path real = storageWithRole("store").toRealPath();
    UserPrincipal self = Files.getOwner(real);
    UserPrincipal other;
    try {
      other = real.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("root");
    } catch (IOException noSuchUser) {
      assumeTrue(false, "no second principal to compare with");
      return;
    }
    assumeFalse(other.equals(self), "the test runs as root");

    // from the point of view of the other principal every entry belongs to somebody else
    Optional<String> problem = StorageTreeHardening.storageEntriesProblem(real, other);

    assertTrue(problem.isPresent(), "the entries do not belong to the principal");
    assertTrue(problem.get().contains("belongs to '" + self.getName() + "'"), problem.get());
    assertEquals(Optional.empty(), StorageTreeHardening.storageEntriesProblem(real, self),
        "the application's own storage is sound");
  }

  @Test
  @DisplayName("through the open: entries of another user are refused after the directory itself passed, and nothing is changed")
  void entriesOfAnotherUserAreRefusedThroughTheOpen() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    UserPrincipal self = Files.getOwner(store);
    UserPrincipal other;
    try {
      other = store.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("root");
    } catch (IOException noSuchUser) {
      assumeTrue(false, "no second principal to compare with");
      return;
    }
    assumeFalse(other.equals(self), "the test runs as root");
    // the directory is the process user's own; what it holds was written under another account.
    // SL203: the principal is asked for the configured path, for the ancestors of the real path
    // and for the real directory before the entries are judged
    AtomicInteger asked = new AtomicInteger();
    UserPrincipal writer = other;
    int askedForTheDirectory = 3;
    Function<Path, Optional<UserPrincipal>> whoAmI =
        dir -> Optional.of(asked.getAndIncrement() < askedForTheDirectory ? self : writer);
    Map<Path, String> before = fingerprint(store);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnly(store, CODE, "the store", whoAmI));

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains("belongs to '" + self.getName() + "', not to the"
        + " user this process runs as; the storage was not written by this application"),
        refused.getMessage());
    assertContentRemedy(refused);
    assertTrue(asked.get() > askedForTheDirectory, "the entries were judged after the directory");
    assertEquals(before, fingerprint(store));

    assertEquals(store.toRealPath(),
        StorageTreeHardening.requireOwnerOnly(store, CODE, "the store", dir -> Optional.of(self)),
        "with the own principal the storage passes");
  }

  @Test
  @DisplayName("an entry that disappears while it is checked is passed over")
  void vanishedEntryIsPassedOver() throws IOException {
    assumePosix();
    UserPrincipal self = Files.getOwner(base);
    Path gone = base.resolve("channel_0_7.dat");

    assertEquals(Optional.empty(), StorageTreeHardening.entryProblem(gone, self, true, true));
    assertEquals(Optional.empty(), StorageTreeHardening.entryProblem(gone, self, false, false));
  }

  @Test
  @DisplayName("a data file with a second hard link outside the directory is refused")
  void hardLinkedDataFileIsRefused() throws IOException {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the link count is read through the unix attribute view");
    Path store = storageWithRole("store");
    Path dataFile = firstDataFile(store);
    Files.createLink(base.resolve("kept-by-someone"), dataFile);
    Map<Path, String> before = fingerprint(store);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains(dataFile.getFileName() + " has 2 hard links"),
        refused.getMessage());
    assertEquals(before, fingerprint(store));
  }

  @Test
  @DisplayName("a channel directory that is a symbolic link is refused, not skipped")
  void linkedChannelDirectoryIsRefused() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    Path elsewhere = base.resolve("elsewhere");
    Files.move(store.resolve("channel_0"), elsewhere);
    Files.createSymbolicLink(store.resolve("channel_0"), elsewhere);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains("channel_0 is a symbolic link"), refused.getMessage());
  }

  @Test
  @DisplayName("a data file that is a symbolic link is refused")
  void linkedDataFileIsRefused() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    Path dataFile = firstDataFile(store);
    Path elsewhere = base.resolve("elsewhere.dat");
    Files.move(dataFile, elsewhere);
    Files.createSymbolicLink(dataFile, elsewhere);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains(dataFile.getFileName() + " is a symbolic link"),
        refused.getMessage());
  }

  @Test
  @DisplayName("a type dictionary that is a symbolic link is refused")
  void linkedTypeDictionaryIsRefused() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    Path dictionary;
    try (Stream<Path> entries = Files.list(store)) {
      dictionary = entries.filter(entry -> entry.getFileName().toString().endsWith(".ptd"))
          .findFirst().orElseThrow();
    }
    Path elsewhere = base.resolve("elsewhere.ptd");
    Files.move(dictionary, elsewhere);
    Files.createSymbolicLink(dictionary, elsewhere);

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().contains(dictionary.getFileName() + " is a symbolic link"),
        refused.getMessage());
  }

  @Test
  @DisplayName("a channel directory that holds something other than regular files is refused")
  void directoryInsideChannelIsRefused() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    Files.createDirectory(store.resolve("channel_0").resolve("planted"));

    IllegalStateException refused = refusedOpen(store);

    assertTrue(refused.getMessage().contains("planted is not a regular file"), refused.getMessage());
  }

  // ── the restriction of the files ───────────────────────────────────

  @Test
  @DisplayName("the lenient restriction restricts every other entry when one channel cannot be read")
  void lenientRestrictionDoesNotStopAtTheFirstFailure() throws IOException {
    assumePosix();
    assumeNotRoot();
    CopiedTree tree = CopiedTree.in(base.resolve("copied-tree"));
    try {
      StorageTreeHardening.restrictStorageFiles(tree.dir(), CODE);

      tree.assertRestricted();
      for (Path channel : tree.unreadable()) {
        assertEquals(PosixFilePermissions.fromString("-wx------"),
            Files.getPosixFilePermissions(channel),
            "the unreadable channel itself is restricted; only its content could not be reached");
      }

      // the open refuses such a directory - before it changes anything
      Files.setPosixFilePermissions(tree.dir(), OWNER_ONLY);
      tree.open();
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> StorageTreeHardening.requireOwnerOnlyDirectory(tree.dir(), CODE, "the store"));
      assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
      assertTrue(refused.getMessage().contains("could not verify the storage files"),
          refused.getMessage());
      for (Path entry : tree.restrictable()) {
        assertEquals(Files.isDirectory(entry) ? CopiedTree.OPEN_DIRECTORY : CopiedTree.OPEN_FILE,
            Files.getPosixFilePermissions(entry), entry + " was changed by a refused open");
      }
    } finally {
      tree.release();
    }
  }

  @Test
  @DisplayName("the strict restriction restricts every entry it can, then refuses with every failure")
  void strictRestrictionCollectsEveryFailure() throws IOException {
    assumePosix();
    assumeNotRoot();
    CopiedTree tree = CopiedTree.in(base.resolve("copied-tree"));
    try {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> StorageTreeHardening.restrictStorageFiles(tree.dir(), CODE, true));

      assertTrue(refused.getMessage().startsWith(REFUSAL + "could not restrict the files in "),
          refused.getMessage());
      for (Path channel : tree.unreadable()) {
        assertTrue(refused.getMessage().contains("could not restrict the files in " + channel
            + " to their owner"), channel + " is missing from " + refused.getMessage());
      }
      assertTrue(refused.getMessage().endsWith("Hand the storage files to the user the process"
          + " runs as and restrict them to their owner, or choose another directory."),
          refused.getMessage());
      tree.assertRestricted();
    } finally {
      tree.release();
    }
  }

  @Test
  @DisplayName("a storage file that passes every check but cannot be restricted stops the open")
  void unrestrictableStorageFileStopsTheOpen() throws IOException, InterruptedException {
    assumePosix();
    assumeNotRoot();
    Path chflags = Path.of("/usr/bin/chflags");
    assumeTrue(Files.isExecutable(chflags),
        "the user immutable flag, which stops even the owner's chmod, is set with chflags (BSD, macOS)");
    Path store = storageWithRole("store");
    Path dataFile = firstDataFile(store);
    Files.setPosixFilePermissions(dataFile, READABLE_FILE);
    assumeTrue(run(chflags.toString(), "uchg", dataFile.toString()) == 0,
        "the filesystem does not take the user immutable flag");
    try {
      IllegalStateException refused = refusedOpen(store);

      assertTrue(refused.getMessage().startsWith(REFUSAL + "could not restrict " + dataFile.toRealPath()
          + " to its owner: "), refused.getMessage());
      assertTrue(refused.getMessage().contains("Hand the storage files to the user the process"),
          refused.getMessage());
      assertEquals(READABLE_FILE, Files.getPosixFilePermissions(dataFile));
    } finally {
      run(chflags.toString(), "nouchg", dataFile.toString());
    }
  }

  private static int run(String... command) throws IOException, InterruptedException {
    Process process = new ProcessBuilder(command).inheritIO().start();
    if (!process.waitFor(30, TimeUnit.SECONDS)) {
      process.destroyForcibly();
      return -1;
    }
    return process.exitValue();
  }

  // ── RF01: a layout that puts one half at the parent itself ─────────

  /** The V00.70 layout: the framework storage is the parent itself. */
  private static final StorageLayout FRAMEWORK_AT_PARENT = new StorageLayout(".", "users");
  /** The mirror image: the app storage is the parent itself. */
  private static final StorageLayout APP_AT_PARENT = new StorageLayout("fw", ".");

  /**
   * A storage pair in {@code layout}, written once and closed, with a role assignment in the
   * framework half and a root in the app half.
   */
  private Path pairWithRole(String name, StorageLayout layout) {
    Path parent = base.resolve(name);
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, layout)) {
      pair.framework().roleAssignmentStore().assignRole(MALLORY, ADMIN);
      pair.app().setRoot(new ArrayList<>(List.of("bob")));
      pair.app().storeRoot();
    }
    return parent;
  }

  /** Gives every file in {@code channel} the mode {@code mode}. */
  private static void setFileModes(Path channel, Set<PosixFilePermission> mode) throws IOException {
    try (Stream<Path> files = Files.list(channel)) {
      for (Path file : files.toList()) {
        Files.setPosixFilePermissions(file, mode);
      }
    }
  }

  /**
   * RF01: the storage at {@code parent} - the half {@code layout} places there - is opened up as
   * a deployment with a umask of {@code 0002} would leave it; the pair must be refused with
   * nothing changed, and open again once the operator has restricted the tree.
   */
  private void assertPairAtParentRefusedUnchanged(StorageLayout layout,
                                                  Set<PosixFilePermission> parentMode,
                                                  Set<PosixFilePermission> channelMode,
                                                  String expectedReason) throws IOException {
    assumePosix();
    Path parent = pairWithRole("legacy", layout);
    Path channel = parent.resolve("channel_0");
    assertTrue(Files.isDirectory(channel), "the half at the parent keeps its channels there");
    Files.setPosixFilePermissions(parent, parentMode);
    Files.setPosixFilePermissions(channel, channelMode);
    setFileModes(channel, GROUP_WRITABLE_FILE);
    Map<Path, String> before = fingerprint(parent);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosStorageFactory.openAt(parent, layout).close());

    assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
    assertTrue(refused.getMessage().contains(expectedReason), refused.getMessage());
    assertContentRemedy(refused);
    assertEquals(before, fingerprint(parent),
        "a refused parent keeps its modes and its content - the parent itself included");

    // the operator has verified the content and restricted the tree: the pair opens
    Files.setPosixFilePermissions(parent, OWNER_ONLY);
    Files.setPosixFilePermissions(channel, OWNER_ONLY);
    setFileModes(channel, PosixFilePermissions.fromString("rw-------"));
    try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, layout)) {
      assertEquals(Set.of(ADMIN), pair.framework().roleAssignmentStore().findRoles(MALLORY));
      assertEquals(List.of("bob"), pair.app().root());
    }
  }

  @Test
  @DisplayName("RF01: a group-writable parent that is the framework storage (layout \".\", \"users\") is refused unchanged")
  void frameworkAtGroupWritableParentIsRefusedUnchanged() throws IOException {
    assertPairAtParentRefusedUnchanged(FRAMEWORK_AT_PARENT, GROUP_WRITABLE, GROUP_WRITABLE,
        "could be written by group or others (rwxrwxr-x) and already holds a storage");
  }

  @Test
  @DisplayName("RF01: a group-writable parent that is the app storage (layout \"fw\", \".\") is refused unchanged")
  void appAtGroupWritableParentIsRefusedUnchanged() throws IOException {
    assertPairAtParentRefusedUnchanged(APP_AT_PARENT, GROUP_WRITABLE, GROUP_WRITABLE,
        "could be written by group or others (rwxrwxr-x) and already holds a storage");
  }

  @Test
  @DisplayName("RF01: group-writable framework files below a passable parent (layout \".\", \"users\") are refused unchanged")
  void frameworkFilesBelowPassableParentAreRefusedUnchanged() throws IOException {
    assertPairAtParentRefusedUnchanged(FRAMEWORK_AT_PARENT, PASSABLE, PASSABLE,
        "could be written by group or others (rw-rw-r--), who reach it through");
  }

  @Test
  @DisplayName("RF01: group-writable app files below a passable parent (layout \"fw\", \".\") are refused unchanged")
  void appFilesBelowPassableParentAreRefusedUnchanged() throws IOException {
    assertPairAtParentRefusedUnchanged(APP_AT_PARENT, PASSABLE, PASSABLE,
        "could be written by group or others (rw-rw-r--), who reach it through");
  }

  @Test
  @DisplayName("RF01: a parent that is a storage and a symbolic link is refused, for either half")
  void parentThatIsAStorageAndALinkIsRefused() throws IOException {
    assumePosix();
    for (StorageLayout layout : List.of(FRAMEWORK_AT_PARENT, APP_AT_PARENT)) {
      Path parent = pairWithRole("linked-" + layout.frameworkSubdir().replace('.', 'p'), layout);
      Path link = Files.createSymbolicLink(
          base.resolve("link-" + layout.appSubdir().replace('.', 'p')), parent);

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> JCustosStorageFactory.openAt(link, layout).close());

      assertTrue(refused.getMessage().startsWith(REFUSAL), refused.getMessage());
      assertTrue(refused.getMessage().contains(link + " is a symbolic link"), refused.getMessage());
      // the directory it points to is the one to configure, and it opens
      try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, layout)) {
        assertEquals(Set.of(ADMIN), pair.framework().roleAssignmentStore().findRoles(MALLORY));
      }
    }
  }

  @Test
  @DisplayName("RF01: a pair in either layout at the parent opens again, owner-only, as before")
  void pairAtParentOpensAgain() throws IOException {
    assumePosix();
    for (StorageLayout layout : List.of(FRAMEWORK_AT_PARENT, APP_AT_PARENT)) {
      Path parent = pairWithRole("again-" + layout.frameworkSubdir().replace('.', 'p'), layout);
      for (int open = 0; open < 2; open++) {
        try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent, layout)) {
          assertEquals(Set.of(ADMIN), pair.framework().roleAssignmentStore().findRoles(MALLORY));
          assertEquals(List.of("bob"), pair.app().root());
        }
      }
      assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(parent));
    }
  }

  // ── the ordinary case ──────────────────────────────────────────────

  @Test
  @DisplayName("a storage jCustos created itself opens and opens again; so does a storage pair")
  void ownStorageOpensAgain() throws IOException {
    assumePosix();
    Path store = storageWithRole("store");
    for (int open = 0; open < 2; open++) {
      try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(store)) {
        assertEquals(Set.of(ADMIN), storage.roleAssignmentStore().findRoles(MALLORY));
      }
    }
    assertEquals(OWNER_ONLY, Files.getPosixFilePermissions(store));

    Path parent = base.resolve("pair");
    for (int open = 0; open < 3; open++) {
      try (JCustosStoragePair pair = JCustosStorageFactory.openAt(parent)) {
        pair.framework().auditEventStore();
      }
    }
  }
}
