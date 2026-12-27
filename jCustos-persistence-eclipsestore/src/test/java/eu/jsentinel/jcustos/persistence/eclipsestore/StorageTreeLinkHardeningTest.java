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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * JS-SEC-136 (CWE-367, CWE-59): the storage directory that is checked is the directory the
 * storage opens. A symbolic link as storage directory is refused, the checked path is resolved
 * once, and a directory above it that another user can replace is reported. Real directories
 * and links in a temporary directory.
 */
@DisplayName("JS-SEC-136 — the checked storage directory is the one that is opened")
class StorageTreeLinkHardeningTest {

  private static final String CODE = "persistence/storage-permissions";
  private static final Instant T0 = Instant.parse("2026-12-27T10:00:00Z");

  @TempDir
  Path base;

  private void assumePosix() {
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("posix"),
        "owner and permission checks exist on POSIX filesystems only (JS-SEC-016)");
  }

  private Path ownerOnlyDirectory(String name) throws Exception {
    Path dir = Files.createDirectory(base.resolve(name));
    Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
    return dir;
  }

  @Test
  @DisplayName("a storage directory that is a symbolic link is refused, also by openAt")
  void symbolicLinkAsStorageDirectoryIsRefused() throws Exception {
    assumePosix();
    Path target = ownerOnlyDirectory("real-store");
    Path link = Files.createSymbolicLink(base.resolve("store-link"), target);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnly(link, CODE, "the store"));
    assertTrue(refused.getMessage().startsWith(CODE), refused.getMessage());
    assertTrue(refused.getMessage().contains("symbolic link"), refused.getMessage());

    assertThrows(IllegalStateException.class, () -> EclipseStoreJCustosStorage.openAt(link));
    try (var entries = Files.list(target)) {
      assertEquals(0L, entries.count(), "nothing was written behind the link");
    }
    assertDoesNotThrow(() -> StorageTreeHardening.hardenOwnerOnly(link, CODE, "the store"),
        "the best-effort variant reports and does not throw");
  }

  @Test
  @DisplayName("the checked directory is returned as its real path - a link above it is resolved once")
  void realPathIsReturned() throws Exception {
    assumePosix();
    Path realParent = ownerOnlyDirectory("real-parent");
    Path linkedParent = Files.createSymbolicLink(base.resolve("linked-parent"), realParent);

    Path checked = StorageTreeHardening.requireOwnerOnlyDirectory(
        linkedParent.resolve("store"), CODE, "the store");

    assertEquals(realParent.toRealPath().resolve("store"), checked);
    assertTrue(Files.isDirectory(checked));
  }

  @Test
  @DisplayName("a directory above the storage that group or others may write is reported")
  void writableAncestorIsReported() throws Exception {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the sticky bit is read through the unix attribute view");
    UserPrincipal self = Files.getOwner(base);
    Path open = Files.createDirectory(base.resolve("open"));
    Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
    Path store = Files.createDirectory(open.resolve("store")).toRealPath();

    Optional<String> problem = StorageTreeHardening.ancestorProblem(store, self);

    assertTrue(problem.isPresent(), "a world-writable parent without the sticky bit");
    assertTrue(problem.get().contains(open.toRealPath().toString()), problem.get());

    Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwx------"));
    assertEquals(Optional.empty(), StorageTreeHardening.ancestorProblem(store, self),
        "an owner-only parent below a sound chain is fine");
  }

  @Test
  @DisplayName("openAt still opens an ordinary owner-only directory")
  void ordinaryDirectoryOpens() throws Exception {
    assumePosix();
    Path dir = ownerOnlyDirectory("store");
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(dir)) {
      assertTrue(storage.sessionStore().findAll().isEmpty());
    }
  }

  // ── SL203: judged after the resolution, links on the configured path ──

  private Optional<UserPrincipal> anotherPrincipal() throws Exception {
    UserPrincipal self = Files.getOwner(base);
    try {
      UserPrincipal root =
          base.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("root");
      return root.equals(self) ? Optional.empty() : Optional.of(root);
    } catch (IOException noSuchUser) {
      return Optional.empty();
    }
  }

  @Test
  @DisplayName("SL203 (a): owner and permissions are judged on the real directory, not on the configured path")
  void ownerIsJudgedOnTheRealDirectory() throws Exception {
    assumePosix();
    Optional<UserPrincipal> other = anotherPrincipal();
    assumeTrue(other.isPresent(), "no second principal to compare with, or the test runs as root");
    UserPrincipal self = Files.getOwner(base);
    Path safe = ownerOnlyDirectory("safe");
    Path link = Files.createSymbolicLink(base.resolve("link"), safe);
    Path configured = link.resolve("store");
    Path real = Files.createDirectory(safe.resolve("store")).toRealPath();
    Files.setPosixFilePermissions(real, PosixFilePermissions.fromString("rwx------"));

    // the configured path looks like the process user's own, the real directory does not -
    // what a link swapped after the check of the configured path hands over
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> StorageTreeHardening.requireOwnerOnly(configured, CODE, "the store",
            path -> Optional.of(path.equals(real) ? other.get() : self)));
    assertTrue(refused.getMessage().startsWith(CODE + ": "), refused.getMessage());
    assertTrue(refused.getMessage().contains("belongs to"), refused.getMessage());
    assertTrue(refused.getMessage().contains(real.toString()), refused.getMessage());
  }

  @Test
  @DisplayName("SL203 (b): a link on the configured path in a directory others may write is reported")
  void linkInWritableDirectoryIsReported() throws Exception {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the sticky bit is read through the unix attribute view");
    UserPrincipal self = Files.getOwner(base);
    Path safe = ownerOnlyDirectory("safe");
    Path open = Files.createDirectory(base.resolve("open"));
    Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
    Files.createSymbolicLink(open.resolve("link"), safe);
    Path configured = open.resolve("link").resolve("store");
    Files.createDirectory(configured);

    Optional<String> problem = StorageTreeHardening.configuredChainProblem(configured, self);
    assertTrue(problem.isPresent(), "a world-writable directory holding a link on the path");
    assertTrue(problem.get().contains(open.toRealPath().toString()), problem.get());
    assertEquals(Optional.empty(), StorageTreeHardening.ancestorProblem(configured.toRealPath(), self),
        "the real path does not pass the open directory, so the ancestor check cannot see it");

    // reported by default, refused with the strict switch (decision SL203-D1)
    assertDoesNotThrow(() -> StorageTreeHardening.requireOwnerOnlyDirectory(configured, CODE,
        "the store"));
    System.setProperty(StorageTreeHardening.STRICT_PERMISSIONS_PROPERTY, "true");
    try {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> StorageTreeHardening.requireOwnerOnlyDirectory(configured, CODE, "the store"));
      assertTrue(refused.getMessage().startsWith(CODE + ": "), refused.getMessage());
      assertTrue(refused.getMessage().contains("point the storage elsewhere"),
          refused.getMessage());
    } finally {
      System.clearProperty(StorageTreeHardening.STRICT_PERMISSIONS_PROPERTY);
    }
  }

  /** A directory that group and others may write, without the sticky bit. */
  private Path worldWritableDirectory(String name) throws Exception {
    Path dir = Files.createDirectory(base.resolve(name));
    Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxrwxrwx"));
    return dir;
  }

  @Test
  @DisplayName("SL203 (b2): a link reached inside the target of another link, in a directory others may write, is reported and refused when strict")
  void nestedLinkInWritableDirectoryIsReported() throws Exception {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the sticky bit is read through the unix attribute view");
    UserPrincipal self = Files.getOwner(base);
    // home/data -> open/link2 -> safe: the configured path names only home/data, the second
    // link sits in a world-writable directory that the configured path never names
    Path home = ownerOnlyDirectory("home");
    Path open = worldWritableDirectory("open");
    Path safe = ownerOnlyDirectory("safe");
    Files.createDirectory(safe.resolve("store"));
    Files.createSymbolicLink(open.resolve("link2"), safe);
    Files.createSymbolicLink(home.resolve("data"), open.resolve("link2"));
    Path configured = home.resolve("data").resolve("store");

    Optional<String> problem = StorageTreeHardening.configuredChainProblem(configured, self);
    assertTrue(problem.isPresent(), "the holder of the second link can re-point the storage");
    assertTrue(problem.get().contains(open.toRealPath().toString()), problem.get());
    assertTrue(problem.get().contains("link2"), problem.get());
    assertEquals(Optional.empty(), StorageTreeHardening.ancestorProblem(configured.toRealPath(), self),
        "the real path does not pass the open directory");

    System.setProperty(StorageTreeHardening.STRICT_PERMISSIONS_PROPERTY, "true");
    try {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> StorageTreeHardening.requireOwnerOnlyDirectory(configured, CODE, "the store"));
      assertTrue(refused.getMessage().startsWith(CODE + ": "), refused.getMessage());
      assertTrue(refused.getMessage().contains("point the storage elsewhere"),
          refused.getMessage());
    } finally {
      System.clearProperty(StorageTreeHardening.STRICT_PERMISSIONS_PROPERTY);
    }

    Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwx------"));
    assertEquals(Optional.empty(), StorageTreeHardening.configuredChainProblem(configured, self),
        "an owner-only holder of the second link is fine");
  }

  @Test
  @DisplayName("SL203 (b3): a relative link target is resolved from the directory that holds the link")
  void relativeNestedLinkIsFollowed() throws Exception {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the sticky bit is read through the unix attribute view");
    UserPrincipal self = Files.getOwner(base);
    Path home = ownerOnlyDirectory("home");
    Path open = worldWritableDirectory("open");
    Path safe = ownerOnlyDirectory("safe");
    Files.createDirectory(safe.resolve("store"));
    Files.createSymbolicLink(open.resolve("link2"), Path.of("..", "safe"));
    Files.createSymbolicLink(home.resolve("data"), Path.of("..", "open", "link2"));
    Path configured = home.resolve("data").resolve("store");
    assertEquals(safe.toRealPath().resolve("store"), configured.toRealPath(), "sanity");

    Optional<String> problem = StorageTreeHardening.configuredChainProblem(configured, self);
    assertTrue(problem.isPresent(), "the relative chain passes the open directory");
    assertTrue(problem.get().contains(open.toRealPath().toString()), problem.get());
  }

  @Test
  @DisplayName("SL203 (b4): \"..\" after a link leaves the link's target, not the lexical parent")
  void parentAfterLinkIsResolvedAsTheSystemDoes() throws Exception {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the sticky bit is read through the unix attribute view");
    UserPrincipal self = Files.getOwner(base);
    // srv/open/link/../store: lexically srv/open/store, really safe/store; the link in the open
    // directory decides which directory the storage gets
    Path srv = ownerOnlyDirectory("srv");
    Path open = Files.createDirectory(srv.resolve("open"));
    Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
    Path safe = ownerOnlyDirectory("safe");
    Path inner = Files.createDirectory(safe.resolve("inner"));
    Files.createDirectory(safe.resolve("store"));
    Files.createSymbolicLink(open.resolve("link"), inner);
    Path configured = base.resolve("srv/open/link/../store");
    assertEquals(safe.toRealPath().resolve("store"), configured.toRealPath(), "sanity");

    Optional<String> problem = StorageTreeHardening.configuredChainProblem(configured, self);
    assertTrue(problem.isPresent(), "the open directory holds the link the system follows");
    assertTrue(problem.get().contains(open.toRealPath().toString()), problem.get());
    assertTrue(problem.get().contains("symbolic link"), problem.get());
  }

  @Test
  @DisplayName("SL203 (b5): a directory left again by \"..\" in a link target is verified as well")
  void directoryLeftByParentIsVerified() throws Exception {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the sticky bit is read through the unix attribute view");
    UserPrincipal self = Files.getOwner(base);
    // home/data -> ../open/sub/../../safe: whoever writes open swaps sub for a link and with it
    // the directory that the two ".." lead to
    Path home = ownerOnlyDirectory("home");
    Path open = worldWritableDirectory("open");
    Files.createDirectory(open.resolve("sub"));
    Path safe = ownerOnlyDirectory("safe");
    Files.createDirectory(safe.resolve("store"));
    Files.createSymbolicLink(home.resolve("data"),
        Path.of("..", "open", "sub", "..", "..", "safe"));
    Path configured = home.resolve("data").resolve("store");
    assertEquals(safe.toRealPath().resolve("store"), configured.toRealPath(), "sanity");

    Optional<String> problem = StorageTreeHardening.configuredChainProblem(configured, self);
    assertTrue(problem.isPresent(), "sub is looked up in the open directory");
    assertTrue(problem.get().contains(open.toRealPath().toString()), problem.get());
  }

  @Test
  @DisplayName("SL203 (c): no report for a link in an owner-only directory, nor for a path without links")
  void noFalseAlarm() throws Exception {
    assumePosix();
    assumeTrue(base.getFileSystem().supportedFileAttributeViews().contains("unix"),
        "the sticky bit is read through the unix attribute view");
    UserPrincipal self = Files.getOwner(base);
    Path safe = ownerOnlyDirectory("safe");
    Path closed = ownerOnlyDirectory("closed");
    Files.createSymbolicLink(closed.resolve("link"), safe);

    assertEquals(Optional.empty(), StorageTreeHardening.configuredChainProblem(
        closed.resolve("link").resolve("store"), self));
    assertEquals(Optional.empty(), StorageTreeHardening.configuredChainProblem(
        safe.toRealPath().resolve("store"), self));
  }

  @Test
  @DisplayName("SL203 (d): the RF01 refusal of a symbolic link as parent with the layout \".\" holds")
  void linkedParentWithCurrentDirectoryLayoutIsRefused() throws Exception {
    assumePosix();
    Path target = ownerOnlyDirectory("pair-target");
    Path link = Files.createSymbolicLink(base.resolve("pair-link"), target);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> JCustosStorageFactory.openAt(link, new StorageLayout(".", "users")));
    assertTrue(refused.getMessage().contains("symbolic link"), refused.getMessage());
  }

  @Test
  @DisplayName("SL203 (f): an ordinary owner-only directory opens, keeps an entry and opens again")
  void ordinaryDirectoryRoundTrip() throws Exception {
    assumePosix();
    Path dir = ownerOnlyDirectory("round-trip");
    SessionRecord session = new SessionRecord(new SessionId("SYNTHETIC-SL203"),
        new SubjectId("alice"), TenantId.DEFAULT, T0, T0, JCustosVersion.INITIAL,
        SessionStatus.ACTIVE);
    try (EclipseStoreJCustosStorage storage = EclipseStoreJCustosStorage.openAt(dir)) {
      storage.sessionStore().save(session);
    }
    try (EclipseStoreJCustosStorage reopened = EclipseStoreJCustosStorage.openAt(dir)) {
      assertEquals(Optional.of(session),
          reopened.sessionStore().findById(new SessionId("SYNTHETIC-SL203")));
    }
  }
}
