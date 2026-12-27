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
package eu.jsentinel.jcustos.demo.skill.vaadin.security.model;

import eu.jsentinel.jcustos.demo.skill.vaadin.security.roles.AuthorizationRole;
import org.eclipse.store.storage.embedded.types.EmbeddedStorage;
import org.eclipse.store.storage.embedded.types.EmbeddedStorageManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SL085 (CWE-276, CWE-732, CWE-59): the user storage of the hardening demo - user names,
 * password hashes and roles - is owner-only wherever it lies, and a symbolic link at its path
 * is refused. Up to 00.86.00 it was created with the umask ({@code rwxr-xr-x} /
 * {@code rw-r--r--}) and a link was followed; only the {@code 0700} framework directory above
 * the default path kept other accounts out. Real Eclipse-Store storages in a temporary
 * directory, on POSIX file systems only; the directory is not below any framework storage.
 */
@DisplayName("SL085 — the user storage is owner-only and refuses a symbolic link")
class EclipseStoreUserDirectoryPersistencePermissionsTest {

  private static final Set<PosixFilePermission> GROUP_OR_OTHERS = EnumSet.of(
      PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
      PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
      PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE);

  private static final String PASSWORD = "Glacier-Lantern-Orbit-42";

  @BeforeEach
  void posixOnly() {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "owner-only modes need a POSIX file system");
  }

  @Test
  @DisplayName("a new storage and every file in it are owner-only, and the stored user signs in")
  void newStorageIsOwnerOnly(@TempDir Path parent) throws IOException {
    // the parent stays open for others, as a separate data volume would be
    Files.setPosixFilePermissions(parent, PosixFilePermissions.fromString("rwxr-xr-x"));
    Path users = parent.resolve("users");

    EclipseStoreUserDirectoryPersistence persistence =
        new EclipseStoreUserDirectoryPersistence(users);
    try {
      PersistentUserDirectory directory =
          new PersistentUserDirectory(persistence, ConfiguredHashingService.INSTANCE);
      directory.addUser("alice", PASSWORD,
          new User(1L, "Alice", EnumSet.of(AuthorizationRole.USER)));
      assertOwnerOnly(users);
      // counter-check: the store opened this way works for the login
      assertEquals("Alice", directory.findByCredentials(new Credentials("alice", PASSWORD))
          .orElseThrow().name());
    } finally {
      persistence.close();
    }
    assertOwnerOnly(users);
    assertTrue(Files.list(users.resolve("channel_0")).findAny().isPresent(),
        "the storage wrote its channel files");
  }

  @Test
  @DisplayName("an existing storage with open modes is restricted when it is opened")
  void openStorageIsRestricted(@TempDir Path parent) throws IOException {
    Path users = parent.resolve("users");
    Files.createDirectories(users);
    EmbeddedStorageManager earlier = EmbeddedStorage.start(users);
    try {
      earlier.setRoot(new EclipseStoreUserDirectoryPersistence.AppUsersRoot());
      earlier.storeRoot();
    } finally {
      earlier.shutdown();
    }
    // the modes a umask of 022 leaves, as up to 00.86.00
    for (Path entry : tree(users)) {
      Files.setPosixFilePermissions(entry, PosixFilePermissions.fromString(
          Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS) ? "rwxr-xr-x" : "rw-r--r--"));
    }
    assertFalse(groupOrOthers(users).isEmpty(), "precondition: the storage is open for others");

    EclipseStoreUserDirectoryPersistence persistence =
        new EclipseStoreUserDirectoryPersistence(users);
    try {
      assertOwnerOnly(users);
    } finally {
      persistence.close();
    }
  }

  @Test
  @DisplayName("a symbolic link at the path is refused, and nothing is created at its target")
  void symbolicLinkIsRefused(@TempDir Path parent) throws IOException {
    Path target = Files.createDirectory(parent.resolve("elsewhere"),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    Path users = Files.createSymbolicLink(parent.resolve("users"), target);

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> new EclipseStoreUserDirectoryPersistence(users));
    assertTrue(refused.getMessage().startsWith(
        EclipseStoreUserDirectoryPersistence.STORAGE_PERMISSIONS_CODE), refused.getMessage());
    try (Stream<Path> created = Files.list(target)) {
      assertEquals(List.of(), created.toList(), "no file was written at the link target");
    }
  }

  @Test
  @DisplayName("the code is the one of the framework storage")
  void codeMatchesTheFramework() {
    assertEquals("persistence/storage-permissions",
        EclipseStoreUserDirectoryPersistence.STORAGE_PERMISSIONS_CODE);
  }

  private static void assertOwnerOnly(Path users) throws IOException {
    assertEquals(List.of(), groupOrOthers(users),
        "entries of the user storage that group or others may use");
  }

  /** Every entry under {@code root}, {@code root} included, that grants group or others a right. */
  private static List<String> groupOrOthers(Path root) throws IOException {
    List<String> open = new ArrayList<>();
    for (Path entry : tree(root)) {
      Set<PosixFilePermission> modes =
          Files.getPosixFilePermissions(entry, LinkOption.NOFOLLOW_LINKS);
      if (modes.stream().anyMatch(GROUP_OR_OTHERS::contains)) {
        open.add(root.relativize(entry) + " " + PosixFilePermissions.toString(modes));
      }
    }
    return open;
  }

  private static List<Path> tree(Path root) throws IOException {
    try (Stream<Path> entries = Files.walk(root)) {
      return entries.toList();
    }
  }
}
