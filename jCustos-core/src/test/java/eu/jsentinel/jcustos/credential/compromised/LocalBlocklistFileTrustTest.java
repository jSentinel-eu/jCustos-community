/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert (contact@sven-ruppert.com)
 * %%
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence");
 *
 * You may not use this work except in compliance with the Licence.
 * You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 * #L%
 */
package eu.jsentinel.jcustos.credential.compromised;

import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.credential.secret.SecretValue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC044 (00.87.00, CWE-732, CWE-59, CWE-367): {@code fromFile} opens the blocklist under
 * integrity rules - a regular file owned by the process user or the superuser, writable by
 * neither group nor others, in directories only their owner can write (or with the sticky bit),
 * symbolic links resolved step by step. Real files in a {@link TempDir}, every mode set
 * explicitly so that the umask of the host does not decide; synthetic lists only, no mocks.
 */
@DisplayName("SC044 - the blocklist file is read under integrity rules")
class LocalBlocklistFileTrustTest {

  private static final String ENTRY = "password123";

  @TempDir
  Path root;

  @BeforeEach
  void posixOnly() throws IOException {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "the trust rules are checked on POSIX filesystems");
    mode(root, "rwx------");
  }

  private static void mode(Path path, String permissions) throws IOException {
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions));
  }

  private static void mode(Path path, int octal) throws IOException {
    Files.setAttribute(path, "unix:mode", octal);
  }

  private static Path list(Path directory, String name, String permissions) throws IOException {
    Path file = directory.resolve(name);
    Files.writeString(file, ENTRY + "\n", StandardCharsets.UTF_8);
    mode(file, permissions);
    return file;
  }

  private static Path directory(Path parent, String name, String permissions) throws IOException {
    Path directory = Files.createDirectory(parent.resolve(name));
    mode(directory, permissions);
    return directory;
  }

  private static boolean listed(LocalBlocklistCompromisedPasswordChecker checker) {
    return checker.check(SecretValue.ofString(ENTRY)) instanceof CompromisedPasswordResult.Pwned;
  }

  private static IllegalArgumentException rejected(Path file) {
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> LocalBlocklistCompromisedPasswordChecker.fromFile(file));
    assertTrue(refused.getMessage().startsWith(
        LocalBlocklistCompromisedPasswordChecker.ERROR_FILE_REJECTED + ": "), refused.getMessage());
    assertFalse(refused.getMessage().contains(ENTRY), "a line of the list is never repeated");
    return refused;
  }

  @Test
  @DisplayName("a link in a directory group or others can write, without the sticky bit, is refused")
  void linkInWritableDirectoryIsRefused() throws IOException {
    Path own = directory(root, "own", "rwxr-xr-x");
    Path target = list(own, "list.txt", "rw-r--r--");
    Path shared = directory(root, "shared", "rwxrwxrwx");
    Path link = Files.createSymbolicLink(shared.resolve("list.txt"), target);
    assertTrue(rejected(link).getMessage().contains("without the sticky bit"));
    // the target itself, reached without the link, is fine
    assertTrue(listed(LocalBlocklistCompromisedPasswordChecker.fromFile(target)));
  }

  @Test
  @DisplayName("a ConfigMap-like layout (..data link, dated directory, file link) loads")
  void configMapLayoutLoads() throws IOException {
    Path volume = directory(root, "volume", "rwxr-xr-x");
    Path dated = directory(volume, "..2026_12_22", "rwxr-xr-x");
    list(dated, "list.txt", "rw-r--r--");
    Files.createSymbolicLink(volume.resolve("..data"), Path.of("..2026_12_22"));
    Path file = Files.createSymbolicLink(volume.resolve("list.txt"), Path.of("..data/list.txt"));
    assertTrue(listed(LocalBlocklistCompromisedPasswordChecker.fromFile(file)));
  }

  @Test
  @DisplayName("file modes 0666 and 0664 are refused; 0644 and 0600 load")
  void fileModes() throws IOException {
    Path own = directory(root, "modes", "rwxr-xr-x");
    assertTrue(rejected(list(own, "a.txt", "rw-rw-rw-")).getMessage()
        .contains("written by group or others"));
    rejected(list(own, "b.txt", "rw-rw-r--"));
    assertTrue(listed(LocalBlocklistCompromisedPasswordChecker.fromFile(
        list(own, "c.txt", "rw-r--r--"))));
    assertTrue(listed(LocalBlocklistCompromisedPasswordChecker.fromFile(
        list(own, "d.txt", "rw-------"))));
  }

  @Test
  @DisplayName("a directory 0777 is refused; 01777 (sticky) loads")
  void directoryModes() throws IOException {
    Path open = directory(root, "open", "rwxrwxrwx");
    rejected(list(open, "list.txt", "rw-r--r--"));
    Path sticky = directory(root, "sticky", "rwxrwxrwx");
    mode(sticky, 01777);
    assertTrue(listed(LocalBlocklistCompromisedPasswordChecker.fromFile(
        list(sticky, "list.txt", "rw-r--r--"))));
  }

  @Test
  @DisplayName("a hard link loads and is logged as blocklist/file-has-several-names")
  void hardLinkIsLogged() throws Exception {
    Path own = directory(root, "linked", "rwxr-xr-x");
    Path file = list(own, "list.txt", "rw-r--r--");
    Files.createLink(own.resolve("second.txt"), file);
    BlocklistFiles.TrustedFile trusted = BlocklistFiles.openTrusted(file);
    trusted.channel().close();
    assertTrue(trusted.warnings().stream()
        .anyMatch(w -> w.startsWith(BlocklistFiles.WARN_SEVERAL_NAMES)), trusted.warnings()
        .toString());
    String log = LocalBlocklistHardeningTest.captureStdErr(
        () -> LocalBlocklistCompromisedPasswordChecker.fromFile(file));
    assertTrue(log.contains(BlocklistFiles.WARN_SEVERAL_NAMES), log);
    assertTrue(listed(LocalBlocklistCompromisedPasswordChecker.fromFile(file)));
    assertFalse(log.contains(ENTRY), log);
  }

  @Test
  @DisplayName("a FIFO without a writer is refused before it is opened, without hanging")
  void fifoIsRefused() throws Exception {
    Path own = directory(root, "fifo", "rwxr-xr-x");
    Path fifo = own.resolve("list.txt");
    Process mkfifo;
    try {
      mkfifo = new ProcessBuilder("mkfifo", fifo.toString()).start();
    } catch (IOException noMkfifo) {
      assumeTrue(false, "mkfifo is not available");
      return;
    }
    assumeTrue(mkfifo.waitFor(10, TimeUnit.SECONDS) && mkfifo.exitValue() == 0,
        "mkfifo failed");
    IllegalArgumentException refused = assertTimeoutPreemptively(Duration.ofSeconds(2),
        () -> rejected(fifo));
    assertTrue(refused.getMessage().contains("not a regular file"), refused.getMessage());
  }

  @Test
  @DisplayName("a device is refused as not a regular file, not by the byte bound")
  void deviceIsRefused() {
    Path zero = Path.of("/dev/zero");
    assumeTrue(Files.exists(zero), "no /dev/zero");
    assertTrue(rejected(zero).getMessage().contains("not a regular file"));
  }

  @Test
  @DisplayName("a file of another owner is refused")
  void foreignOwnerIsRefused() throws IOException {
    Path own = directory(root, "foreign", "rwxr-xr-x");
    Path file = list(own, "list.txt", "rw-r--r--");
    UserPrincipal other;
    try {
      other = file.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("nobody");
    } catch (IOException | RuntimeException noNobody) {
      assumeTrue(false, "no user 'nobody' on this system");
      return;
    }
    assumeTrue(!other.equals(Files.getOwner(file)), "the tests run as 'nobody'");
    UserPrincipal stranger = other;
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> LocalBlocklistCompromisedPasswordChecker.fromFile(file,
            BlocklistLoadOptions.defaults(),
            path -> BlocklistFiles.openTrusted(path, ignored -> Result.success(stranger))));
    assertTrue(refused.getMessage().startsWith(BlocklistFiles.ERROR_FILE_REJECTED),
        refused.getMessage());
    assertTrue(refused.getMessage().contains("neither to the user this process runs as"),
        refused.getMessage());
    assertFalse(refused.getMessage().contains(ENTRY));
  }

  @Test
  @DisplayName("an undeterminable process user refuses the file (SP05)")
  void unknownProcessUserIsRefused() throws IOException {
    Path own = directory(root, "unknown", "rwxr-xr-x");
    Path file = list(own, "list.txt", "rw-r--r--");
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
        () -> LocalBlocklistCompromisedPasswordChecker.fromFile(file,
            BlocklistLoadOptions.defaults(),
            path -> BlocklistFiles.openTrusted(path, ignored -> Result.failure("synthetic"))));
    assertTrue(refused.getMessage().contains("cannot be determined"), refused.getMessage());
  }

  @Test
  @DisplayName("a missing file stays an IOException")
  void missingFileIsAnIoException() {
    assertInstanceOf(IOException.class, assertThrows(IOException.class,
        () -> LocalBlocklistCompromisedPasswordChecker.fromFile(root.resolve("absent.txt"))));
  }
}
