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
package eu.jsentinel.jcustos.bootstrap;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SL004 (CWE-367, CWE-732, CWE-345): the token directory is the anchor of trust. A token in a
 * directory that others may write is neither adopted nor written, and the entry is judged once
 * more after it was opened.
 */
@DisplayName("SL004 — the bootstrap token is only read from and written to a private directory")
class BootstrapTokenDirectoryTrustTest {

  private static final String TOKEN_FILE = "bootstrap-token";

  @TempDir
  Path dir;

  @BeforeEach
  void posixOnly() {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "directory permissions exist on POSIX filesystems only (JS-SEC-016)");
  }

  @Test
  @DisplayName("a world-writable directory: load() reports the token absent, save() refuses, the start fails")
  void worldWritableDirectoryIsRejected() throws IOException {
    Path tokenDir = directory("open", "rwx------");
    Path file = tokenDir.resolve(TOKEN_FILE);
    BootstrapToken real = new BootstrapTokenGenerator().generate();
    new FileBootstrapTokenStore(file).save(real);
    Files.setPosixFilePermissions(tokenDir, PosixFilePermissions.fromString("rwxrwxrwx"));
    FileBootstrapTokenStore store = new FileBootstrapTokenStore(file);

    String log = stderrOf(() -> assertTrue(store.load().isEmpty(),
        "a token in a directory others may write is not adopted"));

    assertTrue(log.contains(FileBootstrapTokenStore.TOKEN_DIR_UNTRUSTED_CODE), log);
    assertFalse(log.contains(real.value()), "never the token value: " + log);
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> store.save(new BootstrapTokenGenerator().generate()));
    assertTrue(refused.getMessage().contains(FileBootstrapTokenStore.TOKEN_DIR_UNTRUSTED_CODE),
        refused.getMessage());
    assertEquals(real.value(), Files.readString(file).lines().findFirst().orElseThrow()
        .substring("token=".length()), "the refused save leaves the file alone");
    assertThrows(IllegalStateException.class, () -> BootstrapStartup.initializeIfRequired(
        new BootstrapStateService(new NoAdministrators(), BootstrapMode.PERSISTENT_FILE), store,
        new BootstrapTokenGenerator(), (token, configuration) -> { },
        BootstrapConfiguration.persistent(file)));
  }

  @Test
  @DisplayName("a group-writable directory is rejected as well")
  void groupWritableDirectoryIsRejected() throws IOException {
    Path tokenDir = directory("group", "rwx------");
    Path file = tokenDir.resolve(TOKEN_FILE);
    new FileBootstrapTokenStore(file).save(new BootstrapTokenGenerator().generate());
    Files.setPosixFilePermissions(tokenDir, PosixFilePermissions.fromString("rwxrwx---"));

    assertTrue(new FileBootstrapTokenStore(file).load().isEmpty());
  }

  @Test
  @DisplayName("a private directory: the token is adopted again after a restart")
  void privateDirectoryIsTrusted() throws IOException {
    Path file = directory("private", "rwx------").resolve(TOKEN_FILE);
    BootstrapToken real = new BootstrapTokenGenerator().generate();
    new FileBootstrapTokenStore(file).save(real);

    assertEquals(real.value(), new FileBootstrapTokenStore(file).load().orElseThrow().value());
  }

  @Test
  @DisplayName("a missing directory is created with rwx------")
  void missingDirectoryIsCreatedPrivate() throws IOException {
    Path tokenDir = dir.resolve("created").resolve("nested");
    Path file = tokenDir.resolve(TOKEN_FILE);

    new FileBootstrapTokenStore(file).save(new BootstrapTokenGenerator().generate());

    assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(tokenDir)));
    assertTrue(new FileBootstrapTokenStore(file).load().isPresent());
  }

  @Test
  @DisplayName("after the open the permissions are judged again: a file opened up in between is not read")
  void permissionsAreCheckedAgainAfterTheOpen() throws IOException {
    Path file = directory("recheck", "rwx------").resolve(TOKEN_FILE);
    new FileBootstrapTokenStore(file).save(new BootstrapTokenGenerator().generate());
    FileBootstrapTokenStore store = new FileBootstrapTokenStore(file);
    // same inode, so the identity comparison alone would not notice it
    store.afterOpen = () -> setPermissions(file, "rw-r--r--");

    assertTrue(store.load().isEmpty(), "a file readable by others after the open is not adopted");
  }

  @Test
  @DisplayName("swapping a planted file in and out never hands out the planted token")
  void swappingNeverReturnsThePlantedToken() throws Exception {
    Path tokenDir = directory("race", "rwx------");
    Path file = tokenDir.resolve(TOKEN_FILE);
    BootstrapToken real = new BootstrapTokenGenerator().generate();
    new FileBootstrapTokenStore(file).save(real);
    BootstrapToken planted = new BootstrapTokenGenerator().generate();
    assertNotEquals(real.value(), planted.value());
    Path plantedFile = tokenDir.resolve("planted");
    Path parked = tokenDir.resolve("parked");
    Files.writeString(plantedFile, "token=" + planted.value() + "\ncreatedAt=" + Instant.now() + "\n");
    // the attacker's precondition: the directory may be written by somebody else
    Files.setPosixFilePermissions(tokenDir, PosixFilePermissions.fromString("rwxrwxrwx"));
    FileBootstrapTokenStore store = new FileBootstrapTokenStore(file);

    AtomicBoolean running = new AtomicBoolean(true);
    Thread swapper = Thread.ofPlatform().start(() -> {
      while (running.get()) {
        try {
          Files.move(file, parked, StandardCopyOption.ATOMIC_MOVE);
          Files.move(plantedFile, file, StandardCopyOption.ATOMIC_MOVE);
          Files.move(file, plantedFile, StandardCopyOption.ATOMIC_MOVE);
          Files.move(parked, file, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException ignored) {
          // a lost race with the reader; keep going
        }
      }
    });
    try {
      long until = System.nanoTime() + 500_000_000L;
      Supplier<Optional<BootstrapToken>> load = store::load;
      while (System.nanoTime() < until) {
        load.get().ifPresent(found -> assertNotEquals(planted.value(), found.value(),
            "the planted token must never be returned"));
      }
    } finally {
      running.set(false);
      swapper.join();
    }
  }

  // ── fixtures ─────────────────────────────────────────────────────────────

  private Path directory(String name, String permissions) throws IOException {
    return Files.createDirectory(dir.resolve(name),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(permissions)));
  }

  private static void setPermissions(Path file, String permissions) {
    try {
      Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Runs the action with System.err captured; slf4j-simple writes the WARN lines there. */
  private static String stderrOf(Runnable action) {
    PrintStream original = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      action.run();
    } finally {
      System.setErr(original);
    }
    return captured.toString(StandardCharsets.UTF_8);
  }

  private static final class NoAdministrators implements AdministratorAccountStore {
    @Override public boolean hasAnyAdministrator() {
      return false;
    }

    @Override public void createAdministrator(NewAdministrator newAdministrator) {
      throw new UnsupportedOperationException("not used");
    }
  }
}
