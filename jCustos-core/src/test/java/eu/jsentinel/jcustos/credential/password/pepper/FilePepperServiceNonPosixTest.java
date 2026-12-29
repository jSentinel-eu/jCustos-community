/*-
 * #%L
 * Security Core
 * %%
 * Copyright (C) 2018 - 2026 Sven Ruppert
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
package eu.jsentinel.jcustos.credential.password.pepper;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC179 (CWE-732, CWE-1059, CWE-755): the file checks of {@link FilePepperService} on a
 * filesystem without POSIX attributes. Owner and permissions cannot be read there; {@code load()}
 * says so in a WARN line per directory and file (JS-SEC-016), and the operator guide
 * {@code pkcs11-hsm-pepper-key.md} says so too - until 00.87.00 it promised the checks without
 * condition. The filesystem is a real {@code jdk.zipfs} file system (views {@code basic} and
 * {@code zip}), which refuses to open a file without following links; until 00.87.00 that
 * {@link IllegalArgumentException} escaped {@code load()} instead of the documented
 * {@code pepper/key-file-rejected}.
 */
@DisplayName("SC179 - FilePepperService on a filesystem without POSIX attributes")
class FilePepperServiceNonPosixTest {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final Path GUIDE =
      Path.of("../docs/security/credentials/standards/pkcs11-hsm-pepper-key.md");
  private static final Path SECOND_FACTORS = Path.of("../docs/operations/second-factors.md");

  @TempDir
  Path temp;

  private PrintStream originalErr;
  private ByteArrayOutputStream stderr;

  @BeforeEach
  void captureStderr() {
    originalErr = System.err;
    stderr = new ByteArrayOutputStream();
    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
  }

  @AfterEach
  void restoreStderr() {
    System.setErr(originalErr);
  }

  private static String base64Key() {
    byte[] key = new byte[32];
    RANDOM.nextBytes(key);
    return Base64.getEncoder().encodeToString(key);
  }

  @Test
  @DisplayName("without POSIX attributes load() warns for directory and file and fails with pepper/key-file-rejected, never with the provider's exception")
  void zipFileSystem() throws IOException {
    Path zip = temp.resolve("keys.zip");
    String key = base64Key();
    try (FileSystem zipfs = FileSystems.newFileSystem(URI.create("jar:" + zip.toUri()),
        Map.of("create", "true"))) {
      assertFalse(zipfs.supportedFileAttributeViews().contains("posix"),
          zipfs.supportedFileAttributeViews().toString());
      Path keys = Files.createDirectories(zipfs.getPath("/keys"));
      Files.writeString(keys.resolve("pepper-2026"), key + "\n", StandardCharsets.US_ASCII);

      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> FilePepperService.fromDirectory(keys).activeKeyId("pepper-2026").load());

      assertTrue(refused.getMessage().startsWith(FilePepperService.CODE + ": "),
          refused.getMessage());
      assertTrue(refused.getMessage().contains("cannot be read"), refused.getMessage());
      assertFalse(refused.getMessage().contains(key), "the message never carries the key");
    }
    String log = stderr.toString(StandardCharsets.UTF_8);
    assertTrue(log.contains("owner and permissions of the key directory /keys cannot be checked")
        && log.contains("JS-SEC-016"), log);
    assertTrue(log.contains("owner and permissions of /keys/pepper-2026 cannot be checked"), log);
    assertFalse(log.contains(key), "the log never carries the key");
  }

  @Test
  @DisplayName("POSIX counter-test: the same file readable by others is refused")
  void posixRefusesAWideFile() throws IOException {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "the counter-test needs POSIX attributes");
    Path keys = Files.createDirectory(temp.resolve("keys"));
    Files.setPosixFilePermissions(keys, PosixFilePermissions.fromString("rwx------"));
    Path file = keys.resolve("pepper-2026");
    Files.writeString(file, base64Key() + "\n", StandardCharsets.US_ASCII);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> FilePepperService.fromDirectory(keys).activeKeyId("pepper-2026").load());

    assertTrue(refused.getMessage().contains("is accessible beyond its owner"),
        refused.getMessage());
  }

  @Test
  @DisplayName("the operator guide and the second-factor manual state the limit and name JS-SEC-016")
  void documentationStatesTheLimit() throws IOException {
    String guide = Files.readString(GUIDE, StandardCharsets.UTF_8).replaceAll("\\s+", " ");
    int start = guide.indexOf("## Key files in containers");
    int end = guide.indexOf("## PKCS#11 with an extractable key");
    assertTrue(start >= 0 && end > start, "the guide has the section");
    String section = guide.substring(start, end);
    assertTrue(section.contains("### Filesystems without POSIX attributes (Windows)"), section);
    assertTrue(section.contains("JS-SEC-016") && section.contains("without POSIX attributes"),
        section);
    assertTrue(section.contains("icacls"), "the guide says how to restrict the ACLs");
    assertTrue(section.contains("on a filesystem with POSIX attributes also owned by the process"
        + " user"), "the file rule is qualified");
    String manual = Files.readString(SECOND_FACTORS, StandardCharsets.UTF_8)
        .replaceAll("\\s+", " ");
    assertTrue(manual.contains("without POSIX attributes (Windows)")
        && manual.contains("JS-SEC-016"), "second-factors.md qualifies the TOTP key files");
  }
}
