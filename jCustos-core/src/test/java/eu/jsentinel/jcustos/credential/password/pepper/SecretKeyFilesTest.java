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
package eu.jsentinel.jcustos.credential.password.pepper;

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
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * T2: {@link SecretKeyFiles} reads keys for other sources than the pepper under the rules of
 * {@link FilePepperService} (decision TOTP-3 a). Keys are generated per test.
 */
@DisplayName("T2 - SecretKeyFiles: key files under the pepper rules")
class SecretKeyFilesTest {

  private static final String CODE = "test/key-rejected";

  @TempDir
  Path dir;

  @BeforeEach
  void posixOnly() {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "owner and permission checks need POSIX attributes");
  }

  private byte[] keyFile(String keyId, String permissions) throws IOException {
    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);
    Path file = dir.resolve(keyId);
    Files.writeString(file, Base64.getEncoder().encodeToString(key) + "\n",
        StandardCharsets.US_ASCII);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
    return key;
  }

  @Test
  @DisplayName("reads the named keys in order; other files are not opened")
  void readsNamedKeys() throws IOException {
    byte[] first = keyFile("k-1", "rw-------");
    byte[] second = keyFile("k-2", "r--------");
    keyFile("other", "rw-rw-rw-"); // would be refused if it were opened
    Map<String, byte[]> keys = SecretKeyFiles.readBase64Keys(dir, List.of("k-2", "k-1"), CODE);
    assertEquals(List.of("k-2", "k-1"), List.copyOf(keys.keySet()));
    assertArrayEquals(second, keys.get("k-2"));
    assertArrayEquals(first, keys.get("k-1"));
  }

  @Test
  @DisplayName("refuses open permissions, missing files, bad ids and names given twice")
  void refuses() throws IOException {
    keyFile("open", "rw-r-----");
    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.readBase64Keys(dir, List.of("open"), CODE));
    assertTrue(refused.getMessage().startsWith(CODE), refused.getMessage());
    assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.readBase64Keys(dir, List.of("missing"), CODE));
    assertThrows(IllegalArgumentException.class,
        () -> SecretKeyFiles.readBase64Keys(dir, List.of("../x"), CODE));
    assertThrows(IllegalArgumentException.class,
        () -> SecretKeyFiles.readBase64Keys(dir, List.of("a", "a"), CODE));
    assertThrows(IllegalArgumentException.class,
        () -> SecretKeyFiles.readBase64Keys(dir, List.of(), CODE));
    assertThrows(IllegalArgumentException.class,
        () -> SecretKeyFiles.readBase64Keys(dir, List.of("a"), " "));
  }

  @Test
  @DisplayName("decode drops white space and never echoes the content")
  void decode() {
    assertArrayEquals(new byte[] {1, 2, 3},
        SecretKeyFiles.decode(" AQ\nID\t".getBytes(StandardCharsets.US_ASCII), "src", CODE));
    IllegalStateException empty = assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.decode(" \n".getBytes(StandardCharsets.US_ASCII), "src", CODE));
    assertEquals(CODE + ": src is empty", empty.getMessage());
    IllegalStateException bad = assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.decode("hunter2!".getBytes(StandardCharsets.US_ASCII), "src", CODE));
    assertFalse(bad.getMessage().contains("hunter2"), bad.getMessage());
  }
}
