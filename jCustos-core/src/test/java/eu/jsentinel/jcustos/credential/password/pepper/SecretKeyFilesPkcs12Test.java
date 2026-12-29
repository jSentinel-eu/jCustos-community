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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.KeyGenerator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC106: the trusted read of a key-bearing file and the integrity-MAC check of a PKCS12 key
 * store, as the event and audit key stores use them. Real key stores written by the JDK, real
 * files and permissions; no mocks.
 */
@DisplayName("SC106 - SecretKeyFiles: trusted key-store files and the PKCS12 integrity MAC")
class SecretKeyFilesPkcs12Test {

  private static final String CODE = "test/keystore-rejected";
  private static final char[] PASSWORD = "operator-secret".toCharArray();

  @TempDir
  Path dir;

  /** A PKCS12 store with one secret-key entry, written with or without a store password. */
  private static byte[] pkcs12(char[] storePassword) throws Exception {
    KeyStore store = KeyStore.getInstance("PKCS12");
    store.load(null, null);
    KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
    store.setEntry("mac-1", new KeyStore.SecretKeyEntry(generator.generateKey()),
        new KeyStore.PasswordProtection(PASSWORD));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    store.store(out, storePassword);
    return out.toByteArray();
  }

  @Test
  @DisplayName("a store the JDK writes with a password carries the MAC and passes")
  void storeWithMacPasses() throws Exception {
    assertDoesNotThrow(() -> SecretKeyFiles.requirePkcs12MacData(pkcs12(PASSWORD), CODE));
  }

  @Test
  @DisplayName("a store without MAC loads under any password - and is refused")
  void storeWithoutMacIsRefused() throws Exception {
    byte[] macless = pkcs12(null);
    KeyStore premise = KeyStore.getInstance("PKCS12");
    premise.load(new ByteArrayInputStream(macless), "a-password-nobody-set".toCharArray());
    assertTrue(premise.containsAlias("mac-1"), "premise: the JDK loads it under any password");

    IllegalStateException refused = assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.requirePkcs12MacData(macless, CODE));
    assertTrue(refused.getMessage().startsWith(CODE + ": "), refused.getMessage());
    assertTrue(refused.getMessage().contains("macData"), refused.getMessage());
  }

  @Test
  @DisplayName("truncated, trailing, indefinite-length and foreign bytes are refused")
  void malformedStructuresAreRefused() throws Exception {
    byte[] good = pkcs12(PASSWORD);
    byte[] truncated = Arrays.copyOf(good, good.length - 1);
    byte[] trailing = Arrays.copyOf(good, good.length + 1);
    byte[] indefinite = {0x30, (byte) 0x80, 0x02, 0x01, 0x03, 0x30, 0x00, 0x30, 0x00, 0x00, 0x00};
    byte[] notDer = "not a key store".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    byte[] onlyHeader = {0x30};
    byte[] hugeLength = {0x30, (byte) 0x85, 1, 1, 1, 1, 1};

    for (byte[] bad : new byte[][] {truncated, trailing, indefinite, notDer, onlyHeader,
        hugeLength, new byte[0]}) {
      IllegalStateException refused = assertThrows(IllegalStateException.class,
          () -> SecretKeyFiles.requirePkcs12MacData(bad, CODE));
      assertTrue(refused.getMessage().startsWith(CODE + ": "), refused.getMessage());
    }
  }

  @Test
  @DisplayName("readTrustedFile reads an owner-only file and refuses a group-readable one or a link")
  void readTrustedFileAppliesThePepperRules() throws Exception {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "owner and permission checks need POSIX attributes");
    byte[] content = pkcs12(PASSWORD);
    Path file = dir.resolve("signing.p12");
    Files.write(file, content);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));

    assertArrayEquals(content, SecretKeyFiles.readTrustedFile(file, 1 << 20, CODE));

    Path link = dir.resolve("link.p12");
    Files.createSymbolicLink(link, file);
    IllegalStateException linked = assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.readTrustedFile(link, 1 << 20, CODE));
    assertTrue(linked.getMessage().contains("symbolic link"), linked.getMessage());

    IllegalStateException oversized = assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.readTrustedFile(file, content.length - 1, CODE));
    assertTrue(oversized.getMessage().contains("larger than"), oversized.getMessage());

    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
    IllegalStateException loose = assertThrows(IllegalStateException.class,
        () -> SecretKeyFiles.readTrustedFile(file, 1 << 20, CODE));
    assertTrue(loose.getMessage().contains("rw-r--r--"), loose.getMessage());
    assertFalse(loose.getMessage().contains(new String(PASSWORD)));
  }

  @Test
  @DisplayName("arguments are checked before any file access")
  void argumentsAreChecked() {
    Path absent = dir.resolve("absent.p12");
    assertThrows(IllegalArgumentException.class,
        () -> SecretKeyFiles.readTrustedFile(absent, 0, CODE));
    assertThrows(IllegalArgumentException.class,
        () -> SecretKeyFiles.readTrustedFile(absent, 10, " "));
    assertThrows(NullPointerException.class,
        () -> SecretKeyFiles.requirePkcs12MacData(null, CODE));
  }
}
