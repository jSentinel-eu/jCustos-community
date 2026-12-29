package eu.jsentinel.jcustos.events.keys;

/*-
 * #%L
 * jCustos Events — Security Event Bus core
 * $Id:$
 * $HeadURL:$
 * %%
 * Copyright (C) 2018 - 2026 jCustos by Sven Ruppert
 * %%
 * Licensed under the EUPL, Version 1.2 or – as soon they will be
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

import eu.jsentinel.jcustos.events.api.KeyId;
import eu.jsentinel.jcustos.events.signature.Ed25519SignatureAlgorithm;
import eu.jsentinel.jcustos.events.signature.SignatureAlgorithm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SC106 (CWE-732, CWE-345, CWE-59): {@code loadPkcs12} trusts the key-store
 * file of the event and audit signatures only under the rules of the pepper
 * key store, and refuses a PKCS12 without an integrity MAC — without it the
 * JDK loads a planted store under any password, and its certificates become
 * trusted verification keys. Real PKCS12 files in a temporary directory, real
 * permissions; no mocks.
 */
@DisplayName("JdkKeyStoreKeyManagement.loadPkcs12 — file trust and integrity MAC (SC106)")
class JdkKeyStoreFileTrustTest {

  private static final KeyId ALIAS = KeyId.of("eventbus-2026");
  private static final String FIXTURE = "/test-eventbus.p12";
  private static final char[] PASSWORD = "changeit".toCharArray();
  private final SignatureAlgorithm algorithm = new Ed25519SignatureAlgorithm();

  @TempDir
  Path dir;

  @BeforeEach
  void posixOnly() {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        "owner and permission checks need POSIX attributes");
  }

  private Path store(String name, String permissions) throws Exception {
    Path file = dir.resolve(name);
    try (InputStream in = getClass().getResourceAsStream(FIXTURE)) {
      Files.copy(in, file);
    }
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));
    return file;
  }

  private JdkKeyStoreKeyManagement load(Path file) {
    return JdkKeyStoreKeyManagement.loadPkcs12(file, PASSWORD, PASSWORD, ALIAS, algorithm);
  }

  private KeyAccessException refused(Path file, String code) {
    KeyAccessException refused = assertThrows(KeyAccessException.class, () -> load(file));
    assertTrue(refused.getMessage().startsWith(code), refused.getMessage());
    assertFalse(refused.getMessage().contains(new String(PASSWORD)),
        "the message never carries the password");
    return refused;
  }

  /** A certificate-only PKCS12 without MAC and without certificate encryption. */
  private Path planted(String name) throws Exception {
    KeyStore genuine = KeyStore.getInstance("PKCS12");
    try (InputStream in = getClass().getResourceAsStream(FIXTURE)) {
      genuine.load(in, PASSWORD);
    }
    KeyStore plant = KeyStore.getInstance("PKCS12");
    plant.load(null, null);
    plant.setCertificateEntry(ALIAS.value(), genuine.getCertificate(ALIAS.value()));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    plant.store(out, null);
    Path file = dir.resolve(name);
    Files.write(file, out.toByteArray());
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
    KeyStore premise = KeyStore.getInstance("PKCS12");
    premise.load(new ByteArrayInputStream(out.toByteArray()), "operator-secret".toCharArray());
    assertTrue(premise.isCertificateEntry(ALIAS.value()),
        "premise: the JDK loads the planted store under a password it was never written with");
    return file;
  }

  @Test
  @DisplayName("a: a group- and world-readable store is refused, naming the permissions")
  void looseStoreIsRefused() throws Exception {
    KeyAccessException refused = refused(store("loose.p12", "rw-r--r--"),
        JdkKeyStoreKeyManagement.CODE_REJECTED);
    assertTrue(refused.getMessage().contains("rw-r--r--"), refused.getMessage());
  }

  @Test
  @DisplayName("a': an owner-only store loads and serves its keys")
  void ownerOnlyStoreLoads() throws Exception {
    JdkKeyStoreKeyManagement keys = load(store("tight.p12", "rw-------"));
    assertTrue(keys.resolveVerificationKey(ALIAS).isPresent());
    assertNotNull(keys.currentSigningKey());
    assertEquals(KeyStatus.ACTIVE, keys.keyStatus(ALIAS));
  }

  @Test
  @DisplayName("b: a symbolic link to an owner-only store is refused")
  void symbolicLinkIsRefused() throws Exception {
    Path target = store("tight.p12", "rw-------");
    Path link = Files.createSymbolicLink(dir.resolve("link.p12"), target);
    KeyAccessException refused = refused(link, JdkKeyStoreKeyManagement.CODE_REJECTED);
    assertTrue(refused.getMessage().contains("symbolic link"), refused.getMessage());
  }

  @Test
  @DisplayName("c: a store with a second name (hard link) is refused")
  void hardLinkIsRefused() throws Exception {
    assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"),
        "the link count needs the unix attribute view");
    Path target = store("tight.p12", "rw-------");
    Path second = Files.createLink(dir.resolve("second.p12"), target);
    KeyAccessException refused = refused(second, JdkKeyStoreKeyManagement.CODE_REJECTED);
    assertTrue(refused.getMessage().contains("names"), refused.getMessage());
  }

  @Test
  @DisplayName("d: a planted certificate-only store without MAC is refused, though the JDK would load it")
  void storeWithoutMacIsRefused() throws Exception {
    KeyAccessException refused = refused(planted("planted.p12"),
        JdkKeyStoreKeyManagement.CODE_NO_INTEGRITY);
    assertTrue(refused.getMessage().contains("planted.p12"), refused.getMessage());
  }

  @Test
  @DisplayName("d: reload refuses a store without MAC, too, and keeps the old store")
  void reloadRefusesAStoreWithoutMac() throws Exception {
    JdkKeyStoreKeyManagement keys = load(store("tight.p12", "rw-------"));
    Path planted = planted("planted.p12");
    KeyAccessException refused = assertThrows(KeyAccessException.class,
        () -> keys.reload(planted, PASSWORD));
    assertTrue(refused.getMessage().startsWith(JdkKeyStoreKeyManagement.CODE_NO_INTEGRITY));
    assertNotNull(keys.currentSigningKey(), "the old store with the private key stays in use");
  }

  @Test
  @DisplayName("e: a null or empty store password is refused before the file is touched")
  void missingStorePasswordIsRefused() {
    Path absent = dir.resolve("absent.p12");
    assertThrows(NullPointerException.class, () -> JdkKeyStoreKeyManagement.loadPkcs12(
        absent, null, PASSWORD, ALIAS, algorithm));
    assertThrows(IllegalArgumentException.class, () -> JdkKeyStoreKeyManagement.loadPkcs12(
        absent, new char[0], PASSWORD, ALIAS, algorithm));
  }

  @Test
  @DisplayName("f: a store larger than the bound is refused with the size")
  void oversizedStoreIsRefused() throws Exception {
    Path file = dir.resolve("big.p12");
    byte[] filler = new byte[JdkKeyStoreKeyManagement.MAX_KEYSTORE_FILE_BYTES + 1];
    Arrays.fill(filler, (byte) 0x30);
    Files.write(file, filler);
    Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
    KeyAccessException refused = refused(file, JdkKeyStoreKeyManagement.CODE_REJECTED);
    assertTrue(refused.getMessage().contains("larger than"), refused.getMessage());
  }
}
