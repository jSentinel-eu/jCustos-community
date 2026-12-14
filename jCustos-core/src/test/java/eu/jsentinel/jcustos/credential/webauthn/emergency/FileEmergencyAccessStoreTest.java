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
package eu.jsentinel.jcustos.credential.webauthn.emergency;

import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * S12 (00.86.00): the owner-only file, its survival across store instances (the host command
 * and the application are different processes), and its refusal of files it cannot trust. The
 * store contract itself runs in {@code jCustos-persistence-testkit}
 * ({@code EmergencyAccessStoreContract}). Real file system, no mocks.
 */
@DisplayName("S12 - FileEmergencyAccessStore")
class FileEmergencyAccessStoreTest {

  static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final TenantId OTHER = TenantId.of("other");
  static final String HOST = "host-a";
  static final EmergencyAttemptLimit LIMIT = EmergencyAttemptLimit.DEFAULT;

  @TempDir
  Path directory;

  static EmergencyPukRecord first(TenantId tenant, String hash) {
    return EmergencyPukRecord.first(tenant, hash, T0);
  }

  private Path dataFile() {
    return directory.resolve("data").resolve("emergency-access.properties");
  }

  private static boolean posix(Path path) {
    return path.getFileSystem().supportedFileAttributeViews().contains("posix");
  }

  @Test
  @DisplayName("PUK and counters survive into a new store instance on the same file")
  void survivesReopen() {
    FileEmergencyAccessStore writer = new FileEmergencyAccessStore(dataFile());
    EmergencyPukRecord one = first(TENANT, "hash-1");
    writer.installPuk(one);
    writer.admitAttempt(TENANT, HOST, T0, LIMIT);
    writer.recordOutcome(TENANT, HOST, AttemptOutcome.FAILURE, T0, LIMIT);

    FileEmergencyAccessStore reader = new FileEmergencyAccessStore(dataFile());
    assertEquals(one, reader.findPuk(TENANT).orElseThrow());
    EmergencyAttemptCounter counter = reader.counter(TENANT, HOST).orElseThrow();
    assertEquals(1, counter.attemptsInWindow());
    assertEquals(1, counter.consecutiveFailures());
    assertTrue(reader.replacePuk(one, one.next("hash-2", T0)));
    assertEquals(2, writer.findPuk(TENANT).orElseThrow().generation());
  }

  @Test
  @DisplayName("tenant and host names with dots, equals signs and umlauts round-trip")
  void namesRoundTrip() {
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile());
    String host = "host.example=1:ü";
    store.installPuk(first(OTHER, "$hash=with:special#chars"));
    store.admitAttempt(OTHER, host, T0, LIMIT);
    FileEmergencyAccessStore reader = new FileEmergencyAccessStore(dataFile());
    assertEquals("$hash=with:special#chars", reader.findPuk(OTHER).orElseThrow().pukHash());
    assertEquals(host, reader.counter(OTHER, host).orElseThrow().host());
  }

  @Test
  @DisplayName("the file is owner-only, holds the hash but no PUK, and its directory is created")
  void ownerOnly() throws IOException {
    assumeTrue(posix(directory));
    EmergencyPukHasher hasher = new EmergencyPukHasher(
        EmergencyFixture.hashing(new EmergencyFixture.CountingLimiter()));
    var puk = EmergencyPukFormat.canonical(EmergencyPukFormat.generate(new SecureRandom()))
        .getOrThrow();
    String hash = hasher.hash(puk);
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile());
    store.installPuk(first(TENANT, hash));
    assertEquals("rw-------",
        PosixFilePermissions.toString(Files.getPosixFilePermissions(dataFile())));
    assertEquals("rwx------",
        PosixFilePermissions.toString(Files.getPosixFilePermissions(dataFile().getParent())));
    String content = Files.readString(dataFile(), StandardCharsets.UTF_8);
    assertFalse(content.contains(new String(puk.asChars())));
    assertTrue(store.findPuk(TENANT).orElseThrow().toString().contains("<redacted>"));
    assertFalse(store.findPuk(TENANT).orElseThrow().toString().contains(hash));
    try (var listing = Files.list(dataFile().getParent())) {
      List<String> names = listing.map(path -> path.getFileName().toString()).sorted().toList();
      assertEquals(List.of("emergency-access.properties", "emergency-access.properties.lock"),
          names, "no temporary or probe file is left behind");
    }
  }

  @Test
  @DisplayName("a file readable by the group is refused, not replaced")
  void refusesWidePermissions() throws IOException {
    assumeTrue(posix(directory));
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile());
    store.installPuk(first(TENANT, "hash-1"));
    Files.setPosixFilePermissions(dataFile(), PosixFilePermissions.fromString("rw-r-----"));
    assertThrows(IllegalStateException.class, () -> store.findPuk(TENANT));
    assertThrows(IllegalStateException.class,
        () -> store.admitAttempt(TENANT, HOST, T0, LIMIT));
    Files.setPosixFilePermissions(dataFile(), PosixFilePermissions.fromString("rw-------"));
    assertEquals("hash-1", store.findPuk(TENANT).orElseThrow().pukHash(), "nothing was lost");
  }

  @Test
  @DisplayName("a symbolic link in place of the file is refused")
  void refusesSymbolicLink() throws IOException {
    Path target = directory.resolve("elsewhere.properties");
    Files.writeString(target, "format=1\n");
    Files.createDirectories(dataFile().getParent());
    try {
      Files.createSymbolicLink(dataFile(), target);
    } catch (UnsupportedOperationException | IOException noLinks) {
      assumeTrue(false, "symbolic links are not supported here");
    }
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile());
    assertThrows(IllegalStateException.class, () -> store.findPuk(TENANT));
  }

  @Test
  @DisplayName("another format, an unreadable entry, an oversized file and too many counters are refused")
  void refusesForeignContent() throws IOException {
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile());
    store.installPuk(first(TENANT, "hash-1"));

    write("format=2\n");
    assertThrows(IllegalStateException.class, () -> store.findPuk(TENANT));

    write("format=1\npuk.ZGVmYXVsdA.hash=h\npuk.ZGVmYXVsdA.issuedAt=yesterday\n"
        + "puk.ZGVmYXVsdA.generation=1\n");
    assertThrows(IllegalStateException.class, () -> store.findPuk(TENANT));

    write("format=1\n#" + "x".repeat(FileEmergencyAccessStore.MAX_FILE_BYTES) + "\n");
    assertThrows(IllegalStateException.class, () -> store.findPuk(TENANT));

    StringBuilder many = new StringBuilder("format=1\n");
    for (int i = 0; i <= FileEmergencyAccessStore.MAX_COUNTERS; i++) {
      String prefix = "counter.ZGVmYXVsdA." + java.util.Base64.getUrlEncoder().withoutPadding()
          .encodeToString(("h" + i).getBytes(StandardCharsets.UTF_8)) + ".";
      many.append(prefix).append("windowStart=").append(T0).append('\n')
          .append(prefix).append("attempts=1\n")
          .append(prefix).append("failures=0\n")
          .append(prefix).append("lockedUntil=\n");
    }
    write(many.toString());
    assertThrows(IllegalStateException.class,
        () -> store.admitAttempt(TENANT, HOST, T0, LIMIT));
  }

  @Test
  @DisplayName("the lockout runs on in the file: a new store instance still refuses")
  void lockoutPersists() {
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile());
    for (int i = 0; i < LIMIT.maxConsecutiveFailures(); i++) {
      var at = T0.plus(Duration.ofMinutes(30L * i));
      store.admitAttempt(TENANT, HOST, at, LIMIT);
      store.recordOutcome(TENANT, HOST, AttemptOutcome.FAILURE, at, LIMIT);
    }
    assertInstanceOf(EmergencyAttemptDecision.LockedOut.class,
        new FileEmergencyAccessStore(dataFile()).admitAttempt(TENANT, HOST,
            T0.plus(Duration.ofHours(5)), LIMIT));
  }

  @Test
  @DisplayName("a bound outside 1 to MAX_COUNTERS is refused; a smaller bound refuses a new host")
  void bound() {
    assertThrows(IllegalArgumentException.class,
        () -> new FileEmergencyAccessStore(dataFile(), 0));
    assertThrows(IllegalArgumentException.class, () -> new FileEmergencyAccessStore(dataFile(),
        FileEmergencyAccessStore.MAX_COUNTERS + 1));
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile(), 2);
    store.admitAttempt(TENANT, "host-1", T0, LIMIT);
    store.admitAttempt(TENANT, "host-2", T0, LIMIT);
    assertThrows(IllegalStateException.class,
        () -> store.admitAttempt(TENANT, "host-3", T0, LIMIT));
    assertTrue(new FileEmergencyAccessStore(dataFile()).admitAttempt(TENANT, "host-3", T0, LIMIT)
        instanceof EmergencyAttemptDecision.Admitted, "the default bound reads the same file");
  }

  private void write(String content) throws IOException {
    Files.writeString(dataFile(), content, StandardCharsets.UTF_8);
    if (posix(dataFile())) {
      Files.setPosixFilePermissions(dataFile(), PosixFilePermissions.fromString("rw-------"));
    }
  }
}
