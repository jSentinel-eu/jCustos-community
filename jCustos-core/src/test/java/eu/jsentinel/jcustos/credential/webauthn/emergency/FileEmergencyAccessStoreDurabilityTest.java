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
import java.io.UncheckedIOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * RF13 (00.86.00): a write of the {@link FileEmergencyAccessStore} is durable across an
 * operating-system crash - the directory is forced after every atomic move - and a file system
 * that refuses atomic moves is refused instead of written non-atomically. The file-system steps
 * run on the real file system; the test watches them through the package-private seam and, for
 * the refusal, stands in for a file system without atomic moves. No mocks.
 */
@DisplayName("RF13 - FileEmergencyAccessStore durability")
class FileEmergencyAccessStoreDurabilityTest {

  static final Instant T0 = Instant.parse("2026-12-14T09:00:00Z");
  static final TenantId TENANT = TenantId.DEFAULT;
  static final String HOST = "host-a";
  static final EmergencyAttemptLimit LIMIT = EmergencyAttemptLimit.DEFAULT;

  @TempDir
  Path directory;

  /** The real file-system steps, recorded in order; the atomic move refused while told so. */
  static final class RecordingSteps implements FileEmergencyAccessStore.FileSteps {
    final List<String> calls = new CopyOnWriteArrayList<>();
    volatile boolean refuseAtomicMove;
    volatile boolean failDirectorySync;

    @Override
    public void moveAtomically(Path source, Path target) throws IOException {
      calls.add("move " + target);
      if (refuseAtomicMove) {
        throw new AtomicMoveNotSupportedException(source.toString(), target.toString(),
            "a file system without atomic moves");
      }
      FileEmergencyAccessStore.FileSteps.SYSTEM.moveAtomically(source, target);
    }

    @Override
    public void syncDirectory(Path directory) throws IOException {
      calls.add("sync " + directory);
      if (failDirectorySync) {
        throw new IOException("the directory could not be forced");
      }
      FileEmergencyAccessStore.FileSteps.SYSTEM.syncDirectory(directory);
    }

    List<String> takeCalls() {
      List<String> taken = List.copyOf(calls);
      calls.clear();
      return taken;
    }
  }

  private Path dataFile() {
    return directory.resolve("data").resolve("emergency-access.properties")
        .toAbsolutePath().normalize();
  }

  private static boolean posix(Path path) {
    return path.getFileSystem().supportedFileAttributeViews().contains("posix");
  }

  private static EmergencyPukRecord first(String hash) {
    return EmergencyPukRecord.first(TENANT, hash, T0);
  }

  private List<String> moveThenSync() {
    return List.of("move " + dataFile(), "sync " + dataFile().getParent());
  }

  private List<String> leftovers() throws IOException {
    try (var listing = Files.list(dataFile().getParent())) {
      return listing.map(path -> path.getFileName().toString()).sorted().toList();
    }
  }

  @Test
  @DisplayName("every write forces the directory after the atomic move; reads and no-ops write nothing")
  void directorySyncAfterEveryWrite() {
    assumeTrue(posix(directory));
    RecordingSteps steps = new RecordingSteps();
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile(),
        FileEmergencyAccessStore.MAX_COUNTERS, steps);

    EmergencyPukRecord one = first("hash-1");
    assertTrue(store.installPuk(one));
    List<String> created = steps.takeCalls();
    assertEquals("sync " + dataFile().getParent().getParent(), created.getFirst(),
        "the new data directory is made durable in its parent first");
    assertEquals(moveThenSync(), created.subList(1, created.size()));

    store.admitAttempt(TENANT, HOST, T0, LIMIT);
    assertEquals(moveThenSync(), steps.takeCalls(), "admitAttempt");
    store.recordOutcome(TENANT, HOST, AttemptOutcome.FAILURE, T0, LIMIT);
    assertEquals(moveThenSync(), steps.takeCalls(), "recordOutcome");
    EmergencyPukRecord two = one.next("hash-2", T0);
    assertTrue(store.replacePuk(one, two));
    assertEquals(moveThenSync(), steps.takeCalls(), "replacePuk");

    store.findPuk(TENANT);
    store.counter(TENANT, HOST);
    assertFalse(store.installPuk(first("hash-3")), "a PUK exists already");
    assertFalse(store.replacePuk(one, one.next("hash-4", T0)), "a stale expectation");
    assertEquals(List.of(), steps.takeCalls(), "nothing changed, nothing was written");

    assertEquals(two, new FileEmergencyAccessStore(dataFile()).findPuk(TENANT).orElseThrow());
  }

  @Test
  @DisplayName("the real directory synchronisation runs on this file system")
  void systemDirectorySync() throws IOException {
    assumeTrue(posix(directory));
    FileEmergencyAccessStore.FileSteps.SYSTEM.syncDirectory(directory);
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile());
    assertTrue(store.installPuk(first("hash-1")));
    assertEquals("hash-1", store.findPuk(TENANT).orElseThrow().pukHash());
  }

  @Test
  @DisplayName("a file system without atomic moves: replacePuk throws and the old PUK stays")
  void refusesWithoutAtomicMove() throws IOException {
    EmergencyPukRecord one = first("hash-1");
    assertTrue(new FileEmergencyAccessStore(dataFile()).installPuk(one));
    RecordingSteps steps = new RecordingSteps();
    steps.refuseAtomicMove = true;
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile(),
        FileEmergencyAccessStore.MAX_COUNTERS, steps);

    UncheckedIOException refused = assertThrows(UncheckedIOException.class,
        () -> store.replacePuk(one, one.next("hash-2", T0)));
    assertInstanceOf(AtomicMoveNotSupportedException.class, refused.getCause());
    assertEquals(List.of("move " + dataFile()), steps.takeCalls(),
        "no plain move after the refused atomic one, no synchronisation");
    assertEquals(one, store.findPuk(TENANT).orElseThrow(), "the file is unchanged");
    assertEquals(List.of("emergency-access.properties", "emergency-access.properties.lock"),
        leftovers(), "the temporary file is removed");

    assertThrows(UncheckedIOException.class, () -> store.admitAttempt(TENANT, HOST, T0, LIMIT),
        "a counter is not written non-atomically either");
    assertTrue(store.counter(TENANT, HOST).isEmpty());
  }

  @Test
  @DisplayName("a file system without atomic moves never creates the file: no PUK appears set up")
  void refusesFirstInstallWithoutAtomicMove() throws IOException {
    RecordingSteps steps = new RecordingSteps();
    steps.refuseAtomicMove = true;
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile(),
        FileEmergencyAccessStore.MAX_COUNTERS, steps);

    assertThrows(UncheckedIOException.class, () -> store.installPuk(first("hash-1")));
    assertFalse(Files.exists(dataFile()));
    assertEquals(List.of("emergency-access.properties.lock"), leftovers());
  }

  @Test
  @DisplayName("a directory that cannot be forced fails the write; the replaced file reads back")
  void failedDirectorySync() {
    assumeTrue(posix(directory));
    EmergencyPukRecord one = first("hash-1");
    assertTrue(new FileEmergencyAccessStore(dataFile()).installPuk(one));
    RecordingSteps steps = new RecordingSteps();
    steps.failDirectorySync = true;
    FileEmergencyAccessStore store = new FileEmergencyAccessStore(dataFile(),
        FileEmergencyAccessStore.MAX_COUNTERS, steps);

    EmergencyPukRecord two = one.next("hash-2", T0);
    UncheckedIOException failed = assertThrows(UncheckedIOException.class,
        () -> store.replacePuk(one, two));
    assertEquals("the directory could not be forced", failed.getCause().getMessage());
    assertEquals(two, store.findPuk(TENANT).orElseThrow(),
        "the move happened; a caller that reads back sees it");
  }
}
