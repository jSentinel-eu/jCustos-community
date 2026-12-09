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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Process-wide lock of an Eclipse-Store storage directory (SB58, CWE-667, CWE-362).
 *
 * <p>Eclipse Store refuses a second start on the same directory only inside one JVM. A second
 * operating-system process — an overlapping rolling update, a second replica, a maintenance tool
 * — used to open a running storage without a word: both processes then held a copy of the whole
 * security state of their own, the one that wrote second could store nothing any more until it
 * was restarted, and a session revoked in one of them stayed active in the other.</p>
 *
 * <p>Every jCustos storage therefore takes this lock before Eclipse Store starts: an exclusive
 * {@link FileChannel#tryLock() operating-system file lock} on the file {@value #LOCK_FILE_NAME}
 * in the storage directory. A directory that is already locked — by another process, or by
 * another storage of this JVM — is refused with {@value #STORAGE_IN_USE_CODE}, and nothing is
 * opened. A lock that cannot be taken at all (the file cannot be created, the filesystem does
 * not support locks) is refused with {@value #STORAGE_LOCK_FAILED_CODE}; the storage never
 * starts without its lock.</p>
 *
 * <p>The lock lives as long as the storage: {@link #close()} releases it after the storage
 * manager has shut down. The file itself stays in the directory; it carries the process
 * identity ({@code pid@host}) of the last holder for the refusal message, and nothing else. The
 * operating system releases the lock when the process ends, however it ends, so a killed
 * process leaves no stale lock behind.</p>
 *
 * <p>Within one JVM the lock is additionally recorded in a registry, and a second lock of the
 * same directory is refused before a channel to the lock file is opened. On POSIX systems
 * closing any channel of a file releases every lock the process holds on it; a refused attempt
 * that opened and closed a channel would otherwise drop the lock of the storage that is open.</p>
 *
 * <p><strong>Filesystems.</strong> The lock is an advisory lock of the operating system. It is
 * reliable on local filesystems. On network filesystems it depends on the server and the mount
 * options (NFSv4 leases, NFSv3 with {@code lockd}); a storage directory belongs on a local
 * volume, and two instances must never run on one directory at the same time — in Kubernetes
 * use {@code strategy: Recreate} or a StatefulSet with one replica.</p>
 *
 * @since 00.84.30
 */
@ExperimentalJCustosApi
public final class StorageDirectoryLock implements AutoCloseable, HasLogger {

  /**
   * Name of the lock file in the storage directory: {@value}.
   *
   * @since 00.84.30
   */
  public static final String LOCK_FILE_NAME = ".jcustos.lock";

  /**
   * Stable code of the refusal to open a storage directory that another process, or another
   * storage of this JVM, holds open: {@value}.
   *
   * @since 00.84.30
   */
  public static final String STORAGE_IN_USE_CODE = "persistence/storage-in-use";

  /**
   * Stable code of the refusal to open a storage directory whose lock cannot be taken at all:
   * {@value}.
   *
   * @since 00.84.30
   */
  public static final String STORAGE_LOCK_FAILED_CODE = "persistence/storage-lock-failed";

  /** Longest holder identity read back from a lock file for the refusal message. */
  private static final int MAX_HOLDER_LENGTH = 128;

  /** Real paths of the directories this JVM holds a lock on; guarded by itself. */
  private static final Set<Path> HELD_IN_THIS_JVM = new HashSet<>();

  private final Path directory;
  private final FileChannel channel;
  private final FileLock fileLock;
  private boolean released; // guarded by HELD_IN_THIS_JVM

  private StorageDirectoryLock(Path directory, FileChannel channel, FileLock fileLock) {
    this.directory = directory;
    this.channel = channel;
    this.fileLock = fileLock;
  }

  /**
   * Takes the lock of {@code directory}, creating the lock file if needed (owner-only,
   * {@code rw-------}, on POSIX).
   *
   * @param directory the storage directory; it has to exist. Callers pass the real directory
   *                  that {@link StorageTreeHardening#requireOwnerOnlyDirectory} checked.
   * @return the held lock; close it after the storage manager has shut down
   * @throws IllegalStateException {@value #STORAGE_IN_USE_CODE} when the directory is held by
   *     another process or by another storage of this JVM, {@value #STORAGE_LOCK_FAILED_CODE}
   *     when the lock cannot be taken at all. Either way nothing was opened.
   */
  public static StorageDirectoryLock acquire(Path directory) {
    Objects.requireNonNull(directory, "directory");
    Path real;
    try {
      real = directory.toRealPath();
    } catch (IOException unresolvable) {
      throw lockFailed(directory, unresolvable);
    }
    synchronized (HELD_IN_THIS_JVM) {
      if (HELD_IN_THIS_JVM.contains(real)) {
        // no channel to the file is opened here: closing it would drop the held lock (POSIX)
        throw inUse(real, "another storage of this process");
      }
      StorageDirectoryLock lock = lockFile(real);
      HELD_IN_THIS_JVM.add(real);
      return lock;
    }
  }

  /** Caller holds the registry monitor and has checked that this JVM holds no lock on it. */
  private static StorageDirectoryLock lockFile(Path real) {
    Path file = real.resolve(LOCK_FILE_NAME);
    FileChannel channel;
    try {
      // a symbolic link in place of the lock file is not followed: the open fails instead
      channel = FileChannel.open(file, Set.of(StandardOpenOption.CREATE, StandardOpenOption.READ,
          StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS), ownerOnly(real));
    } catch (IOException | UnsupportedOperationException unopenable) {
      throw lockFailed(real, unopenable);
    }
    FileLock fileLock;
    try {
      fileLock = channel.tryLock();
    } catch (IOException | OverlappingFileLockException | UnsupportedOperationException failure) {
      closeQuietly(channel);
      throw failure instanceof OverlappingFileLockException
          ? inUse(real, "another storage of this process")
          : lockFailed(real, failure);
    }
    if (fileLock == null) {
      String holder = holderOf(channel);
      closeQuietly(channel);
      throw inUse(real, holder.isEmpty() ? "another process" : "another process (" + holder + ")");
    }
    try {
      writeHolder(channel);
    } catch (IOException notWritten) {
      // the identity is a diagnostic aid only; the lock is held regardless
      HasLogger.staticLogger().debug("{}: the holder identity could not be written to {}: {}",
          STORAGE_LOCK_FAILED_CODE, file, notWritten.toString());
    }
    return new StorageDirectoryLock(real, channel, fileLock);
  }

  private static FileAttribute<?>[] ownerOnly(Path directory) {
    if (!FileSystems.getDefault().equals(directory.getFileSystem())
        || !directory.getFileSystem().supportedFileAttributeViews().contains("posix")) {
      return new FileAttribute<?>[0];
    }
    return new FileAttribute<?>[] {
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))};
  }

  private static void writeHolder(FileChannel channel) throws IOException {
    channel.truncate(0);
    channel.write(ByteBuffer.wrap(processIdentity().getBytes(StandardCharsets.UTF_8)), 0);
    channel.force(false);
  }

  /** @return the sanitised identity a lock file names, or empty when it holds none */
  private static String holderOf(FileChannel channel) {
    try {
      ByteBuffer buffer = ByteBuffer.allocate(MAX_HOLDER_LENGTH);
      channel.read(buffer, 0);
      String raw = new String(buffer.array(), 0, buffer.position(), StandardCharsets.UTF_8);
      // the file may hold anything; only a plain identity reaches a message or a log
      return raw.replaceAll("[^A-Za-z0-9@._:-]", "");
    } catch (IOException unreadable) {
      return "";
    }
  }

  /**
   * {@code pid@host}; the host is taken from {@code HOSTNAME} (a container sets it to its pod or
   * container name) and left out when that is not set. No name lookup: it may take seconds.
   */
  private static String processIdentity() {
    String pid = Long.toString(ProcessHandle.current().pid());
    String host = System.getenv("HOSTNAME");
    return host == null || host.isBlank() ? pid : pid + "@" + host;
  }

  private static IllegalStateException inUse(Path directory, String holder) {
    return new IllegalStateException(STORAGE_IN_USE_CODE + ": the storage directory " + directory
        + " is open in " + holder + ". Two instances must never run on one storage directory at"
        + " the same time; stop the other one first. Nothing was opened.");
  }

  private static IllegalStateException lockFailed(Path directory, Exception cause) {
    return new IllegalStateException(STORAGE_LOCK_FAILED_CODE + ": the lock of the storage"
        + " directory " + directory + " could not be taken (" + cause + "). The storage is not"
        + " opened without it. Nothing was opened.", cause);
  }

  private static void closeQuietly(FileChannel channel) {
    try {
      channel.close();
    } catch (IOException ignored) {
      // the channel is given up; the refusal is what the caller needs
    }
  }

  /**
   * @return the real path of the locked directory
   */
  public Path directory() {
    return directory;
  }

  /**
   * @return {@code true} until {@link #close()} has released the lock
   */
  public boolean isHeld() {
    synchronized (HELD_IN_THIS_JVM) {
      return !released;
    }
  }

  /**
   * Releases the lock and closes the channel to the lock file; the file stays in the directory.
   * Idempotent, and never throws: should the release fail, the lock still ends with the channel,
   * at the latest with the process.
   */
  @Override
  public void close() {
    synchronized (HELD_IN_THIS_JVM) {
      if (released) {
        return;
      }
      released = true;
      try {
        fileLock.release();
      } catch (IOException | RuntimeException releaseFailure) {
        logger().warn("{}: releasing the lock of {} failed: {}", STORAGE_LOCK_FAILED_CODE,
            directory, releaseFailure.toString());
      }
      try {
        channel.close();
      } catch (IOException closeFailure) {
        logger().warn("{}: closing the lock file of {} failed: {}", STORAGE_LOCK_FAILED_CODE,
            directory, closeFailure.toString());
      }
      HELD_IN_THIS_JVM.remove(directory);
    }
  }

  @Override
  public String toString() {
    return "StorageDirectoryLock[" + directory + (isHeld() ? ", held]" : ", released]");
  }
}
