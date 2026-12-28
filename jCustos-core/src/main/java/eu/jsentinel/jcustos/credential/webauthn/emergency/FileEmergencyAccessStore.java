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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;
import eu.jsentinel.jcustos.authorization.api.tenant.TenantId;
import eu.jsentinel.jcustos.credential.abuse.AttemptOutcome;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Deque;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;

/**
 * {@link EmergencyAccessStore} in an owner-only file in the application's data directory, so
 * that the host command and the application share PUK and counters across processes
 * (Architecture-WebAuthn 8.2 of 00.86.00).
 *
 * <p><strong>Atomicity.</strong> Every operation runs under a lock of this JVM per file and an
 * exclusive {@link FileLock} on the companion file {@code <file>.lock}, reads the file, computes
 * the change and writes the whole file anew: into a temporary file in the same directory, which
 * then replaces the file by an atomic move. A reader never sees a half-written file, and two
 * processes never interleave.</p>
 *
 * <p><strong>Durability.</strong> A write returns only once it survives an operating-system
 * crash or a power loss: the temporary file is forced to the device before the move and, on a
 * POSIX file system, the directory is forced after it, so that the new directory entry is on the
 * device as well (a directory this store creates is made durable in its parent the same way).
 * A file system that cannot replace the file by an atomic move is refused: the write throws an
 * {@link UncheckedIOException} and leaves the file as it was, so that a caller never takes a PUK
 * rotation for done that a crash could undo or that could leave no file at all - which would
 * read as "no PUK set up" (RF13 of 00.86.00). A failing synchronisation of the directory throws
 * as well; the file is then replaced, and a caller that reads it back sees the new content, but
 * must not take it for durable: the host command reports such a PUK rotation as of unknown
 * outcome and issues no link on it.
 * Without POSIX attributes (Windows) the directory is not forced; there the atomic move is the
 * only guarantee.</p>
 *
 * <p><strong>Trust.</strong> On a POSIX file system the file is created with {@code rw-------}
 * and is only read when it is a regular file (no symbolic link) that belongs to the user the
 * process runs as and grants nothing to group or others; a file larger than
 * {@value #MAX_FILE_BYTES} bytes, of another format or with unreadable values is not read
 * either. Unlike the bootstrap token file, such a file is not replaced: every operation throws
 * an {@link IllegalStateException} and the host command fails closed, because replacing it would
 * discard the PUK. On a file system without POSIX attributes owner and permissions cannot be
 * checked; a warning is logged once per store, and the directory must restrict access.</p>
 *
 * <p><strong>Directory</strong> (SC041, since 00.87.00). Whoever can rename or delete entries in
 * the directory of the file can swap the file between its check and its read, or a symbolic link
 * in for the temporary file. Every operation therefore first judges the directory, without
 * following a link: it must be a real directory, not a symbolic link (configure the real
 * directory); on POSIX it must not be writable by group or others unless the sticky bit is set,
 * and it must belong to the user the process runs as or to the superuser. A directory that
 * breaks a rule ends the operation with {@link IllegalStateException}
 * ({@code emergency/store-refused}) before the lock file is opened. The read is bound to the
 * checked file: after it is opened, identity ({@code fileKey}) and size are compared with the
 * checked ones, and the number of bytes read with the checked size. The temporary file of a
 * write gets a random name and is created new without following a link
 * ({@code CREATE_NEW, NOFOLLOW_LINKS}), written through the channel that created it, and
 * identified before and after the atomic move; should another entry stand at its name or in the
 * file's place afterwards, the write fails with {@link IllegalStateException} instead of
 * reporting success.</p>
 *
 * <p><strong>Format</strong> (properties; tenant and host names in base64url):</p>
 * <pre>
 * format=1
 * puk.&lt;tenant&gt;.hash=...
 * puk.&lt;tenant&gt;.issuedAt=2026-12-14T09:00:00Z
 * puk.&lt;tenant&gt;.generation=1
 * counter.&lt;tenant&gt;.&lt;host&gt;.windowStart=...
 * counter.&lt;tenant&gt;.&lt;host&gt;.attempts=1
 * counter.&lt;tenant&gt;.&lt;host&gt;.failures=0
 * counter.&lt;tenant&gt;.&lt;host&gt;.lockedUntil=      (empty when no lockout runs)
 * </pre>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class FileEmergencyAccessStore implements EmergencyAccessStore, HasLogger {

  /** Largest file that is read. */
  public static final int MAX_FILE_BYTES = 1 << 20;

  /** Most counters (tenant and host pairs) kept. */
  public static final int MAX_COUNTERS = InMemoryEmergencyAccessStore.MAX_COUNTERS;

  /** The format version this store writes and reads. */
  static final String FORMAT_VERSION = "1";

  // property names of the file format: render() writes them, parse() reads them back
  private static final String FORMAT_KEY = "format";
  private static final String PUK_PREFIX = "puk.";
  private static final String COUNTER_PREFIX = "counter.";
  private static final String FIELD_SEPARATOR = ".";
  private static final String HASH_FIELD = "hash";
  private static final String ISSUED_AT_FIELD = "issuedAt";
  private static final String GENERATION_FIELD = "generation";
  private static final String WINDOW_START_FIELD = "windowStart";
  private static final String ATTEMPTS_FIELD = "attempts";
  private static final String FAILURES_FIELD = "failures";
  private static final String LOCKED_UNTIL_FIELD = "lockedUntil";

  private static final Set<PosixFilePermission> OWNER_RW =
      EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
  private static final Set<PosixFilePermission> OWNER_RWX = EnumSet.of(
      PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
      PosixFilePermission.OWNER_EXECUTE);
  private static final Set<PosixFilePermission> GROUP_OR_OTHERS = EnumSet.of(
      PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
      PosixFilePermission.GROUP_EXECUTE,
      PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE,
      PosixFilePermission.OTHERS_EXECUTE);

  /** Mode bits that let group or others create, rename or delete entries in a directory. */
  private static final int GROUP_OR_OTHERS_WRITE = 0022;
  /** The sticky bit: only an entry's owner may rename or delete it. */
  private static final int STICKY_BIT = 01000;
  /** The permission and special bits of a mode. */
  private static final int MODE_BITS = 07777;
  /** The superuser, who can replace anything anyway. */
  private static final int SUPERUSER_UID = 0;
  /** The name of the superuser where the {@code unix} view (and with it the uid) is missing. */
  private static final String SUPERUSER_NAME = "root";
  /** Name parts of the temporary file of a write. */
  private static final String TEMPORARY_PREFIX = ".emergency-access-";
  private static final String TEMPORARY_SUFFIX = ".tmp";
  /** Random bytes in the name of a temporary file (128 bits). */
  private static final int TEMPORARY_NAME_BYTES = 16;
  /** Names tried for a temporary file before a write gives up. */
  private static final int TEMPORARY_ATTEMPTS = 3;
  private static final SecureRandom RANDOM = new SecureRandom();

  /** One lock per file in this JVM; a {@link FileLock} does not exclude threads of one JVM. */
  private static final Map<Path, ReentrantLock> JVM_LOCKS = new ConcurrentHashMap<>();

  private final Path file;
  private final Path lockFile;
  private final ReentrantLock jvmLock;
  private final boolean posix;
  private final int maxCounters;
  private final FileSteps steps;
  /** The user this process runs as; resolved once per store, {@code null} until then. */
  private volatile UserPrincipal processUser;

  /**
   * A store in {@code file} that keeps at most {@value #MAX_COUNTERS} counters; the file and its
   * directory are created on the first write. An existing directory that a symbolic link stands
   * for, that group or others can write without the sticky bit, or that belongs to another user
   * than the process user or the superuser is refused at every operation (SC041).
   *
   * @param file the data file, for example {@code <data>/emergency-access.properties}; non-null
   */
  public FileEmergencyAccessStore(Path file) {
    this(file, MAX_COUNTERS);
  }

  /**
   * A store in {@code file} that creates at most {@code maxCounters} counters; a new host
   * beyond the bound is refused with an {@link IllegalStateException} (CWE-770). A file with
   * more than {@value #MAX_COUNTERS} counters is never read, whatever the bound.
   *
   * @param file        the data file; non-null
   * @param maxCounters the bound, between 1 and {@value #MAX_COUNTERS}
   * @throws IllegalArgumentException for a bound out of range
   * @since 00.86.00
   */
  public FileEmergencyAccessStore(Path file, int maxCounters) {
    this(file, maxCounters, FileSteps.SYSTEM);
  }

  /**
   * A store whose atomic move and directory synchronisation run through {@code steps}; the seam
   * through which a test watches them or stands in for a file system without atomic moves.
   */
  FileEmergencyAccessStore(Path file, int maxCounters, FileSteps steps) {
    Objects.requireNonNull(file, "file must not be null");
    this.steps = Objects.requireNonNull(steps, "steps must not be null");
    if (maxCounters < 1 || maxCounters > MAX_COUNTERS) {
      throw new IllegalArgumentException("maxCounters must be between 1 and " + MAX_COUNTERS);
    }
    this.maxCounters = maxCounters;
    this.file = file.toAbsolutePath().normalize();
    this.lockFile = this.file.resolveSibling(this.file.getFileName() + ".lock");
    this.jvmLock = JVM_LOCKS.computeIfAbsent(this.file, ignored -> new ReentrantLock());
    this.posix = this.file.getFileSystem().supportedFileAttributeViews().contains("posix");
    if (!posix) {
      logger().warn("emergency/store-permissions: owner-only permissions cannot be enforced "
          + "for {} on a non-POSIX file system; the directory must restrict access", this.file);
    }
  }

  /** @return the data file */
  public Path file() {
    return file;
  }

  @Override
  public Optional<EmergencyPukRecord> findPuk(TenantId tenant) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    return locked(state -> Optional.ofNullable(state.puks.get(tenant.value())), false);
  }

  @Override
  public boolean installPuk(EmergencyPukRecord fresh) {
    Objects.requireNonNull(fresh, "fresh must not be null");
    EmergencyAccessStore.requireFirst(fresh);
    return locked(state -> state.puks.putIfAbsent(fresh.tenant().value(), fresh) == null, true);
  }

  @Override
  public boolean replacePuk(EmergencyPukRecord expected, EmergencyPukRecord fresh) {
    Objects.requireNonNull(expected, "expected must not be null");
    Objects.requireNonNull(fresh, "fresh must not be null");
    EmergencyAccessStore.requireSuccessor(expected, fresh);
    return locked(state -> state.puks.replace(expected.tenant().value(), expected, fresh), true);
  }

  @Override
  public EmergencyAttemptDecision admitAttempt(TenantId tenant, String host, Instant now,
                                               EmergencyAttemptLimit limit) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    EmergencyAttemptCounter.requireHost(host);
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limit, "limit must not be null");
    String key = counterKey(tenant, host);
    return locked(state -> {
      EmergencyAttemptCounter current = state.counters.get(key);
      if (current == null) {
        if (state.counters.size() >= maxCounters) {
          throw new IllegalStateException("the emergency access store holds " + maxCounters
              + " counters already");
        }
        current = EmergencyAttemptCounter.fresh(tenant, host, now);
      }
      EmergencyAttemptCounter.Step step = current.admit(now, limit);
      state.counters.put(key, step.counter());
      return step.decision();
    }, true);
  }

  @Override
  public void recordOutcome(TenantId tenant, String host, AttemptOutcome outcome, Instant now,
                            EmergencyAttemptLimit limit) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    EmergencyAttemptCounter.requireHost(host);
    Objects.requireNonNull(outcome, "outcome must not be null");
    Objects.requireNonNull(now, "now must not be null");
    Objects.requireNonNull(limit, "limit must not be null");
    String key = counterKey(tenant, host);
    locked(state -> {
      EmergencyAttemptCounter current = state.counters.get(key);
      if (current != null) {
        state.counters.put(key, current.after(outcome, now, limit));
      }
      return null;
    }, true);
  }

  @Override
  public Optional<EmergencyAttemptCounter> counter(TenantId tenant, String host) {
    Objects.requireNonNull(tenant, "tenant must not be null");
    Objects.requireNonNull(host, "host must not be null");
    return locked(state -> Optional.ofNullable(state.counters.get(counterKey(tenant, host))),
        false);
  }

  // ---------------------------------------------------------------------------------------
  // file handling

  /** The content of the file, mutable while the locks are held. */
  private static final class State {
    final Map<String, EmergencyPukRecord> puks = new TreeMap<>();
    final Map<String, EmergencyAttemptCounter> counters = new TreeMap<>();
  }

  private <T> T locked(Function<State, T> operation, boolean writes) {
    jvmLock.lock();
    try {
      createDirectory();
      // SC041: judged before the lock file is opened, so a foreign lock file cannot be planted
      requireTrustedDirectory();
      try (FileChannel channel = FileChannel.open(lockFile,
          Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
          ownerOnly(OWNER_RW));
           FileLock ignored = channel.lock()) {
        State state = read();
        String before = writes ? render(state) : null;
        T result = operation.apply(state);
        if (writes) {
          String after = render(state);
          if (!after.equals(before)) {
            write(after);
          }
        }
        return result;
      }
    } catch (IOException ioFailure) {
      throw new UncheckedIOException("the emergency access store " + file
          + " cannot be used", ioFailure);
    } finally {
      jvmLock.unlock();
    }
  }

  private void createDirectory() throws IOException {
    Path directory = file.getParent();
    // an existing entry - a symbolic link included - is judged by requireTrustedDirectory
    if (directory == null || Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    // the levels that do not exist yet; pushed innermost first, so the deque runs outermost first
    Deque<Path> created = new ArrayDeque<>();
    for (Path level = directory; level != null && !Files.exists(level, LinkOption.NOFOLLOW_LINKS);
         level = level.getParent()) {
      created.push(level);
    }
    Files.createDirectories(directory, ownerOnly(OWNER_RWX));
    if (posix) {
      // outermost first: every new entry is durable in its parent before the next one counts
      for (Path level : created) {
        Path parent = level.getParent();
        if (parent != null) {
          steps.syncDirectory(parent);
        }
      }
    }
  }

  /**
   * The directory rules of SC041, judged without following a link: a real directory, on POSIX
   * not writable by group or others without the sticky bit, owned by the process user or the
   * superuser. Without the {@code unix} view the sticky bit cannot be read, so any write
   * permission for group or others is refused (fail closed).
   */
  private void requireTrustedDirectory() throws IOException {
    Path directory = file.getParent();
    if (directory == null) {
      return;
    }
    BasicFileAttributes basic =
        Files.readAttributes(directory, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    if (basic.isSymbolicLink()) {
      throw refused("its directory " + directory + " is a symbolic link; configure the real "
          + "directory");
    }
    if (!basic.isDirectory()) {
      throw refused("its directory " + directory + " is not a directory");
    }
    if (!posix) {
      return;
    }
    UserPrincipal owner;
    if (directory.getFileSystem().supportedFileAttributeViews().contains("unix")) {
      Map<String, Object> unix = Files.readAttributes(directory, "unix:mode,uid,owner",
          LinkOption.NOFOLLOW_LINKS);
      int mode = (Integer) unix.get("mode");
      if ((mode & GROUP_OR_OTHERS_WRITE) != 0 && (mode & STICKY_BIT) == 0) {
        throw refused("its directory " + directory + " can be written by group or others "
            + "without the sticky bit (mode " + Integer.toOctalString(mode & MODE_BITS)
            + "); restrict it to 0700, 0750 or 0755");
      }
      if ((Integer) unix.get("uid") == SUPERUSER_UID) {
        return;
      }
      owner = (UserPrincipal) unix.get("owner");
    } else {
      PosixFileAttributes attributes =
          Files.readAttributes(directory, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      if (attributes.permissions().contains(PosixFilePermission.GROUP_WRITE)
          || attributes.permissions().contains(PosixFilePermission.OTHERS_WRITE)) {
        throw refused("its directory " + directory + " can be written by group or others "
            + "(permissions " + PosixFilePermissions.toString(attributes.permissions())
            + "); restrict it to 0700, 0750 or 0755");
      }
      owner = attributes.owner();
      if (SUPERUSER_NAME.equals(owner.getName())) {
        return;
      }
    }
    Optional<UserPrincipal> self = processUser();
    if (self.isEmpty() || !self.get().equals(owner)) {
      throw refused("its directory " + directory + " belongs neither to the user this process "
          + "runs as nor to the superuser");
    }
  }

  private FileAttribute<?>[] ownerOnly(Set<PosixFilePermission> permissions) {
    return posix
        ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(permissions)}
        : new FileAttribute<?>[0];
  }

  private State read() throws IOException {
    State state = new State();
    if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
      return state;
    }
    BasicFileAttributes checked = requireTrusted();
    if (checked.size() > MAX_FILE_BYTES) {
      throw refused("it is larger than " + MAX_FILE_BYTES + " bytes");
    }
    steps.afterCheck(file);
    ByteBuffer buffer = ByteBuffer.allocate(MAX_FILE_BYTES + 1);
    try (SeekableByteChannel channel = Files.newByteChannel(file,
        Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
      // SC041 (CWE-367): the open file must be the checked one
      BasicFileAttributes opened =
          Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      if (!sameFile(checked, opened)) {
        throw refused("it was replaced while it was being checked");
      }
      int read;
      do {
        read = channel.read(buffer);
      } while (read >= 0 && buffer.hasRemaining());
    }
    if (buffer.position() > MAX_FILE_BYTES) {
      throw refused("it is larger than " + MAX_FILE_BYTES + " bytes");
    }
    if (buffer.position() != checked.size()) {
      throw refused("it was replaced while it was being checked");
    }
    buffer.flip();
    Properties properties = new Properties();
    properties.load(new StringReader(StandardCharsets.UTF_8.decode(buffer).toString()));
    parse(properties, state);
    return state;
  }

  /** Whether {@code opened} is the regular file {@code checked} judged, with the same size. */
  private static boolean sameFile(BasicFileAttributes checked, BasicFileAttributes opened) {
    if (!opened.isRegularFile() || opened.size() != checked.size()) {
      return false;
    }
    return checked.fileKey() == null || checked.fileKey().equals(opened.fileKey());
  }

  /** The file rules; answers the attributes that were judged. */
  private BasicFileAttributes requireTrusted() throws IOException {
    if (!posix) {
      BasicFileAttributes attributes =
          Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      if (!attributes.isRegularFile()) {
        throw refused("it is not a regular file");
      }
      return attributes;
    }
    PosixFileAttributes attributes =
        Files.readAttributes(file, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    if (!attributes.isRegularFile()) {
      throw refused("it is not a regular file");
    }
    EnumSet<PosixFilePermission> excess = EnumSet.copyOf(GROUP_OR_OTHERS);
    excess.retainAll(attributes.permissions());
    if (!excess.isEmpty()) {
      throw refused("it is accessible beyond its owner (permissions "
          + PosixFilePermissions.toString(attributes.permissions()) + ")");
    }
    Optional<UserPrincipal> self = processUser();
    if (self.isEmpty() || !self.get().equals(attributes.owner())) {
      throw refused("it does not belong to the user this process runs as");
    }
    return attributes;
  }

  /**
   * The owner of files this process creates, from a probe file next to the data file. The probe
   * runs once per store instance; the answer is kept. The owner of the lock file would not do:
   * a lock file left by another user would make that user's data file look trusted.
   */
  private Optional<UserPrincipal> processUser() {
    UserPrincipal known = processUser;
    if (known != null) {
      return Optional.of(known);
    }
    Path probe = null;
    try {
      probe = Files.createTempFile(file.getParent(), ".emergency-owner-", ".probe",
          ownerOnly(OWNER_RW));
      UserPrincipal owner = Files.getOwner(probe, LinkOption.NOFOLLOW_LINKS);
      processUser = owner;
      return Optional.of(owner);
    } catch (IOException | RuntimeException probeFailed) {
      return Optional.empty();
    } finally {
      if (probe != null) {
        try {
          Files.deleteIfExists(probe);
        } catch (IOException ignored) {
          // best effort - an empty probe file carries nothing
        }
      }
    }
  }

  private IllegalStateException refused(String why) {
    logger().warn("emergency/store-refused: {} is not used because {}", file, why);
    return new IllegalStateException("the emergency access store " + file
        + " is not used because " + why);
  }

  private void write(String content) throws IOException {
    Path directory = file.getParent();
    Path temporary = null;
    FileChannel created = null;
    // SC041 (CWE-59): a random name, created new and never through a link; written through the
    // very channel that created it
    for (int attempt = 1; created == null; attempt++) {
      Path candidate = directory.resolve(TEMPORARY_PREFIX + steps.temporaryName()
          + TEMPORARY_SUFFIX);
      try {
        created = FileChannel.open(candidate, Set.of(StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS), ownerOnly(OWNER_RW));
        temporary = candidate;
      } catch (FileAlreadyExistsException taken) {
        if (attempt >= TEMPORARY_ATTEMPTS) {
          throw taken;
        }
      }
    }
    boolean moved = false;
    try {
      ByteBuffer bytes = StandardCharsets.UTF_8.encode(content);
      long size = bytes.remaining();
      BasicFileAttributes written;
      try (FileChannel channel = created) {
        written = Files.readAttributes(temporary, BasicFileAttributes.class,
            LinkOption.NOFOLLOW_LINKS);
        while (bytes.hasRemaining()) {
          channel.write(bytes);
        }
        channel.force(true);
      }
      // SC041: only the file written here is moved into place
      if (!isWritten(temporary, written, size)) {
        throw refused("its temporary file " + temporary + " was replaced while it was written");
      }
      try {
        steps.moveAtomically(temporary, file);
      } catch (AtomicMoveNotSupportedException notAtomic) {
        // no fallback to a plain move: a crash during one could leave no file at all (RF13)
        logger().warn("emergency/store-not-atomic: {} is not written because its file system "
            + "cannot replace it by an atomic move", file);
        throw notAtomic;
      }
      moved = true;
      if (!isWritten(file, written, size)) {
        // the move installed another entry than the file written here: never report success
        throw refused("it was replaced while it was written");
      }
      if (posix) {
        // the move is in the directory entry: without this a crash can bring the old file back
        steps.syncDirectory(file.getParent());
      }
    } finally {
      if (!moved) {
        // the write failed already: the clean-up must not hide why
        try {
          Files.deleteIfExists(temporary);
        } catch (IOException cleanUpFailure) {
          logger().warn("emergency/store-cleanup-failed: {} could not be removed: {}", temporary,
              cleanUpFailure.getClass().getName());
        }
      }
    }
  }

  /**
   * Whether {@code path} is the regular file whose attributes were taken when it was created,
   * now of {@code size} bytes; without a file key the type and the size decide.
   */
  private static boolean isWritten(Path path, BasicFileAttributes written, long size)
      throws IOException {
    BasicFileAttributes now;
    try {
      now = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    } catch (NoSuchFileException gone) {
      return false;
    }
    if (!now.isRegularFile() || now.size() != size) {
      return false;
    }
    return written.fileKey() == null || written.fileKey().equals(now.fileKey());
  }

  /** A random part of a temporary file name, 128 bits in base64url. */
  private static String randomName() {
    byte[] random = new byte[TEMPORARY_NAME_BYTES];
    RANDOM.nextBytes(random);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(random);
  }

  /**
   * The file-system steps that decide whether a write is atomic and durable. The production
   * steps are {@link #SYSTEM}; a test watches them or stands in for a file system that refuses
   * atomic moves.
   */
  interface FileSteps {

    /** The steps of the file system the path belongs to. */
    FileSteps SYSTEM = new FileSteps() {
      @Override
      public void moveAtomically(Path source, Path target) throws IOException {
        Files.move(source, target, StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING);
      }

      @Override
      public void syncDirectory(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
          channel.force(true);
        }
      }
    };

    /**
     * The random part of the name of a temporary file; a test answers a name it prepared.
     *
     * @return the name part, without prefix and suffix
     */
    default String temporaryName() {
      return randomName();
    }

    /**
     * Runs between the check of the data file and its opening for the read; nothing in
     * production. A test swaps the file here to show that the read is bound to the checked one.
     *
     * @param file the checked data file
     * @throws IOException when the step fails
     */
    default void afterCheck(Path file) throws IOException {
    }

    /**
     * Replaces {@code target} by {@code source} in one atomic step.
     *
     * @throws java.nio.file.AtomicMoveNotSupportedException when the file system cannot
     * @throws IOException                                   when the move fails
     */
    void moveAtomically(Path source, Path target) throws IOException;

    /**
     * Forces the entries of {@code directory} to the device.
     *
     * @throws IOException when the directory cannot be opened or forced
     */
    void syncDirectory(Path directory) throws IOException;
  }

  // ---------------------------------------------------------------------------------------
  // format

  private static String counterKey(TenantId tenant, String host) {
    return encode(tenant.value()) + "." + encode(host);
  }

  private static String encode(String value) {
    return Base64.getUrlEncoder().withoutPadding()
        .encodeToString(value.getBytes(StandardCharsets.UTF_8));
  }

  private static String decode(String value) {
    return new String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8);
  }

  private static String render(State state) {
    Map<String, String> lines = new LinkedHashMap<>();
    lines.put(FORMAT_KEY, FORMAT_VERSION);
    state.puks.forEach((tenant, puk) -> {
      String prefix = PUK_PREFIX + encode(tenant) + FIELD_SEPARATOR;
      lines.put(prefix + HASH_FIELD, puk.pukHash());
      lines.put(prefix + ISSUED_AT_FIELD, puk.issuedAt().toString());
      lines.put(prefix + GENERATION_FIELD, Integer.toString(puk.generation()));
    });
    state.counters.forEach((key, counter) -> {
      String prefix = COUNTER_PREFIX + key + FIELD_SEPARATOR;
      lines.put(prefix + WINDOW_START_FIELD, counter.windowStart().toString());
      lines.put(prefix + ATTEMPTS_FIELD, Integer.toString(counter.attemptsInWindow()));
      lines.put(prefix + FAILURES_FIELD, Integer.toString(counter.consecutiveFailures()));
      lines.put(prefix + LOCKED_UNTIL_FIELD,
          counter.lockedUntil().map(Instant::toString).orElse(""));
    });
    StringWriter out = new StringWriter();
    lines.forEach((name, value) -> out.append(escape(name)).append('=').append(escape(value))
        .append('\n'));
    return out.toString();
  }

  /** Escapes like {@link Properties#store}, without its time stamp comment. */
  private static String escape(String value) {
    StringBuilder escaped = new StringBuilder(value.length());
    for (char c : value.toCharArray()) {
      switch (c) {
        case '\\', '=', ':', '#', '!', ' ' -> escaped.append('\\').append(c);
        default -> {
          if (c < 0x20 || c > 0x7e) {
            escaped.append(String.format("\\u%04x", (int) c));
          } else {
            escaped.append(c);
          }
        }
      }
    }
    return escaped.toString();
  }

  private void parse(Properties properties, State state) {
    if (!FORMAT_VERSION.equals(properties.getProperty(FORMAT_KEY))) {
      throw refused("it is not of format " + FORMAT_VERSION);
    }
    try {
      for (String name : properties.stringPropertyNames()) {
        if (name.startsWith(PUK_PREFIX) && name.endsWith(FIELD_SEPARATOR + HASH_FIELD)) {
          String encodedTenant = name.substring(PUK_PREFIX.length(),
              name.length() - (FIELD_SEPARATOR + HASH_FIELD).length());
          String prefix = PUK_PREFIX + encodedTenant + FIELD_SEPARATOR;
          TenantId tenant = TenantId.of(decode(encodedTenant));
          state.puks.put(tenant.value(), new EmergencyPukRecord(tenant,
              properties.getProperty(name),
              Instant.parse(required(properties, prefix + ISSUED_AT_FIELD)),
              Integer.parseInt(required(properties, prefix + GENERATION_FIELD))));
        } else if (name.startsWith(COUNTER_PREFIX)
            && name.endsWith(FIELD_SEPARATOR + WINDOW_START_FIELD)) {
          String key = name.substring(COUNTER_PREFIX.length(),
              name.length() - (FIELD_SEPARATOR + WINDOW_START_FIELD).length());
          String[] parts = key.split("\\.", -1);
          if (parts.length != 2) {
            throw new IllegalArgumentException("counter key");
          }
          String prefix = COUNTER_PREFIX + key + FIELD_SEPARATOR;
          String lockedUntil = required(properties, prefix + LOCKED_UNTIL_FIELD);
          state.counters.put(key, new EmergencyAttemptCounter(TenantId.of(decode(parts[0])),
              decode(parts[1]), Instant.parse(properties.getProperty(name)),
              Integer.parseInt(required(properties, prefix + ATTEMPTS_FIELD)),
              Integer.parseInt(required(properties, prefix + FAILURES_FIELD)),
              lockedUntil.isEmpty() ? Optional.empty() : Optional.of(Instant.parse(lockedUntil))));
        }
      }
    } catch (IllegalArgumentException | DateTimeParseException unreadable) {
      throw refused("it holds an unreadable entry");
    }
    if (state.counters.size() > MAX_COUNTERS) {
      throw refused("it holds more than " + MAX_COUNTERS + " counters");
    }
  }

  private static String required(Properties properties, String name) {
    String value = properties.getProperty(name);
    if (value == null) {
      throw new IllegalArgumentException("missing " + name);
    }
    return value;
  }
}
