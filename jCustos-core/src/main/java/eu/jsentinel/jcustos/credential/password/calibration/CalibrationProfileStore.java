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
package eu.jsentinel.jcustos.credential.password.calibration;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemException;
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
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;

/**
 * Dependency-free file-based load/save of {@link CalibrationProfile}.
 *
 * <p>Profiles are written as Java {@link Properties} (UTF-8) with a
 * stable key ordering so the resulting file diffs cleanly across runs.
 * Parameter map entries are keyed as {@code param.<name>}; the
 * remaining metadata uses fixed top-level keys. Keys and values are
 * escaped as {@link Properties#store(java.io.Writer, String)} escapes
 * them, so every profile survives the round trip unchanged.</p>
 *
 * <p>Calibration is explicit: this store loads what the operator
 * persisted, it never recalibrates (CWE-754 / CWE-693).</p>
 *
 * <p><strong>File rules (SC036, CWE-59, CWE-377, CWE-732, since
 * 00.87.00).</strong> {@link #save} writes a temporary file with a random
 * name and owner-only permissions next to the profile, forces it to the
 * device and moves it over the profile in one atomic step; missing parent
 * directories are created owner-only. The temporary file is created new
 * without following a link ({@code CREATE_NEW, NOFOLLOW_LINKS}) and written
 * through the very channel that created it, never opened again by its name;
 * its identity ({@code fileKey}) and size are compared with the written file
 * before and after the move. Should another entry - a symbolic link swapped
 * in by another account - stand at its name or at the profile path
 * afterwards, {@link #save} is refused instead of reporting success, and
 * the file the link points to is never written (RF06). A symbolic link or
 * another non-regular entry at the profile path is refused. {@link #load} reads the
 * profile only when nobody but the user the process runs as can have
 * written it: the entry is judged without following a symbolic link, it
 * must be a regular file with a single name (where the filesystem reports
 * the link count), on POSIX it must belong to the process user and must not
 * be writable by group or others - reading may stay open, the profile is no
 * secret - it is opened without following a link, its identity and size are
 * compared with the checked ones, and at most {@value #MAX_PROFILE_BYTES}
 * bytes are read. Every {@code param.*} value must be an integer. These are
 * the rules {@code PepperSourceFiles} applies to pepper key files, repeated
 * here (decision SC036-D1) with the read permission left open. On a
 * filesystem without POSIX attributes owner and permissions cannot be
 * checked (JS-SEC-016): that is logged, and the symbolic-link and identity
 * checks still apply. A refused file ends in an
 * {@link IllegalStateException} whose message starts with
 * {@value #REFUSED_CODE}, never in substituted values.</p>
 *
 * <p><strong>Limit: the parent directory is not judged.</strong> Unlike the
 * key-directory mode of {@code PepperSourceFiles}, {@link #load} does not
 * check the directory that holds the profile, and the identity comparison
 * after the open reads the attributes by path, not from the open channel.
 * In a directory that group or others may write and that has no sticky bit,
 * another account that wins a tight race twice - swapping the file before
 * the open and back before the comparison - can have a foreign file read.
 * The single-file mode of {@code PepperSourceFiles} shares this limit.
 * {@link #save} does not judge the directory either: there another account
 * can still delete or replace the profile and its temporary file, which
 * makes the save fail or puts its own file in place - one that
 * {@link #load} then refuses unless it belongs to the process user - but it
 * cannot have a file of the process user overwritten. Keep the profile in a
 * directory only the process user can write.</p>
 *
 * <p>Up to and including 00.86.00 {@link #save} wrote through the fixed name
 * {@code <profile>.tmp} with a writer that followed a symbolic link there:
 * a link planted by another account in a writable directory had its target
 * overwritten with the profile, and the link itself was then moved to the
 * profile path. {@link #load} read any file, a world-writable one
 * included, and values with a line break or {@code \}, {@code =} or
 * {@code :} in a name did not survive the round trip.</p>
 *
 * <p>The store does not judge the parameters it loads: check them with
 * {@link CalibrationProfile#requireWithin(Map, Map)} against the bounds of
 * the provider before they become the defaults of a policy.</p>
 */
public final class CalibrationProfileStore {

  /**
   * Starts the message of every refusal of a profile file or path: {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String REFUSED_CODE = "calibration/profile-refused";

  /**
   * The largest profile file {@link #load} reads, in bytes: {@value}.
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_PROFILE_BYTES = 16 * 1024;

  private static final String KEY_ALGORITHM = "algorithm";
  private static final String KEY_PROVIDER_ID = "providerId";
  private static final String KEY_TARGET_MILLIS = "targetMillis";
  private static final String KEY_MEASURED_MILLIS = "measuredMillis";
  private static final String KEY_CALIBRATED_AT = "calibratedAt";
  private static final String PARAM_PREFIX = "param.";
  private static final String HEADER = "# CalibrationProfile (Phase 1a/1b)";
  private static final String TEMPORARY_SUFFIX = ".tmp";
  private static final String POSIX_VIEW = "posix";
  private static final String UNIX_VIEW = "unix";
  private static final String OWNER_ONLY_FILE = "rw-------";
  private static final String OWNER_ONLY_DIRECTORY = "rwx------";
  private static final int TEMPORARY_ATTEMPTS = 8;
  private static final int TEMPORARY_NAME_BYTES = 16;
  private static final SecureRandom RANDOM = new SecureRandom();

  private final FileSteps steps;

  public CalibrationProfileStore() {
    this(FileSteps.SYSTEM);
  }

  /** A store whose file-system steps a test watches or races against. */
  CalibrationProfileStore(FileSteps steps) {
    this.steps = Objects.requireNonNull(steps, "steps");
  }

  /**
   * Serialises the profile to the given path. An existing file is replaced
   * in one atomic {@link Files#move move} of a freshly written, owner-only
   * temporary file with a random name in the same directory; a filesystem
   * that cannot move atomically is refused, there is no non-atomic
   * fallback. Missing parent directories are created owner-only on POSIX.
   *
   * @param profile the profile; non-null
   * @param path    the profile file; non-null
   * @throws IllegalStateException    when {@code path} is a symbolic link or no
   *                                  regular file, or when the temporary file
   *                                  or the profile was replaced while it was
   *                                  written (message starts with
   *                                  {@value #REFUSED_CODE})
   * @throws IllegalArgumentException when a parameter value is no integer
   * @throws UncheckedIOException     when the file cannot be written
   */
  public void save(CalibrationProfile profile, Path path) {
    Objects.requireNonNull(profile, "profile");
    Objects.requireNonNull(path, "path");

    // Sort keys for deterministic output.
    Map<String, String> sorted = new TreeMap<>();
    sorted.put(KEY_ALGORITHM, profile.algorithm());
    sorted.put(KEY_PROVIDER_ID, profile.providerId());
    sorted.put(KEY_TARGET_MILLIS, Long.toString(profile.targetMillis()));
    sorted.put(KEY_MEASURED_MILLIS, Long.toString(profile.measuredMillis()));
    sorted.put(KEY_CALIBRATED_AT, profile.calibratedAt().toString());
    for (Map.Entry<String, String> e : profile.parameters().entrySet()) {
      sorted.put(PARAM_PREFIX + e.getKey(), e.getValue());
    }
    Properties parameterCheck = new Properties();
    parameterCheck.putAll(sorted);
    for (String key : sorted.keySet()) {
      if (key.startsWith(PARAM_PREFIX)) {
        // SC036: what load would refuse is not written
        requireLong(parameterCheck, key);
      }
    }
    StringBuilder content = new StringBuilder(HEADER).append('\n');
    for (Map.Entry<String, String> e : sorted.entrySet()) {
      content.append(escapedLine(e.getKey(), e.getValue())).append('\n');
    }

    Path target = path.toAbsolutePath();
    Path parent = target.getParent();
    boolean posix = supports(target, POSIX_VIEW);
    try {
      if (parent != null) {
        if (posix) {
          Files.createDirectories(parent, PosixFilePermissions.asFileAttribute(
              PosixFilePermissions.fromString(OWNER_ONLY_DIRECTORY)));
        } else {
          Files.createDirectories(parent);
        }
      }
      requireNoLinkAt(target);
      write(content.toString(), target, parent, posix);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /**
   * Deserialises a profile from the given path under the file rules of the
   * class comment. Throws if the file is missing, refused or malformed;
   * never silently substitutes defaults.
   *
   * @param path the profile file; non-null
   * @return the profile; its parameters are not judged - see
   *         {@link CalibrationProfile#requireWithin(Map, Map)}
   * @throws UncheckedIOException     when the file does not exist
   * @throws IllegalStateException    when the file is refused (message starts
   *                                  with {@value #REFUSED_CODE})
   * @throws IllegalArgumentException when a required property is missing or
   *                                  malformed, or a parameter is no integer
   */
  public CalibrationProfile load(Path path) {
    Objects.requireNonNull(path, "path");
    Properties properties = new Properties();
    String text = decode(readTrusted(path.toAbsolutePath()), path);
    try {
      properties.load(new StringReader(text));
    } catch (IOException | IllegalArgumentException e) {
      throw new IllegalArgumentException("malformed calibration profile: " + path);
    }

    String algorithm = requireString(properties, KEY_ALGORITHM);
    String providerId = requireString(properties, KEY_PROVIDER_ID);
    long targetMillis = requireLong(properties, KEY_TARGET_MILLIS);
    long measuredMillis = requireLong(properties, KEY_MEASURED_MILLIS);
    String calibratedAtRaw = requireString(properties, KEY_CALIBRATED_AT);
    Instant calibratedAt;
    try {
      calibratedAt = Instant.parse(calibratedAtRaw);
    } catch (DateTimeParseException dpe) {
      throw new IllegalArgumentException(
          "malformed calibratedAt: " + KEY_CALIBRATED_AT);
    }

    Map<String, String> parameters = new LinkedHashMap<>();
    for (String key : properties.stringPropertyNames()) {
      if (key.startsWith(PARAM_PREFIX)) {
        // SC036: every shipped provider takes integer parameters only
        requireLong(properties, key);
        parameters.put(
            key.substring(PARAM_PREFIX.length()),
            properties.getProperty(key));
      }
    }
    return new CalibrationProfile(algorithm, providerId, parameters,
        targetMillis, measuredMillis, calibratedAt);
  }

  // ---------------------------------------------------------------------------------------
  // save

  /** One {@code key=value} line, escaped as {@link Properties#store} escapes it. */
  private static String escapedLine(String key, String value) {
    Properties single = new Properties();
    single.setProperty(key, value);
    StringWriter out = new StringWriter();
    try {
      single.store(out, null);
    } catch (IOException cannotHappen) {
      throw new UncheckedIOException(cannotHappen);
    }
    // store writes a date comment first; escaping keeps the entry on one line and keeps it
    // from starting with '#' or '!'
    return out.toString().lines()
        .filter(line -> !line.startsWith("#"))
        .findFirst()
        .orElseThrow(() -> new IllegalStateException("Properties.store wrote no entry"));
  }

  private static void requireNoLinkAt(Path target) throws IOException {
    BasicFileAttributes existing;
    try {
      existing = Files.readAttributes(target, BasicFileAttributes.class,
          LinkOption.NOFOLLOW_LINKS);
    } catch (NoSuchFileException absent) {
      return;
    }
    if (existing.isSymbolicLink()) {
      throw new IllegalStateException(REFUSED_CODE + ": " + target + " is a symbolic link;"
          + " remove it or save the profile to the file it points to");
    }
    if (!existing.isRegularFile()) {
      throw new IllegalStateException(REFUSED_CODE + ": " + target + " is not a regular file");
    }
  }

  private void write(String content, Path target, Path parent, boolean posix)
      throws IOException {
    if (parent == null) {
      throw new IllegalStateException(REFUSED_CODE + ": " + target + " has no parent directory");
    }
    FileAttribute<?>[] ownerOnly = posix
        ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString(OWNER_ONLY_FILE))}
        : new FileAttribute<?>[0];
    Path temporary = null;
    FileChannel created = null;
    // RF06 (SC036, CWE-59, CWE-377): a random name, created new and never through a link, and
    // written through the very channel that created it - never opened again by its name
    for (int attempt = 1; created == null; attempt++) {
      Path candidate = parent.resolve("." + target.getFileName() + "." + randomName()
          + TEMPORARY_SUFFIX);
      try {
        created = FileChannel.open(candidate, Set.of(StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS), ownerOnly);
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
        steps.afterCreate(temporary);
        while (bytes.hasRemaining()) {
          channel.write(bytes);
        }
        channel.force(true);
      }
      // RF06: only the file written here is moved into place
      if (!isWritten(temporary, written, size)) {
        throw replaced(target, "its temporary file " + temporary + " was replaced while it was"
            + " written");
      }
      try {
        steps.moveAtomically(temporary, target);
      } catch (AtomicMoveNotSupportedException notAtomic) {
        // no fallback to a plain move: a crash during one could leave no profile at all
        HasLogger.staticLogger().warn("{}: {} is not written because its file system cannot"
            + " replace it by an atomic move", REFUSED_CODE, target);
        throw notAtomic;
      }
      moved = true;
      if (!isWritten(target, written, size)) {
        // the move installed another entry than the file written here: never report success
        throw replaced(target, "it was replaced while it was written");
      }
      if (posix) {
        // the move is in the directory entry: without this a crash can bring the old file back
        try (FileChannel directory = FileChannel.open(parent, StandardOpenOption.READ)) {
          directory.force(true);
        }
      }
    } finally {
      if (!moved) {
        // deleteIfExists removes a link swapped in at the name, never the file it points to
        try {
          Files.deleteIfExists(temporary);
        } catch (IOException cleanUpFailure) {
          HasLogger.staticLogger().warn("calibration/profile-cleanup-failed: {} could not be"
              + " removed: {}", temporary, cleanUpFailure.getClass().getName());
        }
      }
    }
  }

  private static IllegalStateException replaced(Path target, String why) {
    HasLogger.staticLogger().warn("{}: {} is not saved because {}; another account may write"
        + " its directory", REFUSED_CODE, target, why);
    return new IllegalStateException(REFUSED_CODE + ": " + target + " is not saved because "
        + why);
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
    if (!written.isRegularFile() || !now.isRegularFile() || now.size() != size) {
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

  // ---------------------------------------------------------------------------------------
  // load

  /** Reads {@code file} under the rules of the class comment; the caller owns the array. */
  private static byte[] readTrusted(Path file) {
    BasicFileAttributes checked = check(file);
    ByteBuffer buffer = ByteBuffer.allocate(MAX_PROFILE_BYTES + 1);
    try (SeekableByteChannel channel = Files.newByteChannel(file,
        Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
      BasicFileAttributes opened = Files.readAttributes(file, BasicFileAttributes.class,
          LinkOption.NOFOLLOW_LINKS);
      if (!opened.isRegularFile()
          || (checked.fileKey() != null && !checked.fileKey().equals(opened.fileKey()))
          || channel.size() != checked.size()) {
        throw new IllegalStateException(REFUSED_CODE + ": " + file
            + " was replaced while it was being checked");
      }
      // read up to one byte beyond the limit, so that an oversized file is noticed
      int read;
      do {
        read = channel.read(buffer);
      } while (read >= 0 && buffer.hasRemaining());
    } catch (FileSystemException linkOrRace) {
      // ELOOP: a symbolic link took the place of the checked file
      throw new IllegalStateException(REFUSED_CODE + ": " + file
          + " could not be opened as the file that was checked ("
          + linkOrRace.getClass().getSimpleName() + ")");
    } catch (IOException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
    if (buffer.position() > MAX_PROFILE_BYTES) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file + " is larger than "
          + MAX_PROFILE_BYTES + " bytes");
    }
    return Arrays.copyOf(buffer.array(), buffer.position());
  }

  /**
   * @return the attributes the check judged
   * @throws IllegalStateException when the file may not be read
   */
  private static BasicFileAttributes check(Path file) {
    boolean posix = supports(file, POSIX_VIEW);
    BasicFileAttributes attributes;
    try {
      // NOFOLLOW_LINKS: judge the entry at the path itself; a link is refused wherever it points
      attributes = posix
          ? Files.readAttributes(file, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
          : Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    } catch (IOException missingOrUnreadable) {
      throw new UncheckedIOException(missingOrUnreadable);
    }
    if (attributes.isSymbolicLink()) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file + " is a symbolic link;"
          + " configure the file it points to");
    }
    if (!attributes.isRegularFile()) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file + " is not a regular file");
    }
    requireSingleName(file, attributes);
    if (!posix) {
      HasLogger.staticLogger().warn("{}: owner and permissions of {} cannot be checked on a"
          + " filesystem without POSIX attributes; make sure only the process user can write"
          + " the file (JS-SEC-016)", REFUSED_CODE, file);
      return attributes;
    }
    PosixFileAttributes posixAttributes = (PosixFileAttributes) attributes;
    Set<PosixFilePermission> permissions = posixAttributes.permissions();
    if (permissions.contains(PosixFilePermission.GROUP_WRITE)
        || permissions.contains(PosixFilePermission.OTHERS_WRITE)) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file + " is writable beyond its"
          + " owner (permissions " + PosixFilePermissions.toString(permissions)
          + "); restrict it to 0600 or 0644");
    }
    Result<UserPrincipal, String> self = processUser(file);
    if (self.isFailure()) {
      throw new IllegalStateException(REFUSED_CODE + ": the user this process runs as cannot"
          + " be determined (" + self.fold(principal -> "", reason -> reason) + "), so the"
          + " owner of " + file + " cannot be checked; it is refused");
    }
    if (!self.getOrThrow().equals(posixAttributes.owner())) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file + " belongs to '"
          + posixAttributes.owner().getName() + "', not to the user this process runs as");
    }
    return attributes;
  }

  /** Refuses a profile with more than one name where the filesystem reports the link count. */
  private static void requireSingleName(Path file, BasicFileAttributes checked) {
    if (!supports(file, UNIX_VIEW)) {
      return;
    }
    Map<String, Object> unix;
    try {
      unix = Files.readAttributes(file, "unix:nlink,fileKey", LinkOption.NOFOLLOW_LINKS);
    } catch (IOException | RuntimeException unreadable) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file + " cannot be read ("
          + unreadable.getClass().getSimpleName() + ")");
    }
    if (checked.fileKey() != null && !checked.fileKey().equals(unix.get("fileKey"))) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file
          + " was replaced while it was being checked");
    }
    int names = (Integer) unix.get("nlink");
    if (names > 1) {
      throw new IllegalStateException(REFUSED_CODE + ": " + file + " has " + names
          + " names (hard links); whoever can reach another of them can change the profile");
    }
  }

  /**
   * The principal files created by this process belong to: resolved from {@code user.name};
   * where that name has no entry in the user database (a container under an arbitrary uid),
   * the owner of a probe file in the temporary directory.
   */
  private static Result<UserPrincipal, String> processUser(Path file) {
    String lookupFailure;
    try {
      return Result.success(file.getFileSystem().getUserPrincipalLookupService()
          .lookupPrincipalByName(System.getProperty("user.name")));
    } catch (IOException | RuntimeException lookupFailed) {
      lookupFailure = lookupFailed.getClass().getSimpleName();
    }
    Path probe = null;
    try {
      probe = Files.createTempFile(".calibration-owner-", ".probe",
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(OWNER_ONLY_FILE)));
      return Result.success(Files.getOwner(probe, LinkOption.NOFOLLOW_LINKS));
    } catch (IOException | RuntimeException probeFailed) {
      return Result.failure("the lookup of user.name failed with " + lookupFailure
          + ", the probe file in the temporary directory with "
          + probeFailed.getClass().getSimpleName());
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

  private static String decode(byte[] bytes, Path path) {
    try {
      return StandardCharsets.UTF_8.newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(bytes))
          .toString();
    } catch (CharacterCodingException notUtf8) {
      throw new IllegalArgumentException("calibration profile is not valid UTF-8: " + path);
    }
  }

  private static boolean supports(Path path, String view) {
    return path.getFileSystem().supportedFileAttributeViews().contains(view);
  }

  private static String requireString(Properties p, String key) {
    String v = p.getProperty(key);
    if (v == null || v.isBlank()) {
      throw new IllegalArgumentException(
          "missing calibration property: " + key);
    }
    return v;
  }

  private static long requireLong(Properties p, String key) {
    String v = requireString(p, key);
    try {
      return Long.parseLong(v);
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException(
          "calibration property is not a long: " + key);
    }
  }

  /**
   * The file-system steps of {@link #save} that a test races against. The production steps are
   * {@link #SYSTEM}.
   */
  interface FileSteps {

    /** The steps of the file system the path belongs to. */
    FileSteps SYSTEM = new FileSteps() {
    };

    /**
     * Runs between the creation of the temporary file and the first write to it; nothing in
     * production. A test swaps the file for a symbolic link here to show that the write stays
     * bound to the file that was created.
     *
     * @param temporary the temporary file just created
     * @throws IOException when the step fails
     */
    default void afterCreate(Path temporary) throws IOException {
    }

    /**
     * Replaces {@code target} by {@code source} in one atomic step.
     *
     * @throws AtomicMoveNotSupportedException when the file system cannot
     * @throws IOException                     when the move fails
     */
    default void moveAtomically(Path source, Path target) throws IOException {
      Files.move(source, target, StandardCopyOption.ATOMIC_MOVE,
          StandardCopyOption.REPLACE_EXISTING);
    }
  }
}
