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

import com.svenruppert.dependencies.core.logger.HasLogger;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * File-backed token store for {@link BootstrapMode#PERSISTENT_FILE}.
 * <p>
 * The token survives restarts as long as the file exists. POSIX systems
 * receive {@code rw-------} (0600) permissions on save; on a non-POSIX
 * filesystem owner-only permissions cannot be enforced and a WARN is logged
 * (JS-SEC-016) — place the file in an owner-only directory or prefer
 * {@code TRANSIENT_CONSOLE}.
 * <p>
 * A file found on disk is only adopted when it can have been written by this
 * store (JS-SEC-130, CWE-345, CWE-732): on POSIX it must be a regular file
 * that belongs to the user the process runs as and grants nothing to group
 * or others, and on every platform the token must have the shape
 * {@link BootstrapTokenGenerator} produces. Anything else is reported with a
 * WARN and treated as absent, so start-up generates a fresh token and
 * replaces the file. On a non-POSIX filesystem owner and permissions cannot
 * be checked; the behaviour there is unchanged (JS-SEC-016).
 * <p>
 * The file is opened without following a symbolic link at the configured
 * path, and at most {@value #MAX_TOKEN_FILE_BYTES} bytes are read from it
 * (JS-SEC-130, CWE-367, CWE-59). Until 00.84.00 the check looked at the entry
 * itself but the read followed a link that could have been put in its place in
 * between, and the whole file was read whatever its size.
 * <p>
 * <strong>The directory is the anchor of trust (SL004, CWE-367, CWE-732,
 * since 00.87.00).</strong> Plain NIO cannot ask an open channel which file it
 * belongs to, so the store cannot prove that the file it opened is the file it
 * checked: somebody who may rename entries in the token directory can swap a
 * file of his own in between and swap the real one back before the identity is
 * compared again. The store therefore guarantees a weaker but sufficient
 * property: on POSIX it only reads from, and only writes to, a directory that
 * belongs to the user the process runs as (or to {@code root}) and that grants
 * no write permission to group or others. In such a directory nobody else can
 * swap the file. {@link #load()} treats a token in any other directory as
 * absent and logs {@value #TOKEN_DIR_UNTRUSTED_CODE}; {@link #save(BootstrapToken)}
 * refuses with an {@link IllegalStateException}, and a missing directory is
 * created with {@code rwx------}. Where the configured directory is a
 * symbolic link, the link must belong to the process user or {@code root} and
 * the directory it leads to must pass the same test. After the open, owner,
 * permissions and identity of the entry are checked once more, so a file
 * replaced in between - also one that reuses the inode number - is not read.
 * Until 00.87.00 the directory was never looked at and the second look
 * compared the identity only.
 * <p>
 * The directory test covers the directory of the file only, not the
 * directories above it; keep the whole path private to the process user.
 * <p>
 * Format (intentionally simple, no JSON dependency):
 * <pre>
 * token=XXXX-XXXX-XXXX-XXXX-XXXX
 * createdAt=2026-05-06T09:30:00Z
 * </pre>
 */
public final class FileBootstrapTokenStore implements BootstrapTokenStore, HasLogger {

  private static final EnumSet<PosixFilePermission> OWNER_RW =
      EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

  /** Everything beyond the owner's bits — "wider than 0600" in the sense of JS-SEC-130. */
  private static final EnumSet<PosixFilePermission> GROUP_OR_OTHERS = EnumSet.of(
      PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
      PosixFilePermission.GROUP_EXECUTE,
      PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE,
      PosixFilePermission.OTHERS_EXECUTE);

  /**
   * Largest token file that is read: {@value} bytes. The two lines the store
   * writes need well under a hundred; a larger file was not written by it.
   *
   * @since 00.84.00
   */
  @ExperimentalJCustosApi
  public static final int MAX_TOKEN_FILE_BYTES = 4_096;

  /**
   * Key of the WARN line logged when the token directory may be written by
   * somebody other than the process user (SL004).
   *
   * @since 00.87.00
   */
  @ExperimentalJCustosApi
  public static final String TOKEN_DIR_UNTRUSTED_CODE = "bootstrap/token-dir-untrusted";

  private static final String ROOT_USER = "root";

  private static final Set<PosixFilePermission> GROUP_OR_OTHERS_WRITE = Set.of(
      PosixFilePermission.GROUP_WRITE, PosixFilePermission.OTHERS_WRITE);

  private static final Set<PosixFilePermission> OWNER_ONLY_DIRECTORY =
      Set.copyOf(PosixFilePermissions.fromString("rwx------"));

  private final Path path;
  /** Test seam: runs between the trust check and the read. */
  Runnable afterTrustCheck = () -> { };
  /** Test seam: runs between opening the file and checking it once more (SL004). */
  Runnable afterOpen = () -> { };
  /** SL004: the principal of the process, resolved once. */
  private volatile UserPrincipal processUser;

  public FileBootstrapTokenStore(Path path) {
    this.path = path;
  }

  @Override
  public Optional<BootstrapToken> load() {
    if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return Optional.empty();
    try {
      // SL004 (CWE-367): only a private directory keeps others from swapping the file
      Optional<String> untrustedDirectory = untrustedDirectory();
      if (untrustedDirectory.isPresent()) {
        logger().warn("{}: the directory of {} {}; the token file is ignored and a fresh token is"
            + " required, which cannot be written there either - restrict the directory to the"
            + " user this process runs as", TOKEN_DIR_UNTRUSTED_CODE, path, untrustedDirectory.get());
        return Optional.empty();
      }
      // JS-SEC-130 (CWE-345, CWE-732): the file content becomes the credential
      // for creating the first administrator. Adopt it only when nobody but
      // this process's user can have written or read it.
      BasicFileAttributes checked = trustedOnPosix();
      if (checked == null) {
        return Optional.empty();
      }
      afterTrustCheck.run();
      Optional<String> content = readChecked(checked);
      if (content.isEmpty()) {
        return Optional.empty();
      }
      List<String> lines = content.get().lines().toList();
      String tokenValue = null;
      Instant createdAt = null;
      for (String line : lines) {
        String trimmed = line.trim();
        if (trimmed.startsWith("token=")) {
          tokenValue = trimmed.substring("token=".length()).trim();
        } else if (trimmed.startsWith("createdAt=")) {
          try {
            createdAt = Instant.parse(trimmed.substring("createdAt=".length()).trim());
          } catch (DateTimeParseException ignored) {
            // fall through — corrupt file
          }
        }
      }
      if (tokenValue == null || tokenValue.isBlank() || createdAt == null) {
        return Optional.empty();
      }
      // JS-SEC-130 (CWE-345): a value the generator cannot have produced was
      // not written by save(). The value itself is never logged.
      if (!BootstrapTokenGenerator.isWellFormed(tokenValue)) {
        logger().warn("bootstrap/token-file-rejected: {} does not contain a token in the "
            + "generator's format; the file is ignored and a fresh token is required", path);
        return Optional.empty();
      }
      return Optional.of(new BootstrapToken(tokenValue, createdAt));
    } catch (IOException e) {
      return Optional.empty();
    }
  }

  /**
   * JS-SEC-130 (CWE-367, CWE-59): reads the file the trust check judged. The
   * channel is opened without following a symbolic link; afterwards the entry
   * is judged once more - on POSIX owner and permissions as well as its
   * identity (SL004) - so a file swapped in after the check is not read, also
   * one that reuses the inode number of the checked file. A file larger than
   * {@link #MAX_TOKEN_FILE_BYTES} is not read either. That the channel belongs
   * to the entry judged is guaranteed by the private directory, see the class
   * comment.
   *
   * @return the content, or empty when the file is not the one that was checked
   */
  private Optional<String> readChecked(BasicFileAttributes checked) throws IOException {
    ByteBuffer buffer = ByteBuffer.allocate(MAX_TOKEN_FILE_BYTES + 1);
    try (SeekableByteChannel channel = Files.newByteChannel(path,
        Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
      afterOpen.run();
      BasicFileAttributes opened = trustedOnPosix();
      if (opened == null) {
        return Optional.empty();
      }
      if (!opened.isRegularFile()
          || (checked.fileKey() != null && !checked.fileKey().equals(opened.fileKey()))) {
        logger().warn("bootstrap/token-file-rejected: {} was replaced while it was being checked;"
            + " the file is ignored and a fresh token is required", path);
        return Optional.empty();
      }
      // read up to one byte beyond the limit, so that an oversized file is noticed
      int read;
      do {
        read = channel.read(buffer);
      } while (read >= 0 && buffer.hasRemaining());
    } catch (FileSystemException linkOrRace) {
      // ELOOP: a symbolic link took the place of the checked file
      logger().warn("bootstrap/token-file-rejected: {} could not be opened as the file that was"
          + " checked ({}); the file is ignored and a fresh token is required", path,
          linkOrRace.getClass().getSimpleName());
      return Optional.empty();
    }
    if (buffer.position() > MAX_TOKEN_FILE_BYTES) {
      logger().warn("bootstrap/token-file-rejected: {} is larger than {} bytes; the file is"
          + " ignored and a fresh token is required", path, MAX_TOKEN_FILE_BYTES);
      return Optional.empty();
    }
    buffer.flip();
    return Optional.of(StandardCharsets.UTF_8.decode(buffer).toString());
  }

  /**
   * JS-SEC-130: owner and permission check for a token file found on disk.
   *
   * @return the attributes the check judged when the file may be read — it
   *     passed the check, or the filesystem has no POSIX attributes (JS-SEC-016:
   *     nothing to check); {@code null} when it may not
   */
  private BasicFileAttributes trustedOnPosix() throws IOException {
    if (!path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
      return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }
    // NOFOLLOW_LINKS: judge the entry at the configured path itself. A symbolic
    // link there is not a file this store wrote, wherever it points.
    PosixFileAttributes attributes =
        Files.readAttributes(path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    if (!attributes.isRegularFile()) {
      logger().warn("bootstrap/token-file-rejected: {} is not a regular file; the file "
          + "is ignored and a fresh token is required", path);
      return null;
    }
    EnumSet<PosixFilePermission> excess = EnumSet.copyOf(GROUP_OR_OTHERS);
    excess.retainAll(attributes.permissions());
    if (!excess.isEmpty()) {
      logger().warn("bootstrap/token-file-rejected: {} is accessible beyond its owner "
          + "(permissions {}); the file is ignored and a fresh token is required",
          path, PosixFilePermissions.toString(attributes.permissions()));
      return null;
    }
    Optional<UserPrincipal> self = processUser();
    if (self.isEmpty() || !self.get().equals(attributes.owner())) {
      logger().warn("bootstrap/token-file-rejected: {} belongs to '{}', not to the user "
          + "this process runs as; the file is ignored and a fresh token is required",
          path, attributes.owner().getName());
      return null;
    }
    return attributes;
  }

  /**
   * The principal files created by this process belong to. Resolved from
   * {@code user.name}; where that name has no entry in the user database (a
   * container running under an arbitrary uid), the owner of a probe file
   * created next to the token file is used instead.
   * <p>
   * Since SL004 the first principal resolved is kept for the lifetime of the
   * store, so a wrong result of the probe would stick until the store is
   * rebuilt. The probe only runs where {@code user.name} cannot be looked up,
   * and the directory test rejects a group- or world-writable directory before
   * the owner is compared, so nobody else can influence the probe file.
   *
   * @return the principal, or empty when it cannot be determined — the caller
   *     then rejects the token file
   */
  private Optional<UserPrincipal> processUser() {
    UserPrincipal cached = processUser;
    if (cached != null) {
      return Optional.of(cached);
    }
    Optional<UserPrincipal> resolved = resolveProcessUser();
    // SL004: resolved once per store, not on every load() (and without a probe file each time)
    resolved.ifPresent(principal -> processUser = principal);
    return resolved;
  }

  private Optional<UserPrincipal> resolveProcessUser() {
    try {
      return Optional.of(path.getFileSystem().getUserPrincipalLookupService()
          .lookupPrincipalByName(System.getProperty("user.name")));
    } catch (IOException | RuntimeException lookupFailed) {
      // fall through to the probe
    }
    Path parent = path.toAbsolutePath().getParent();
    if (parent == null) {
      return Optional.empty();
    }
    Path probe = null;
    try {
      probe = Files.createTempFile(parent, ".bootstrap-owner-", ".probe",
          PosixFilePermissions.asFileAttribute(OWNER_RW));
      return Optional.of(Files.getOwner(probe, LinkOption.NOFOLLOW_LINKS));
    } catch (IOException | RuntimeException probeFailed) {
      return Optional.empty();
    } finally {
      if (probe != null) {
        try {
          Files.deleteIfExists(probe);
        } catch (IOException ignored) {
          // best effort — an empty probe file carries nothing
        }
      }
    }
  }

  /**
   * SL004: judges the directory that holds the token file.
   *
   * @return why the directory is not private to the process user, or empty when
   *     it is - or when the filesystem has no POSIX attributes or the path has no
   *     parent
   */
  private Optional<String> untrustedDirectory() throws IOException {
    if (!path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
      return Optional.empty();
    }
    Path parent = path.toAbsolutePath().getParent();
    if (parent == null) {
      return Optional.empty();
    }
    PosixFileAttributes entry =
        Files.readAttributes(parent, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    if (entry.isSymbolicLink() && !ownedByProcessUserOrRoot(entry.owner())) {
      return Optional.of("is a symbolic link that belongs to '" + entry.owner().getName() + "'");
    }
    PosixFileAttributes directory = entry.isSymbolicLink()
        ? Files.readAttributes(parent, PosixFileAttributes.class)
        : entry;
    if (!directory.isDirectory()) {
      return Optional.of("is not a directory");
    }
    EnumSet<PosixFilePermission> writableByOthers = EnumSet.copyOf(GROUP_OR_OTHERS_WRITE);
    writableByOthers.retainAll(directory.permissions());
    if (!writableByOthers.isEmpty()) {
      return Optional.of("may be written by group or others (permissions "
          + PosixFilePermissions.toString(directory.permissions()) + ")");
    }
    if (!ownedByProcessUserOrRoot(directory.owner())) {
      return Optional.of("belongs to '" + directory.owner().getName()
          + "', not to the user this process runs as");
    }
    return Optional.empty();
  }

  private boolean ownedByProcessUserOrRoot(UserPrincipal owner) {
    if (ROOT_USER.equals(owner.getName())) {
      return true;
    }
    Optional<UserPrincipal> self = processUser();
    return self.isPresent() && self.get().equals(owner);
  }

  /**
   * Writes the token. On POSIX the directory is created with {@code rwx------}
   * when it is missing; an existing directory that is not private to the
   * process user is refused (SL004).
   *
   * @param token the token to store
   * @throws IllegalStateException when the file cannot be written, or the
   *                               directory may be written by somebody other
   *                               than the process user
   */
  @Override
  public void save(BootstrapToken token) {
    try {
      Path parent = path.toAbsolutePath().getParent();
      boolean posix = path.getFileSystem().supportedFileAttributeViews().contains("posix");
      if (parent != null && !Files.exists(parent)) {
        // SL004: a directory created here is private from the start
        if (posix) {
          Files.createDirectories(parent, PosixFilePermissions.asFileAttribute(OWNER_ONLY_DIRECTORY));
        } else {
          Files.createDirectories(parent);
        }
      }
      Optional<String> untrustedDirectory = untrustedDirectory();
      if (untrustedDirectory.isPresent()) {
        throw new IllegalStateException("Refusing to write the bootstrap token: the directory of "
            + path + " " + untrustedDirectory.get() + " (" + TOKEN_DIR_UNTRUSTED_CODE
            + "); restrict it to the user this process runs as or move the token file");
      }
      // Create the file atomically with restrictive permissions so it never
      // exists with default umask permissions, even briefly.
      Files.deleteIfExists(path);
      FileAttribute<?>[] attrs = posix
          ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(OWNER_RW)}
          : new FileAttribute<?>[0];
      String content =
          "token=" + token.value() + System.lineSeparator()
              + "createdAt=" + token.createdAt() + System.lineSeparator();
      try (var channel = Files.newByteChannel(path,
          EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
          attrs)) {
        channel.write(StandardCharsets.UTF_8.encode(content));
      }
      if (!posix) {
        // JS-SEC-016 (CWE-256): owner-only permissions could not be enforced on
        // this non-POSIX filesystem. The bootstrap token is a plaintext
        // credential — place the file in an owner-only directory, or prefer
        // TRANSIENT_CONSOLE.
        logger().warn("bootstrap/token-file-permissions: owner-only permissions could "
            + "not be enforced for {} on a non-POSIX filesystem; ensure the containing "
            + "directory restricts access, or use TRANSIENT_CONSOLE", path);
      }
    } catch (IOException e) {
      throw new IllegalStateException("Could not write bootstrap token file", e);
    }
  }

  @Override
  public void invalidate() {
    try {
      Files.deleteIfExists(path);
    } catch (IOException e) {
      throw new IllegalStateException("Could not delete bootstrap token file", e);
    }
  }

  public Path path() {
    return path;
  }
}
