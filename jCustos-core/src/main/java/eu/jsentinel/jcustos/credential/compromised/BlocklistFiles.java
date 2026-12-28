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
package eu.jsentinel.jcustos.credential.compromised;

import com.svenruppert.functional.result.Result;

import java.io.IOException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;

/**
 * Opens an operator-supplied blocklist file under integrity rules (SC044, CWE-732, CWE-59,
 * CWE-367, since 00.87.00). The list is not secret, so group and others may read it; nobody but
 * its owner may change it, nor the directory it lies in. Modelled on {@code PepperSourceFiles};
 * the rules are repeated, not shared (SC044-D1).
 *
 * <ul>
 *   <li><strong>Symbolic links are resolved step by step</strong> instead of being followed
 *       blindly: every directory that holds a link on the way, and the directory of the final
 *       file, is judged by the directory rule; more than {@value #MAX_LINKS} links refuse the
 *       file.</li>
 *   <li><strong>File rule:</strong> a regular file - a FIFO, a device, a socket or a directory is
 *       refused before it is opened, so the start cannot hang - owned by the process user or the
 *       superuser, writable by neither group nor others ({@code 0644} and {@code 0600} pass,
 *       {@code 0664} and {@code 0666} do not).</li>
 *   <li><strong>Directory rule:</strong> owned by the process user or the superuser, writable by
 *       group or others only with the sticky bit. A directory on a read-only file store - a
 *       Kubernetes ConfigMap volume, for instance - is exempt from the mode check.</li>
 *   <li><strong>Hard links</strong> are reported, not refused: write access belongs to the inode,
 *       which only its owner can change, and a second name in the checked directory needs write
 *       access to it.</li>
 *   <li>The file is opened with {@link LinkOption#NOFOLLOW_LINKS} and bound to the checked one by
 *       its identity and size.</li>
 *   <li>Without POSIX attributes owner and mode cannot be read; that is reported, and the other
 *       rules still apply.</li>
 * </ul>
 *
 * <p>Every refusal is an {@link IllegalArgumentException} whose message starts with
 * {@value #ERROR_FILE_REJECTED}, names the path and the rule and never a line of the list.</p>
 */
final class BlocklistFiles {

  /** Error code of a list file that the trust rules refuse; starts the exception message. */
  static final String ERROR_FILE_REJECTED = "blocklist/file-rejected";
  /** Code of the WARN line for a list file with more than one name (hard links). */
  static final String WARN_SEVERAL_NAMES = "blocklist/file-has-several-names";
  /** Code of the WARN line for a list on a filesystem without POSIX attributes. */
  static final String WARN_TRUST_UNCHECKED = "blocklist/file-trust-unchecked";

  /** Most symbolic links resolved on the way to the file, as the kernel's ELOOP limit. */
  static final int MAX_LINKS = 40;

  private static final int GROUP_OR_OTHERS_WRITE = 0022;
  private static final int STICKY_BIT = 01000;
  private static final int MODE_BITS = 07777;
  private static final int SUPERUSER_UID = 0;
  private static final String SUPERUSER_NAME = "root";

  private BlocklistFiles() {
  }

  /**
   * An opened list file: the channel, bound to the checked file, and the notices the check
   * raised, for the caller to log.
   *
   * @param path     the real path that was opened
   * @param channel  the open channel; the caller closes it
   * @param size     the size the check judged
   * @param warnings notices without secrets, each starting with its code
   */
  record TrustedFile(Path path, SeekableByteChannel channel, long size, List<String> warnings) {
    TrustedFile {
      Objects.requireNonNull(path, "path");
      Objects.requireNonNull(channel, "channel");
      warnings = List.copyOf(warnings);
    }
  }

  /**
   * Checks and opens {@code file} under the rules of the class comment.
   *
   * @param file the configured path
   * @return the opened file
   * @throws IOException              if the file does not exist or cannot be read
   * @throws IllegalArgumentException if a rule refuses the file; the message starts with
   *                                  {@value #ERROR_FILE_REJECTED}
   */
  static TrustedFile openTrusted(Path file) throws IOException {
    return openTrusted(file, BlocklistFiles::processUser);
  }

  /** Test seam: {@code whoAmI} names the principal the file has to belong to. */
  static TrustedFile openTrusted(Path file, Function<Path, Result<UserPrincipal, String>> whoAmI)
      throws IOException {
    Objects.requireNonNull(file, "file");
    Objects.requireNonNull(whoAmI, "whoAmI");
    List<String> warnings = new ArrayList<>();
    boolean posix = file.getFileSystem().supportedFileAttributeViews().contains("posix");
    if (!posix) {
      warnings.add(WARN_TRUST_UNCHECKED + ": owner and permissions of " + file + " cannot be"
          + " checked on a filesystem without POSIX attributes; make sure only its owner can"
          + " write the file and its directory");
    }

    Path entry = file.toAbsolutePath().normalize();
    BasicFileAttributes attributes;
    int links = 0;
    while (true) {
      Path parent = entry.getParent();
      if (parent == null || entry.getFileName() == null) {
        throw refused(file, "does not name a file");
      }
      Path realParent = parent.toRealPath();
      if (posix) {
        requireDirectoryRules(file, realParent, whoAmI);
      }
      entry = realParent.resolve(entry.getFileName());
      attributes = Files.readAttributes(entry, BasicFileAttributes.class,
          LinkOption.NOFOLLOW_LINKS);
      if (!attributes.isSymbolicLink()) {
        break;
      }
      if (++links > MAX_LINKS) {
        throw refused(file, "leads through more than " + MAX_LINKS + " symbolic links");
      }
      entry = realParent.resolve(Files.readSymbolicLink(entry)).normalize();
    }

    if (!attributes.isRegularFile()) {
      throw refused(file, "is not a regular file (a FIFO, a device, a socket or a directory is"
          + " refused before it is opened)");
    }
    if (posix) {
      requireFileRules(file, entry, whoAmI);
    }
    names(entry, attributes).filter(count -> count > 1).ifPresent(count -> warnings.add(
        WARN_SEVERAL_NAMES + ": " + file + " has " + count + " names (hard links); whoever owns"
            + " the file can change the list through each of them"));

    SeekableByteChannel channel;
    try {
      channel = Files.newByteChannel(entry,
          Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
    } catch (NoSuchFileException gone) {
      throw refused(file, "was replaced while it was being checked");
    } catch (FileSystemException linkOrRace) {
      // ELOOP: a symbolic link took the place of the checked file
      throw refused(file, "could not be opened as the file that was checked ("
          + linkOrRace.getClass().getSimpleName() + ")");
    }
    try {
      BasicFileAttributes opened = Files.readAttributes(entry, BasicFileAttributes.class,
          LinkOption.NOFOLLOW_LINKS);
      if (!opened.isRegularFile()
          || (attributes.fileKey() != null && !attributes.fileKey().equals(opened.fileKey()))
          || channel.size() != attributes.size()) {
        throw refused(file, "was replaced while it was being checked");
      }
      return new TrustedFile(entry, channel, attributes.size(), warnings);
    } catch (IOException | RuntimeException failed) {
      channel.close();
      throw failed;
    }
  }

  /** The directory rule, judged on the real directory {@code directory}. */
  private static void requireDirectoryRules(Path file, Path directory,
                                            Function<Path, Result<UserPrincipal, String>> whoAmI)
      throws IOException {
    boolean readOnly = Files.getFileStore(directory).isReadOnly();
    if (directory.getFileSystem().supportedFileAttributeViews().contains("unix")) {
      Map<String, Object> unix = Files.readAttributes(directory, "unix:mode,uid,owner",
          LinkOption.NOFOLLOW_LINKS);
      int mode = (Integer) unix.get("mode");
      if (!readOnly && (mode & GROUP_OR_OTHERS_WRITE) != 0 && (mode & STICKY_BIT) == 0) {
        throw refused(file, "lies in, or is linked through, the directory " + directory
            + ", which group or others can write (mode " + Integer.toOctalString(mode & MODE_BITS)
            + ") without the sticky bit; restrict it to 0755 or 0700");
      }
      if ((Integer) unix.get("uid") != SUPERUSER_UID) {
        requireProcessUser(file, (UserPrincipal) unix.get("owner"), whoAmI,
            "the directory " + directory);
      }
      return;
    }
    // POSIX without the unix view: neither the sticky bit nor the uid can be read - fail closed
    PosixFileAttributes posix = Files.readAttributes(directory, PosixFileAttributes.class,
        LinkOption.NOFOLLOW_LINKS);
    if (!readOnly && writableBeyondOwner(posix.permissions())) {
      throw refused(file, "lies in, or is linked through, the directory " + directory
          + ", which group or others can write (permissions "
          + PosixFilePermissions.toString(posix.permissions()) + "); restrict it to 0755 or 0700");
    }
    if (!SUPERUSER_NAME.equals(posix.owner().getName())) {
      requireProcessUser(file, posix.owner(), whoAmI, "the directory " + directory);
    }
  }

  /** The file rule, judged on the real, regular file {@code real}. */
  private static void requireFileRules(Path file, Path real,
                                       Function<Path, Result<UserPrincipal, String>> whoAmI)
      throws IOException {
    PosixFileAttributes posix = Files.readAttributes(real, PosixFileAttributes.class,
        LinkOption.NOFOLLOW_LINKS);
    if (writableBeyondOwner(posix.permissions())) {
      throw refused(file, "can be written by group or others (permissions "
          + PosixFilePermissions.toString(posix.permissions()) + "); restrict it to 0644 or 0600");
    }
    boolean superuser;
    if (real.getFileSystem().supportedFileAttributeViews().contains("unix")) {
      superuser = (Integer) Files.getAttribute(real, "unix:uid", LinkOption.NOFOLLOW_LINKS)
          == SUPERUSER_UID;
    } else {
      superuser = SUPERUSER_NAME.equals(posix.owner().getName());
    }
    if (!superuser) {
      requireProcessUser(file, posix.owner(), whoAmI, "the file");
    }
  }

  /** The link count where the filesystem reports it. */
  private static java.util.Optional<Integer> names(Path real, BasicFileAttributes checked)
      throws IOException {
    if (!real.getFileSystem().supportedFileAttributeViews().contains("unix")) {
      return java.util.Optional.empty();
    }
    Map<String, Object> unix = Files.readAttributes(real, "unix:nlink,fileKey",
        LinkOption.NOFOLLOW_LINKS);
    if (checked.fileKey() != null && !checked.fileKey().equals(unix.get("fileKey"))) {
      throw new IllegalArgumentException(ERROR_FILE_REJECTED + ": " + real
          + " was replaced while it was being checked");
    }
    return java.util.Optional.of((Integer) unix.get("nlink"));
  }

  private static void requireProcessUser(Path file, UserPrincipal owner,
                                         Function<Path, Result<UserPrincipal, String>> whoAmI,
                                         String what) {
    Result<UserPrincipal, String> self = whoAmI.apply(file);
    if (self.isFailure()) {
      // SP05: "cannot tell who I am" is no "belongs to someone else" - and no pass either
      throw refused(file, "cannot be checked: the user this process runs as cannot be determined"
          + " (" + self.fold(principal -> "", reason -> reason) + ")");
    }
    if (!self.getOrThrow().equals(owner)) {
      throw refused(file, "is refused: " + what + " belongs to '" + owner.getName()
          + "', neither to the user this process runs as nor to the superuser");
    }
  }

  private static boolean writableBeyondOwner(Set<PosixFilePermission> permissions) {
    return permissions.contains(PosixFilePermission.GROUP_WRITE)
        || permissions.contains(PosixFilePermission.OTHERS_WRITE);
  }

  private static IllegalArgumentException refused(Path file, String rule) {
    return new IllegalArgumentException(ERROR_FILE_REJECTED + ": the blocklist file " + file
        + " " + rule);
  }

  /**
   * The principal files created by this process belong to, as in {@code PepperSourceFiles}:
   * resolved from {@code user.name}, else the owner of a probe file in the temporary directory.
   *
   * @return the principal, or why it cannot be determined - the caller then refuses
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
      probe = Files.createTempFile(".blocklist-owner-", ".probe",
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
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
}
