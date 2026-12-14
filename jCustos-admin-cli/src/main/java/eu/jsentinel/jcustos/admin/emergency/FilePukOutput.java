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
package eu.jsentinel.jcustos.admin.emergency;

import com.svenruppert.dependencies.core.logger.HasLogger;
import com.svenruppert.functional.result.Result;
import eu.jsentinel.jcustos.authorization.api.ExperimentalJCustosApi;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Objects;

/**
 * Writes a new PUK into an owner-only file and prints only its path (00.86.00, S12), like
 * {@code FileBootstrapTokenOutput}.
 *
 * <p>The file is created new - an existing file or symbolic link at the path is never
 * overwritten or followed - with {@code rw-------} on a POSIX file system, in a directory that
 * must exist. The console tells the operator to print the PUK, keep the printout offline and
 * delete the file. On a file system without POSIX attributes the owner-only permissions cannot
 * be set; the console says so, and the directory must restrict access.</p>
 *
 * @since 00.86.00
 */
@ExperimentalJCustosApi
public final class FilePukOutput implements PukOutput, HasLogger {

  private final Path file;
  private final PrintStream out;

  /**
   * @param file the file to create; must not exist; its directory must exist; non-null
   * @param out  the console the path is printed to; non-null
   */
  public FilePukOutput(Path file, PrintStream out) {
    this.file = Objects.requireNonNull(file, "file must not be null").toAbsolutePath();
    this.out = Objects.requireNonNull(out, "out must not be null");
  }

  /** @return the file the PUK is written to */
  public Path file() {
    return file;
  }

  @Override
  public Result<Boolean, String> prepare() {
    if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
      return Result.failure(file + " exists already; the PUK file is never overwritten");
    }
    Path directory = file.getParent();
    if (directory == null || !Files.isDirectory(directory) || !Files.isWritable(directory)) {
      return Result.failure("the directory of " + file + " does not exist or is not writable");
    }
    return Result.success(true);
  }

  @Override
  public Result<String, String> emit(IssuedPuk puk) {
    Objects.requireNonNull(puk, "puk must not be null");
    Result<Boolean, String> ready = prepare();
    if (ready instanceof Result.Failure<Boolean, String> notReady) {
      return Result.failure(notReady.error());
    }
    boolean posix = file.getFileSystem().supportedFileAttributeViews().contains("posix");
    FileAttribute<?>[] ownerOnly = posix
        ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(
        EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))}
        : new FileAttribute<?>[0];
    char[] content = content(puk);
    ByteBuffer bytes = StandardCharsets.UTF_8.encode(CharBuffer.wrap(content));
    try (SeekableByteChannel channel = Files.newByteChannel(file,
        EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), ownerOnly)) {
      while (bytes.hasRemaining()) {
        channel.write(bytes);
      }
    } catch (IOException writeFailure) {
      logger().warn("emergency/puk-file-failed: {} could not be written: {}", file,
          writeFailure.getClass().getName());
      return Result.failure(file + " could not be written");
    } finally {
      Arrays.fill(content, '\0');
      if (bytes.hasArray()) {
        Arrays.fill(bytes.array(), (byte) 0);
      }
    }
    out.println();
    out.println(ConsolePukOutput.LINE);
    out.println("jCustos emergency access - PUK (generation " + puk.generation() + ", tenant "
        + puk.tenant().value() + ") written to:");
    out.println("  " + file);
    out.println();
    PukOutput.CUSTODY_INSTRUCTIONS.forEach(out::println);
    out.println("Delete the file once the printout has been checked.");
    if (!posix) {
      out.println("Owner-only permissions could not be set on this file system; the directory "
          + "must restrict access.");
    }
    out.println(ConsolePukOutput.LINE);
    out.println();
    out.flush();
    return Result.success(file.toString());
  }

  private static char[] content(IssuedPuk puk) {
    char[] value = puk.puk().asChars();
    try {
      String head = "jCustos emergency access - PUK (generation " + puk.generation()
          + ", tenant " + puk.tenant().value() + ", issued " + puk.issuedAt() + ")\n\n  ";
      String tail = "\n\n" + String.join("\n", PukOutput.CUSTODY_INSTRUCTIONS) + "\n";
      char[] content = new char[head.length() + value.length + tail.length()];
      head.getChars(0, head.length(), content, 0);
      System.arraycopy(value, 0, content, head.length(), value.length);
      tail.getChars(0, tail.length(), content, head.length() + value.length);
      return content;
    } finally {
      Arrays.fill(value, '\0');
    }
  }
}
