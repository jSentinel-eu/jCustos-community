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

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * SC106: {@code loadPkcs12} reads only an owner-only key-store file, while the
 * class-path fixtures carry the mode of the build's umask. The tests load
 * owner-only copies of them.
 */
public final class KeyStoreTestFiles {

  private static final boolean POSIX =
      FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

  private KeyStoreTestFiles() {
  }

  /**
   * @param resource a class-path resource, such as {@code /test-eventbus.p12}
   * @return an owner-only ({@code 0600}) copy of it in a fresh temporary directory
   */
  public static Path ownerOnlyCopy(String resource) {
    try (InputStream in = KeyStoreTestFiles.class.getResourceAsStream(resource)) {
      if (in == null) {
        throw new IllegalStateException("missing test resource " + resource);
      }
      Path directory = Files.createTempDirectory("jcustos-keystore-");
      directory.toFile().deleteOnExit();
      Path copy = directory.resolve(Path.of(resource).getFileName().toString());
      Files.copy(in, copy, StandardCopyOption.REPLACE_EXISTING);
      copy.toFile().deleteOnExit();
      return ownerOnly(copy);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /**
   * @param file a file the test wrote
   * @return {@code file}, set to {@code 0600} where the filesystem has POSIX modes
   */
  public static Path ownerOnly(Path file) {
    if (POSIX) {
      try {
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
    }
    return file;
  }
}
