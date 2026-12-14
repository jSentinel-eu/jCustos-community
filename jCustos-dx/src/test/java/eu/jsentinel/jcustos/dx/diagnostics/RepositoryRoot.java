/**
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.dx.diagnostics;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Finds the root of the community repository from the working directory of a test - the module
 * directory under Maven, the repository under an IDE - by the files only the root holds.
 */
final class RepositoryRoot {

  private RepositoryRoot() {
  }

  /** @return the repository root; an {@link AssertionError} when the tests run outside a checkout */
  static Path find() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("FEATURES.md"))
          && Files.isDirectory(dir.resolve("docs").resolve("operations"))) {
        return dir;
      }
    }
    throw new AssertionError("repository root (FEATURES.md, docs/operations) not found above "
        + Path.of("").toAbsolutePath());
  }
}
