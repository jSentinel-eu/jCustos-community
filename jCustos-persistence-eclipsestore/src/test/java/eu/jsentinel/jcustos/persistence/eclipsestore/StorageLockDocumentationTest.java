/**
 * Copyright © 2017 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 */
package eu.jsentinel.jcustos.persistence.eclipsestore;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * SB58: up to 00.84.20 the cluster guide, the three 5-minute guides and the Javadoc promised a
 * directory lock that did not exist. Every passage of the documentation that speaks of a lock file
 * or of a second process that cannot open the directory has to name the lock that does exist —
 * {@value StorageDirectoryLock#LOCK_FILE_NAME} or {@value StorageDirectoryLock#STORAGE_IN_USE_CODE}
 * — within a few lines.
 */
@DisplayName("SB58 - the documentation names the directory lock that exists")
class StorageLockDocumentationTest {

  private static final List<String> CLAIMS = List.of("lock file", "cannot open the same directory");
  private static final int WINDOW = 6;

  @Test
  @DisplayName("every lock claim in docs/ refers to .jcustos.lock or persistence/storage-in-use")
  void lockClaimsNameTheRealLock() throws IOException {
    Path docs = Path.of(System.getProperty("basedir", ".")).toAbsolutePath().getParent()
        .resolve("docs");
    assumeTrue(Files.isDirectory(docs), "the documentation is not part of this checkout");

    List<String> unbacked = new ArrayList<>();
    int claims = 0;
    try (Stream<Path> files = Files.walk(docs)) {
      for (Path file : files.filter(f -> f.toString().endsWith(".md")).toList()) {
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
          String line = lines.get(i).toLowerCase(Locale.ROOT);
          if (CLAIMS.stream().noneMatch(line::contains)) {
            continue;
          }
          claims++;
          String around = String.join("\n", lines.subList(Math.max(0, i - WINDOW),
              Math.min(lines.size(), i + WINDOW + 1)));
          if (!around.contains(StorageDirectoryLock.LOCK_FILE_NAME)
              && !around.contains(StorageDirectoryLock.STORAGE_IN_USE_CODE)) {
            unbacked.add(docs.relativize(file) + ":" + (i + 1) + ": " + lines.get(i).strip());
          }
        }
      }
    }
    assertTrue(unbacked.isEmpty(), "lock claims without the real lock nearby:\n"
        + String.join("\n", unbacked));
    assertTrue(claims > 0, "sanity: the guides speak of the lock");
  }
}
