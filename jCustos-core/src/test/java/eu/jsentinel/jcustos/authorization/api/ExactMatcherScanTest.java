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
package eu.jsentinel.jcustos.authorization.api;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC063 (CWE-863) acceptance: no production source of the community reactor compares roles or
 * permissions literally - every enforcement point goes through {@code PermissionMatcher} and
 * {@code RoleMatcher} with the registered {@code RoleHierarchy}, so one requirement gets one
 * answer wherever it is checked. Only the deliberate {@code hasRoleExactly} and
 * {@code hasPermissionExactly} of {@link PermissionGuard} and {@code SubjectPredicates} compare
 * literally. Scans {@code src/main/java} of every {@code jCustos-*} and {@code demo-*} module
 * beside this one in the reactor; comment lines are skipped.
 */
@DisplayName("SC063 - no literal role or permission comparison outside the matchers")
class ExactMatcherScanTest {

  /** A literal membership test on roles or permissions, or the exact-only role matcher. */
  private static final Pattern EXACT_COMPARISON = Pattern.compile(
      "roleNames\\(\\)\\.contains(All)?\\(|permissionNames\\(\\)\\.contains(All)?\\("
          + "|\\.contains\\(new RoleName\\(|\\.contains\\(new PermissionName\\("
          + "|RoleMatcher\\.containsAny\\(");

  /** The exact variants that exist on purpose: file name and number of literal comparisons. */
  private static final Map<String, Integer> ALLOWED = Map.of(
      "PermissionGuard.java", 2,
      "SubjectPredicates.java", 2);

  private static List<Path> mainSources() throws IOException {
    Path module = Path.of("").toAbsolutePath();
    Path reactor = module.getParent();
    List<Path> sources = new ArrayList<>();
    try (Stream<Path> modules = Files.list(reactor)) {
      for (Path candidate : modules.toList()) {
        String name = candidate.getFileName().toString();
        Path root = candidate.resolve("src/main/java");
        if ((name.startsWith("jCustos-") || name.startsWith("demo-")) && Files.isDirectory(root)) {
          try (Stream<Path> files = Files.walk(root)) {
            files.filter(path -> path.toString().endsWith(".java")).forEach(sources::add);
          }
        }
      }
    }
    assertTrue(sources.stream().anyMatch(path -> path.endsWith("PermissionGuard.java")),
        "the sources of jCustos-core are missing from the scan: " + reactor);
    return sources;
  }

  @Test
  @DisplayName("roles and permissions are matched through PermissionMatcher and RoleMatcher")
  void noLiteralComparisons() throws IOException {
    List<String> found = new ArrayList<>();
    Map<String, Integer> allowedSeen = new java.util.HashMap<>();
    for (Path source : mainSources()) {
      String file = source.getFileName().toString();
      List<String> lines = Files.readAllLines(source, StandardCharsets.UTF_8);
      for (int i = 0; i < lines.size(); i++) {
        String line = lines.get(i).strip();
        if (line.startsWith("*") || line.startsWith("//") || line.startsWith("/*")) {
          continue;
        }
        if (EXACT_COMPARISON.matcher(line).find()) {
          if (ALLOWED.containsKey(file)) {
            allowedSeen.merge(file, 1, Integer::sum);
          } else {
            found.add(source + ":" + (i + 1) + ": " + line);
          }
        }
      }
    }
    assertTrue(found.isEmpty(), "literal role/permission comparisons: " + found);
    assertEquals(ALLOWED, allowedSeen,
        "only hasRoleExactly and hasPermissionExactly compare literally");
  }
}
