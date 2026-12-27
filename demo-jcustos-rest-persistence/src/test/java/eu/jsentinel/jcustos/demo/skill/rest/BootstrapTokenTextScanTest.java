package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL100 (CWE-1059, CWE-532): no demo source, no skill template and no {@code SKILL.md} tells the
 * operator to look for the bootstrap token on stdout, claims that the token is printed, or keeps
 * the unresolved slot rest {@code true=true}. The bootstrap prints the path of the token file,
 * never the token.
 */
@DisplayName("SL100 - no demo, template or skill text points to the bootstrap token on stdout")
class BootstrapTokenTextScanTest {

  private static final List<String> FORBIDDEN = List.of(
      "prints both the path and the token",
      "Look on stdout for the bootstrap token",
      "token on stdout",
      "lands on stdout",
      "stdout / token file",
      "stdout / the token file",
      "console banner / token file",
      "true=true");

  @Test
  void noDemoOrTemplateCarriesTheOldStatements() throws IOException {
    Path root = repositoryRoot();
    List<String> hits;
    try (Stream<Path> demos = Files.list(root)) {
      List<Path> places = Stream.concat(
              demos.filter(dir -> dir.getFileName().toString().startsWith("demo-jcustos-"))
                  .map(dir -> dir.resolve("src").resolve("main")),
              Stream.of(root.resolve("docs").resolve("skills").resolve("claude")))
          .filter(Files::isDirectory)
          .toList();
      hits = places.stream().flatMap(BootstrapTokenTextScanTest::files)
          .flatMap(BootstrapTokenTextScanTest::hits)
          .toList();
    }
    assertEquals(List.of(), hits);
  }

  private static Stream<Path> files(Path dir) {
    try (Stream<Path> walk = Files.walk(dir)) {
      return walk.filter(Files::isRegularFile)
          .filter(file -> {
            String name = file.getFileName().toString();
            return name.endsWith(".java") || name.endsWith(".tmpl") || name.endsWith(".md");
          })
          .toList()
          .stream();
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  private static Stream<String> hits(Path file) {
    try {
      String text = Files.readString(file);
      return FORBIDDEN.stream().filter(text::contains).map(phrase -> file + ": " + phrase);
    } catch (IOException failure) {
      throw new UncheckedIOException(failure);
    }
  }

  /** The community repository: the module's tests run in the module directory. */
  private static Path repositoryRoot() {
    Path skills = Path.of("docs", "skills", "claude");
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isDirectory(dir.resolve(skills))) {
        return dir;
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + skills);
  }
}
