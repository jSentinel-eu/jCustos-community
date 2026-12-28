package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

/**
 * SL087 (CWE-636): the template table of every skill names exactly the templates its
 * {@code references} directory ships. Until 00.86.00 the tables named files that did not exist
 * ({@code services-JCustosVersionStore.tmpl}, {@code JCustosStorageProvider.java.tmpl}) and left
 * out files that did ({@code services-BootstrapExtension.tmpl}), so a project rendered from the
 * table missed the registration of its layer's extension or its version store - and the layer
 * did not run, without any message.
 *
 * <p>Checks per skill: every table row names a shipped template, every shipped template has a
 * row, no template carries the old jSentinel name, and every skill that ships a
 * {@code ...BootstrapExtension.java.tmpl} registers it in its {@code services-BootstrapExtension.tmpl}.
 */
class SkillTemplateSetConformityTest {

  /** The first cell of a table row that names a template, e.g. {@code | `Main.java.tmpl` |}. */
  private static final Pattern TEMPLATE_CELL = Pattern.compile("`([^`\\s]+\\.(?:tmpl|snippet))`");

  /** An extension implementation, not the {@code BootstrapExtension} interface itself. */
  private static final Pattern EXTENSION_TEMPLATE =
      Pattern.compile("([A-Z][A-Za-z]*BootstrapExtension)\\.java\\.tmpl");

  private static final String SERVICES_BOOTSTRAP_EXTENSION = "services-BootstrapExtension.tmpl";

  @TestFactory
  Stream<DynamicTest> everySkillShipsWhatItsTableNames() throws IOException {
    List<DynamicTest> tests = new ArrayList<>();
    for (Path skill : skills()) {
      String name = skill.getFileName().toString();
      tests.add(dynamicTest(name + ": table and references agree", () -> {
        Set<String> named = namedInTable(skill.resolve("SKILL.md"));
        Set<String> shipped = shipped(skill.resolve("references"));
        Set<String> missingFiles = new TreeSet<>(named);
        missingFiles.removeAll(shipped);
        Set<String> missingRows = new TreeSet<>(shipped);
        missingRows.removeAll(named);
        assertTrue(missingFiles.isEmpty(), name + ": the table names templates that are not"
            + " shipped: " + missingFiles);
        assertTrue(missingRows.isEmpty(), name + ": shipped templates without a table row: "
            + missingRows);
      }));
      tests.add(dynamicTest(name + ": no template carries the old jSentinel name", () -> {
        List<String> old = shipped(skill.resolve("references")).stream()
            .filter(file -> file.contains("JSentinel"))
            .toList();
        assertEquals(List.of(), old, name + ": rename to the jCustos name");
      }));
      tests.add(dynamicTest(name + ": every shipped extension is registered", () -> {
        Path references = skill.resolve("references");
        List<String> extensions = new ArrayList<>();
        for (String file : shipped(references)) {
          Matcher matcher = EXTENSION_TEMPLATE.matcher(file);
          if (matcher.matches()) {
            extensions.add(matcher.group(1));
          }
        }
        if (extensions.isEmpty()) {
          return;
        }
        Path services = references.resolve(SERVICES_BOOTSTRAP_EXTENSION);
        assertTrue(Files.isRegularFile(services),
            name + ": ships " + extensions + " but no " + SERVICES_BOOTSTRAP_EXTENSION);
        List<String> registered = Files.readAllLines(services).stream()
            .map(String::strip)
            .filter(line -> !line.isEmpty() && !line.startsWith("#"))
            .toList();
        for (String extension : extensions) {
          assertTrue(registered.contains("{{BASE_PACKAGE}}.security.bootstrap." + extension),
              name + ": " + SERVICES_BOOTSTRAP_EXTENSION + " does not register " + extension
                  + ": " + registered);
        }
      }));
    }
    assertTrue(tests.size() >= 3 * 12, "expected the twelve skills, found " + tests.size() / 3);
    return tests.stream();
  }

  private static List<Path> skills() throws IOException {
    try (Stream<Path> dirs = Files.list(SkillSources.skillsDirectory())) {
      return dirs.filter(dir -> Files.isDirectory(dir.resolve("references")))
          .sorted()
          .toList();
    }
  }

  private static Set<String> namedInTable(Path skillFile) throws IOException {
    Set<String> named = new TreeSet<>();
    for (String line : Files.readAllLines(skillFile)) {
      if (!line.startsWith("| `")) {
        continue;
      }
      String firstCell = line.split("\\|", -1)[1];
      Matcher matcher = TEMPLATE_CELL.matcher(firstCell);
      while (matcher.find()) {
        named.add(matcher.group(1));
      }
    }
    return named;
  }

  private static Set<String> shipped(Path references) throws IOException {
    try (Stream<Path> files = Files.list(references)) {
      return files.filter(Files::isRegularFile)
          .map(file -> file.getFileName().toString())
          .collect(TreeSet::new, Set::add, Set::addAll);
    }
  }
}
