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
package eu.jsentinel.jcustos.demo.skill.vaadin;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SC173 (CWE-1188): the README shows the entry-point listener the {@code jcustos-vaadin} skill
 * renders. {@code VaadinJCustosStarter.developmentDefaults()} sets the mode only, and in
 * {@code DEVELOPMENT} mode the bootstrap does not report a missing deny-by-default, so a copied
 * example without {@code .denyByDefault(true)} makes every unannotated route public without a
 * word. These tests bind every documented snippet that applies the development profile to the
 * template's switch.
 */
@DisplayName("SC173 — documented Vaadin bootstrap snippets turn deny-by-default on")
class ReadmeBootstrapSnippetTest {

  private static final String LAYER_ONE_MARK = "// Layer 1: entry-point listener";
  private static final String DEVELOPMENT_PROFILE = "VaadinJCustosStarter.developmentDefaults()";
  private static final String DENY_BY_DEFAULT = ".denyByDefault(true)";
  private static final String FENCE = "```";

  @Test
  @DisplayName("the README's layer-1 listener turns deny-by-default on and wires the logout")
  void layerOneListener_turnsDenyByDefaultOn() throws IOException {
    String readme = Files.readString(repositoryRoot().resolve("README.md"));
    String snippet = codeBlocks(readme).stream()
        .filter(block -> block.contains(LAYER_ONE_MARK))
        .map(block -> block.substring(block.indexOf(LAYER_ONE_MARK)))
        .map(block -> block.contains(".install();")
            ? block.substring(0, block.indexOf(".install();"))
            : block)
        .findFirst()
        .orElse(null);
    assertTrue(snippet != null,
        "README.md has no code block marked '" + LAYER_ONE_MARK + "' - was the mark renamed?");
    assertTrue(snippet.contains(DENY_BY_DEFAULT)
            || snippet.contains("VaadinJCustosStarter.productionDefaults()")
            || snippet.contains("VaadinJCustosStarter.strictDefaults()"),
        "the README's layer-1 listener leaves deny-by-default off:\n" + snippet);
    assertTrue(snippet.contains(".logout("),
        "the README's layer-1 listener wires no logout service:\n" + snippet);
  }

  @Test
  @DisplayName("every documented snippet with developmentDefaults() sets .denyByDefault(true)")
  void everyDevelopmentDefaultsSnippet_turnsDenyByDefaultOn() throws IOException {
    Path root = repositoryRoot();
    List<String> offenders = new ArrayList<>();
    List<Path> documents = new ArrayList<>();
    documents.add(root.resolve("README.md"));
    try (Stream<Path> docs = Files.walk(root.resolve("docs"))) {
      docs.filter(Files::isRegularFile)
          .filter(path -> path.getFileName().toString().endsWith(".md"))
          .filter(path -> !path.getFileName().toString().startsWith("RELEASE-NOTES-"))
          .forEach(documents::add);
    }
    int checked = 0;
    for (Path document : documents) {
      for (String block : codeBlocks(Files.readString(document))) {
        if (block.contains(DEVELOPMENT_PROFILE)) {
          checked++;
          if (!block.contains(DENY_BY_DEFAULT)) {
            offenders.add(root.relativize(document) + ":\n" + block);
          }
        }
      }
    }
    try (Stream<Path> templates = Files.walk(root.resolve("docs").resolve("skills").resolve("claude"))) {
      for (Path template : templates.filter(Files::isRegularFile)
          .filter(path -> path.getFileName().toString().endsWith(".tmpl")).toList()) {
        String content = Files.readString(template);
        if (content.contains(DEVELOPMENT_PROFILE)) {
          checked++;
          if (!content.contains(DENY_BY_DEFAULT)) {
            offenders.add(root.relativize(template).toString());
          }
        }
      }
    }
    assertTrue(checked > 0, "no documented snippet applies " + DEVELOPMENT_PROFILE
        + " - the search no longer finds the README example");
    assertTrue(offenders.isEmpty(),
        "snippets apply developmentDefaults() without .denyByDefault(true):\n"
            + String.join("\n---\n", offenders));
  }

  @Test
  @DisplayName("the code-block reader finds a block without deny-by-default (self-check)")
  void codeBlockReader_detectsAnOffendingBlock() {
    String document = "text\n" + FENCE + "java\n.use(" + DEVELOPMENT_PROFILE + ")\n"
        + ".loginRoute(\"login\")\n" + FENCE + "\nmore text\n";
    List<String> blocks = codeBlocks(document);
    assertTrue(blocks.size() == 1 && blocks.getFirst().contains(DEVELOPMENT_PROFILE));
    assertFalse(blocks.getFirst().contains(DENY_BY_DEFAULT));
  }

  /** The fenced code blocks of a Markdown document, without their fence lines. */
  private static List<String> codeBlocks(String markdown) {
    List<String> blocks = new ArrayList<>();
    StringBuilder current = null;
    for (String line : markdown.split("\n", -1)) {
      if (line.stripLeading().startsWith(FENCE)) {
        if (current == null) {
          current = new StringBuilder();
        } else {
          blocks.add(current.toString());
          current = null;
        }
      } else if (current != null) {
        current.append(line).append('\n');
      }
    }
    return blocks;
  }

  /**
   * The repository root: the directory holding {@code README.md} and {@code docs/skills/claude}.
   * The module's tests run in the module directory; outside a checkout the test is skipped.
   */
  private static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isRegularFile(dir.resolve("README.md"))
          && Files.isDirectory(dir.resolve("docs").resolve("skills").resolve("claude"))) {
        return dir;
      }
    }
    return Assumptions.abort("README.md and the skill sources are not part of this source tree");
  }
}
