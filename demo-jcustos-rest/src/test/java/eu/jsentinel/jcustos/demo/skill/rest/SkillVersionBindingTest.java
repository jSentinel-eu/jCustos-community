package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SB35: every skill names the jCustos release it is written for, so that step 0 of the skill can
 * refuse a project that is newer than the copy rendering it. The marks are read here without the
 * installer: the {@code metadata.jcustos-version} field of each {@code SKILL.md} and every
 * {@code <jcustos.version>} a pom snippet pins must equal the reactor version without
 * {@code -SNAPSHOT}. Before 00.84.30 two snippets and the {@code jcustos-vaadin} skill still named
 * {@code 00.73.00}, a version {@code eu.jsentinel} never had.
 */
@DisplayName("SB35 — every skill is bound to the version of the reactor")
class SkillVersionBindingTest {

  static final String STEP_0 = "## Step 0 — check the skill against the project (SB35)";
  private static final Pattern FIELD = Pattern.compile(
      "^metadata:\\n  jcustos-version: \"([^\"]+)\"$", Pattern.MULTILINE);
  private static final Pattern PINNED = Pattern.compile("<jcustos\\.version>([^<]*)</jcustos\\.version>");

  /** The version of the root POM without {@code -SNAPSHOT}: the release the skills are written for. */
  static String releaseVersion() {
    try {
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
      factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
      Document pom = factory.newDocumentBuilder()
          .parse(SkillSources.repositoryRoot().resolve("pom.xml").toFile());
      for (Node node = pom.getDocumentElement().getFirstChild(); node != null; node = node.getNextSibling()) {
        if (node instanceof Element element && element.getTagName().equals("version")) {
          return element.getTextContent().strip().replaceFirst("-SNAPSHOT$", "");
        }
      }
      throw new IllegalStateException("the root POM has no version");
    } catch (IOException | org.xml.sax.SAXException | javax.xml.parsers.ParserConfigurationException e) {
      throw new IllegalStateException("cannot read the root POM", e);
    }
  }

  static Stream<String> skills() throws IOException {
    try (Stream<Path> dirs = Files.list(SkillSources.skillsDirectory())) {
      return dirs.filter(dir -> Files.isRegularFile(dir.resolve("SKILL.md")))
          .map(dir -> dir.getFileName().toString())
          .sorted()
          .toList()
          .stream();
    }
  }

  @Test
  @DisplayName("the repository ships the thirteen jcustos-* skills")
  void everySkillIsChecked() throws IOException {
    List<String> skills = skills().toList();
    assertEquals(13, skills.size(), skills.toString());
    assertTrue(skills.stream().allMatch(name -> name.startsWith("jcustos-")), skills.toString());
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("skills")
  @DisplayName("SKILL.md declares the reactor's release in its frontmatter and checks it first")
  void skillDeclaresTheReleaseAndChecksItFirst(String skill) throws IOException {
    String text = Files.readString(SkillSources.skillsDirectory().resolve(skill).resolve("SKILL.md"));
    assertTrue(text.startsWith("---\n"), skill + ": no frontmatter");
    int end = text.indexOf("\n---\n", 4);
    assertTrue(end > 0, skill + ": frontmatter not closed");
    String frontmatter = text.substring(0, end + 1);
    String body = text.substring(end + 5);

    Matcher field = FIELD.matcher(frontmatter);
    assertTrue(field.find(), skill + ": no metadata.jcustos-version in the frontmatter");
    assertEquals(releaseVersion(), field.group(1), skill + " is written for another release");

    int step0 = body.indexOf(STEP_0);
    assertTrue(step0 >= 0, skill + ": step 0 is missing");
    Matcher firstSection = Pattern.compile("^## ", Pattern.MULTILINE).matcher(body);
    assertTrue(firstSection.find());
    assertEquals(step0, firstSection.start(), skill + ": step 0 must be the first section");
  }

  @Test
  @DisplayName("every jcustos.version a pom snippet pins is the reactor's release; 00.73.00 is gone")
  void pomSnippetsPinTheRelease() throws IOException {
    List<String> pins = new ArrayList<>();
    try (Stream<Path> files = Files.walk(SkillSources.skillsDirectory())) {
      for (Path file : files.filter(Files::isRegularFile)
          .filter(file -> !file.getFileName().toString().equals(".DS_Store")).toList()) {
        String text = Files.readString(file);
        assertFalse(text.contains("00.73.00"), file + " still names 00.73.00");
        if (file.getFileName().toString().contains("pom-snippet")) {
          Matcher pinned = PINNED.matcher(text);
          while (pinned.find()) {
            pins.add(pinned.group(1));
            assertEquals(releaseVersion(), pinned.group(1), file + " pins another release");
          }
        }
      }
    }
    assertEquals(2, pins.size(), "the jcustos-rest and jcustos-vaadin snippets pin the version: " + pins);
  }
}
