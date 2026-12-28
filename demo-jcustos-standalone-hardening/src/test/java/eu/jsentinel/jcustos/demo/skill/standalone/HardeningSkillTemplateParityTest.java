package eu.jsentinel.jcustos.demo.skill.standalone;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SL088: the password preflight this demo tests is the one the {@code jcustos-standalone-hardening}
 * skill renders. Each template, rendered with the demo's slot values
 * ({@code {{HIBP_ENABLED}}=true}), must equal the demo source byte for byte.
 */
@DisplayName("SL088 — the jcustos-standalone-hardening preflight templates render to the tested demo source")
class HardeningSkillTemplateParityTest {

  private static final Path SOURCES = Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
      "demo", "skill", "standalone");

  @ParameterizedTest(name = "{0} = {1}")
  @CsvSource({
      "PasswordPreflight.java.tmpl, security/services/PasswordPreflight.java",
      "HibpPreflight.java.tmpl, security/services/HibpPreflight.java"
  })
  void templateRendersToTheDemoSource(String template, String source) throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve("jcustos-standalone-hardening")
            .resolve("references").resolve(template))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.standalone")
        .replace("{{HIBP_ENABLED}}", "true");
    assertEquals(rendered, Files.readString(SOURCES.resolve(source)),
        template + " and the demo's " + source + " differ - regenerate the template from the demo");
  }

  /**
   * The skill sources of the repository: the module's tests run in the module directory. Outside
   * a checkout of the repository the test is skipped.
   */
  private static Path skillsDirectory() {
    Path skills = Path.of("docs", "skills", "claude");
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isDirectory(dir.resolve(skills))) {
        return dir.resolve(skills);
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + skills);
  }
}
