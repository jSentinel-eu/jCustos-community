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
 * SC118 (CWE-532): the secret-bearing records of the skill templates must be the records this
 * demo's {@code SecretBearingRecordToStringGuardTest} checks. They are the credentials record,
 * whose {@code toString()} masks the password, and the user directory with its private stored
 * account, which masks the password hash. Each template, rendered with the demo's slot values,
 * must equal the demo source byte for byte; otherwise a template could lose the masking
 * {@code toString()} while the demo keeps it, and every rendered application would print the
 * secret into its log lines.
 *
 * @since 00.87.00
 */
@DisplayName("SC118 — the secret-bearing record templates render to the demo source")
class SecretRecordTemplateParityTest {

  private static final Path SOURCES = Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
      "demo", "skill", "standalone");

  @ParameterizedTest(name = "{0} = {1}")
  @CsvSource({
      "jcustos-standalone/references/Credentials.java.tmpl, security/model/Credentials.java",
      "jcustos-standalone/references/InMemoryUserDirectory.java.tmpl, security/model/InMemoryUserDirectory.java"
  })
  void templateRendersToTheDemoSource(String template, String source) throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve(template))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.standalone")
        .replace("{{SUBJECT_TYPE}}", "User")
        .replace("{{ADMIN_USERNAME}}", "admin")
        .replace("{{ADMIN_PASSWORD}}", "admin")
        .replace("{{USER_USERNAME}}", "user")
        .replace("{{USER_PASSWORD}}", "user");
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
