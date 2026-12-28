package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SB35: {@code RestSkillDemoSecurityTest} of this module proves that the hardening layer stores
 * Argon2id hashes ({@code alg=Argon2id}) for the first administrator and for new users. That
 * speaks for applications rendered from the {@code jcustos-rest-hardening} skill only if its
 * templates render this demo: each template, rendered with the demo's slot values
 * ({@code {{HIBP_ENABLED}}=true}), must equal the demo source byte for byte. SL088 adds the
 * online layer {@code HibpPreflight}, rendered only with the online check enabled.
 */
@DisplayName("SB35 — the jcustos-rest-hardening templates render to the tested demo source")
class HardeningSkillTemplateParityTest {

  private static final Path SOURCES = Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
      "demo", "skill", "rest");

  @ParameterizedTest(name = "{0} = {1}")
  @CsvSource({
      "HardeningBootstrapExtension.java.tmpl, security/bootstrap/HardeningBootstrapExtension.java",
      "PasswordPreflight.java.tmpl, security/services/PasswordPreflight.java",
      "HibpPreflight.java.tmpl, security/services/HibpPreflight.java",
      "SubjectIdResolverImpl.java.tmpl, security/services/SubjectIdResolverImpl.java",
      "VersionBumper.java.tmpl, security/services/VersionBumper.java",
      "UsersHandler.java.tmpl, handlers/UsersHandler.java"
  })
  void templateRendersToTheDemoSource(String template, String source) throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve("jcustos-rest-hardening")
            .resolve("references").resolve(template))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.rest")
        .replace("{{SUBJECT_TYPE}}", "User")
        .replace("{{HIBP_ENABLED}}", "true");
    assertEquals(rendered, Files.readString(SOURCES.resolve(source)),
        template + " and the demo's " + source + " differ - regenerate the template from the demo");
  }

  /**
   * SL099: the hardening layer takes {@code RestServer} and the bootstrap pieces of
   * {@code jcustos-rest-persistence} unchanged, rendered with {@code {{REST_PORT}}=8083} and
   * {@code {{BOOTSTRAP_PROFILE}}=STRICT}. The test fails when the template and this demo drift
   * apart, the mode included.
   */
  @ParameterizedTest(name = "{0} = {1}")
  @CsvSource({
      "RestServer.java.tmpl, RestServer.java",
      "PersistenceBootstrapExtension.java.tmpl, security/bootstrap/PersistenceBootstrapExtension.java",
      "SessionStoreProvider.java.tmpl, security/SessionStoreProvider.java",
      "BootstrapWiring.java.tmpl, security/bootstrap/BootstrapWiring.java"
  })
  void persistenceTemplateRendersToTheDemoSource(String template, String source)
      throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve("jcustos-rest-persistence")
            .resolve("references").resolve(template))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.rest")
        .replace("{{SUBJECT_PREFIX}}", "My")
        .replace("{{REST_PORT}}", "8083")
        .replace("{{BOOTSTRAP_PROFILE}}", "STRICT")
        .replace("{{STORAGE_DIR}}", "./data/jcustos-rest-persistence");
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
