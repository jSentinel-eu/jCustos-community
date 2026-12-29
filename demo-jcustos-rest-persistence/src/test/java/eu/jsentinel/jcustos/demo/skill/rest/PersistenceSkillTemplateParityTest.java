package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * SB37: {@code TrustedProxyLoginTest} of this module proves that the persistence-layer
 * {@code RestServer} registers its client-address resolver explicitly. That speaks for
 * applications rendered from the {@code jcustos-rest-persistence} skill only if its
 * {@code RestServer.java.tmpl}, rendered with the demo's slot values, equals the demo source
 * byte for byte.
 *
 * <p>RF07: likewise {@code KeyDerivationOutsideTheLockTest} speaks for the rendered
 * {@code PersistentUserDirectory.java.tmpl} only if it equals the demo's directory.
 *
 * <p>SC118: likewise the toString guard of this module speaks for {@code StoredUser.java.tmpl}.
 */
@DisplayName("SB37, RF07, SC118 — the jcustos-rest-persistence templates render to the tested demo sources")
class PersistenceSkillTemplateParityTest {

  private static final Path SOURCE = Path.of("src", "main", "java", "eu", "jsentinel", "jcustos",
      "demo", "skill", "rest", "RestServer.java");
  private static final Path DIRECTORY_SOURCE = Path.of("src", "main", "java", "eu", "jsentinel",
      "jcustos", "demo", "skill", "rest", "security", "model", "PersistentUserDirectory.java");

  @Test
  void restServerTemplateRendersToTheDemoSource() throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve("jcustos-rest-persistence")
            .resolve("references").resolve("RestServer.java.tmpl"))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.rest")
        .replace("{{SUBJECT_PREFIX}}", "My")
        .replace("{{REST_PORT}}", "8082")
        .replace("{{BOOTSTRAP_PROFILE}}", "PRODUCTION");
    assertEquals(rendered, Files.readString(SOURCE),
        "RestServer.java.tmpl and the demo's RestServer.java differ - regenerate the template from the demo");
  }

  @Test
  void persistentUserDirectoryTemplateRendersToTheDemoSource() throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve("jcustos-rest-persistence")
            .resolve("references").resolve("PersistentUserDirectory.java.tmpl"))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.rest")
        .replace("{{SUBJECT_TYPE}}", "User");
    assertEquals(rendered, Files.readString(DIRECTORY_SOURCE),
        "PersistentUserDirectory.java.tmpl and the demo's PersistentUserDirectory.java differ"
            + " - regenerate the template from the demo");
  }

  /**
   * SC118 (CWE-532): the stored account of the template masks its password hash in
   * {@code toString()}, as the demo's does; the guard of this module checks the demo's record.
   */
  @Test
  void storedUserTemplateRendersToTheDemoSource() throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve("jcustos-rest-persistence")
            .resolve("references").resolve("StoredUser.java.tmpl"))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.rest")
        .replace("{{SUBJECT_TYPE}}", "User");
    assertEquals(rendered, Files.readString(DIRECTORY_SOURCE.resolveSibling("StoredUser.java")),
        "StoredUser.java.tmpl and the demo's StoredUser.java differ"
            + " - regenerate the template from the demo");
  }

  /**
   * SL099, SL100, SL110: the layer's bootstrap pieces - the store-backed login throttle, the
   * sweeping session store, the Javadoc on where the bootstrap token goes - render to the demo.
   */
  @ParameterizedTest(name = "{0}")
  @CsvSource({
      "PersistenceBootstrapExtension.java.tmpl, security/bootstrap/PersistenceBootstrapExtension.java",
      "SessionStoreProvider.java.tmpl, security/SessionStoreProvider.java",
      "BootstrapWiring.java.tmpl, security/bootstrap/BootstrapWiring.java"
  })
  void layerTemplateRendersToTheDemoSource(String template, String source) throws IOException {
    String rendered = Files.readString(skillsDirectory().resolve("jcustos-rest-persistence")
            .resolve("references").resolve(template))
        .replace("{{BASE_PACKAGE}}", "eu.jsentinel.jcustos.demo.skill.rest")
        .replace("{{STORAGE_DIR}}", "./data/jcustos-rest-persistence");
    assertEquals(rendered, Files.readString(SOURCE.resolveSibling(source)),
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
