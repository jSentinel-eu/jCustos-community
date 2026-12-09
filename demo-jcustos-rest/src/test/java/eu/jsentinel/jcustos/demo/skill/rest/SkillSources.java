package eu.jsentinel.jcustos.demo.skill.rest;

import org.junit.jupiter.api.Assumptions;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Locates the skill sources of the repository for the SB35 tests. The tests of a module run in
 * the module directory, so the repository root is the nearest parent that holds
 * {@code docs/skills/claude}. Outside a checkout of the repository the calling test is skipped;
 * a checkout without {@code scripts/install-skills.sh} fails the installer tests.
 */
final class SkillSources {

  static final Path SKILLS = Path.of("docs", "skills", "claude");
  static final Path INSTALL_SCRIPT = Path.of("scripts", "install-skills.sh");

  private SkillSources() {
  }

  static Path repositoryRoot() {
    for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
      if (Files.isDirectory(dir.resolve(SKILLS))) {
        return dir;
      }
    }
    return Assumptions.abort("the skill sources are not part of this source tree: " + SKILLS);
  }

  static Path skillsDirectory() {
    return repositoryRoot().resolve(SKILLS);
  }
}
